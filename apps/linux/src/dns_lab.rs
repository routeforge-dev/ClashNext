//! An isolated DNS exchange, independent of the live resolver, profile and TUN worker.
use super::{action, caption, hub, input, panel, private_file::Export, record, title, ui, Message, Page, Tone};
use iced::widget::{column, row, Column};
use iced::{Alignment, Length, Task};
use serde_json::Value;
use std::{fmt, net::Ipv4Addr, path::PathBuf, sync::{Arc, Weak}};

const FAILED: &str = "自测失败，请重新测试。";
const SAVED: &str = "已新建抓包文件。";

fn mode(fake_ip: bool) -> &'static str {
    if fake_ip { "Fake-IP" } else { "Redir-Host" }
}

// The contract is little-endian PCAP with two complete raw IPv4 packets.
// Reject truncated or extra records instead of offering a broken file.
fn decode_capture(hex: &str) -> Option<Vec<u8>> {
    let bytes = super::private_file::decode_pcap(hex, 24 + 2 * (16 + 65535))?;
    let mut tail = &bytes[24..];
    for _ in 0..2 {
        let length = u32::from_le_bytes(tail.get(8..12)?.try_into().ok()?) as usize;
        if !(40..=65535).contains(&length) || tail.get(8..12)? != tail.get(12..16)? { return None; }
        let packet = tail.get(16..16+length)?;
        if packet[0] >> 4 != 4 || packet[9] != 17 || packet[2..4] != (length as u16).to_be_bytes() { return None; }
        tail = &tail[16+length..];
    }
    tail.is_empty().then_some(bytes)
}

pub(super) struct Sample {
    address: Ipv4Addr,
    elapsed_us: u64,
    packets: u64,
    pcap: Option<Vec<u8>>,
}

impl Sample {
    fn parse(reply: &Value, fake_ip: bool, capture: bool) -> Option<Self> {
        let expected = if fake_ip { "fake-ip" } else { "redir-host" };
        if reply["status"] != "ok" || reply["mode"] != expected { return None; }
        let packets = reply["packets"].as_u64()?;
        let pcap = match (capture, packets, reply.get("pcap_hex")) {
            (false, 0, None) => None,
            (true, 2, Some(Value::String(hex))) => Some(decode_capture(hex)?),
            _ => return None,
        };
        Some(Self {
            address: reply["address"].as_str()?.parse().ok()?,
            elapsed_us: reply["elapsed_us"].as_u64()?,
            packets,
            pcap,
        })
    }
}

#[derive(Default)]
pub(super) struct Form {
    fake_ip: bool,
    generation: Arc<()>,
    busy: bool,
    sample: Option<Arc<Sample>>,
    show_address: bool,
    destination: String,
    note: &'static str,
}

#[derive(Clone)]
pub(super) enum Event {
    Mode(bool),
    ToggleAddress,
    Run { capture: bool },
    Tested(Weak<()>, Option<Arc<Sample>>),
    Destination(String),
    Save(Weak<()>),
    Staged(Weak<()>, Result<Arc<Export>, &'static str>),
    Clear,
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("DnsLab") }
}

impl Form {
    fn current(&self, ticket: &Weak<()>) -> bool {
        ticket.ptr_eq(&Arc::downgrade(&self.generation))
    }

    pub(super) fn update(&mut self, event: Event) -> Task<Message> {
        match event {
            Event::Clear => {
                let note = if self.busy { "已取消，未导出。" } else { "已清除本次自测。" };
                *self = Self { fake_ip: self.fake_ip, note, ..Self::default() };
                return hub::top();
            }
            Event::Tested(ticket, sample) if self.busy && self.current(&ticket) => {
                self.busy = false;
                self.note = if sample.is_some() { "" } else { FAILED };
                self.sample = sample;
            }
            Event::Staged(ticket, result) if self.busy && self.current(&ticket) => {
                self.busy = false;
                self.note = match result.and_then(|file| file.publish()) {
                    Ok(()) => {
                        self.destination.clear();
                        SAVED
                    }
                    Err(note) => note,
                };
            }
            _ if self.busy => (),
            Event::ToggleAddress if self.sample.is_some() => self.show_address = !self.show_address,
            Event::Mode(fake_ip) if self.fake_ip != fake_ip => {
                *self = Self { fake_ip, ..Self::default() };
            }
            Event::Run { capture } => {
                let fake_ip = self.fake_ip;
                let note = if capture { "正在自测并抓取本次 DNS 包…" } else { "正在自测，不抓包…" };
                *self = Self { fake_ip, busy: true, note, ..Self::default() };
                let ticket = Arc::downgrade(&self.generation);
                return Task::perform(async move {
                    // The engine owns its runtime. Do not enter it from iced's Tokio runtime.
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let worker = ticket.clone();
                    let started = std::thread::Builder::new().spawn(move || {
                        if worker.upgrade().is_none() { return; }
                        let reply = cn_dataplane::dns_lab::run(fake_ip, capture);
                        let _ = tx.send(Sample::parse(&reply, fake_ip, capture).map(Arc::new));
                    });
                    let sample = if started.is_ok() { rx.await.unwrap_or(None) } else { None };
                    Event::Tested(ticket, sample)
                }, Message::DnsLab);
            }
            Event::Destination(value) if self.sample.as_ref().is_some_and(|s| s.pcap.is_some()) => {
                self.generation = Arc::new(());
                self.destination = value;
                self.note = "";
            }
            Event::Save(ticket) if self.current(&ticket) && !self.destination.is_empty() => {
                let Some(sample) = self.sample.clone() else { return Task::none(); };
                if sample.pcap.is_none() { return Task::none(); }
                self.generation = Arc::new(());
                let ticket = Arc::downgrade(&self.generation);
                let target = PathBuf::from(&self.destination);
                self.busy = true;
                self.note = "正在准备抓包文件…";
                return Task::perform(async move {
                    const ERROR: &str = "导出失败，请检查路径后重试。";
                    let result = tokio::task::spawn_blocking(move || {
                        Export::stage(target, sample.pcap.as_deref().ok_or(ERROR)?).map(Arc::new)
                    }).await.unwrap_or(Err(ERROR));
                    Event::Staged(ticket, result)
                }, Message::DnsLab);
            }
            _ => (),
        }
        Task::none()
    }

    pub(super) fn view(&self, scope: &'static str, capture: bool) -> Column<'_, Message> {
        let send = |event| Some(Message::DnsLab(event));
        let header = if capture {
            row![Page::Capture.heading("ISOLATED SAMPLE", "隔离样例抓包", 20).width(Length::Fill),
                action("返回抓包", Tone::Panel, Some(Message::Page(Page::Capture)))]
        } else {
            row![Page::Tests.heading("DNS TEST", "隔离 DNS 自测", 20).width(Length::Fill),
                action("主动测试", Tone::Panel, Some(Message::Measure(super::measurements::Event::Open))),
                action("节点测速", Tone::Panel, Some(Message::Page(Page::Speed))),
                action("路由模拟", Tone::Panel, Some(Message::Page(Page::Advanced)))]
        };
        let mut body = column![
            header.align_y(Alignment::Center).spacing(8),
            row![title(scope, 15), caption("本地隔离自测使用独立的 TUN 引擎，不改配置或接管方式。")]
                .spacing(12).align_y(Alignment::Center),
            caption("不访问网络、系统 DNS 或当前配置，不测试实际出口。"),
        ];
        if self.busy {
            return column![panel(body.push(title(self.note, 16)).push(action("取消", Tone::Panel, send(Event::Clear))))];
        }
        let choice = |fake_ip| ui::press(title(mode(fake_ip), 14), Tone::PanelChoice(self.fake_ip == fake_ip),
            send(Event::Mode(fake_ip)), Length::Fixed(124.0), 44);
        body = body.push(row![choice(true), choice(false), caption(if self.fake_ip {
            "Fake-IP 返回映射地址。"
        } else { "Redir-Host 返回预设的测试地址。" })].spacing(8).align_y(Alignment::Center))
            .push(caption(if capture { "选择抓取样例即同意仅记录这次自测的 DNS 请求与响应。" }
                else { "自测不抓包。测试当前策略或出口，请选择路由模拟或节点测速。" }))
            .push(row![
                action(if capture { "抓取样例" } else { "开始测试" }, Tone::Primary, send(Event::Run { capture })),
                action("清除", Tone::Panel, send(Event::Clear)),
            ].spacing(8));
        if let Some(sample) = &self.sample {
            let captured = sample.pcap.is_some();
            body = body.push(record(column![
                row![title("自测通过", 16), title(if captured { "已抓包" } else { "未抓包" }, 16),
                    title(mode(self.fake_ip), 16)].spacing(12),
                caption(format!("耗时 {} 微秒 │ 抓包 {} 个", sample.elapsed_us, sample.packets)),
            ].spacing(6)));
            if captured {
                let save = (!self.destination.is_empty()).then(|| Message::DnsLab(Event::Save(Arc::downgrade(&self.generation))));
                body = body.push(caption("PCAP 仅在确认后另存。填写本地新文件的绝对路径，不覆盖已有文件。"))
                    .push(row![input("/…/dns.pcap", &self.destination).on_input(|s| Message::DnsLab(Event::Destination(s))),
                        action("确认导出", Tone::Panel, save)].spacing(8).align_y(Alignment::Center));
            }
        }
        if !self.note.is_empty() { body = body.push(title(self.note, 15)); }
        if let Some(sample) = &self.sample {
            let mut line = row![action(if self.show_address { "隐藏样例地址" } else { "显示样例地址" },
                Tone::Panel, send(Event::ToggleAddress))].align_y(Alignment::Center).spacing(12);
            if self.show_address { line = line.push(title(sample.address.to_string(), 15)); }
            body = body.push(line);
        }
        let mut page = column![panel(body)].spacing(16);
        if !capture {
            page = page.push(panel(column![
                row![column![title("普通功能", 16), caption("测试前可核对当前策略和匹配规则。")]
                    .spacing(4).width(Length::Fill),
                    action("路由策略", Tone::Panel, Some(Message::Page(Page::Routing))),
                    action("规则列表", Tone::Panel, Some(Message::Page(Page::Rules)))].spacing(8).align_y(Alignment::Center),
                ui::rule(),
                row![column![title("增强功能", 16), caption("检查接管范围和 DNS 返回方式，不会自动启用。")]
                    .spacing(4).width(Length::Fill),
                    action("接管与覆写", Tone::Panel, Some(Message::Page(Page::Network))),
                    action("解析统计", Tone::Panel, Some(Message::Page(Page::Dns)))].spacing(8).align_y(Alignment::Center),
            ]));
        }
        page
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn isolated_replies_must_match_consent_mode_and_complete_packet_records() {
        for fake_ip in [false, true] {
            let plain = cn_dataplane::dns_lab::run(fake_ip, false);
            let sample = Sample::parse(&plain, fake_ip, false).unwrap();
            assert!(sample.pcap.is_none());
            assert!(Sample::parse(&plain, fake_ip, true).is_none());
            let mut capture = cn_dataplane::dns_lab::run(fake_ip, true);
            let recorded = Sample::parse(&capture, fake_ip, true).unwrap();
            assert_eq!(recorded.packets, 2);
            assert!(Sample::parse(&capture, !fake_ip, true).is_none());
            assert!(Sample::parse(&capture, fake_ip, false).is_none());
            let Value::String(hex) = &mut capture["pcap_hex"] else { panic!("missing PCAP") };
            hex.truncate(hex.len() - 2);
            assert!(Sample::parse(&capture, fake_ip, true).is_none());
        }
    }

    #[test]
    fn clearing_drops_late_results_and_revokes_an_in_flight_export() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("private.pcap");
        let sample = Arc::new(Sample::parse(&cn_dataplane::dns_lab::run(true, true), true, true).unwrap());
        let mut form = Form { fake_ip: true, ..Form::default() };
        let _ = form.update(Event::Run { capture: true });
        let stale = Arc::downgrade(&form.generation);
        let _ = form.update(Event::Clear);
        let _ = form.update(Event::Run { capture: true });
        let _ = form.update(Event::Tested(stale, Some(sample.clone())));
        assert!(form.busy && form.sample.is_none());
        let current = Arc::downgrade(&form.generation);
        let _ = form.update(Event::Tested(current, Some(sample.clone())));
        let _ = form.update(Event::Destination(target.to_str().unwrap().into()));
        let save = Arc::downgrade(&form.generation);
        let _ = form.update(Event::Save(save));
        let ticket = Arc::downgrade(&form.generation);
        let bytes = sample.pcap.as_deref().unwrap();
        let staged = Arc::new(Export::stage(target.clone(), bytes).unwrap());
        let _ = form.update(Event::Clear);
        let _ = form.update(Event::Run { capture: false });
        let _ = form.update(Event::Staged(ticket, Ok(staged)));
        assert!(form.busy && !target.exists());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
        let file = Export::stage(target.clone(), bytes).unwrap();
        file.publish().unwrap();
        assert_eq!(target.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert!(fs::read(&target).unwrap() == bytes);
        let other = Export::stage(target.clone(), b"other").unwrap();
        assert_eq!(other.publish(), Err(super::super::private_file::EXISTS));
        assert!(fs::read(&target).unwrap() == bytes);
    }
}
