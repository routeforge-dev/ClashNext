use super::*;
use crate::dashboard::{action, caption, code_input, hub, input, panel, record, report_text, title, Tone};
use iced::{widget::{column, row, Column}, Element, Length};

impl Dashboard {
    fn sync_ready(&self) -> bool {
        self.page == Page::Profile && !self.feeds.open && self.can_switch_profile()
            && self.source.0 == "clash" && !self.sync.generated && !self.pins.blocked()
    }

    pub(in crate::dashboard) fn leave_sync(&mut self) {
        self.close_preferences();
        if self.sync.pending.take().is_some() {
            self.sync.cancelled.store(true, Ordering::Release);
            self.reading = false;
            self.sync.note = "已离开同步页，未更新本机基线。若刚才推送，请先检查远端状态。";
        }
        if self.sync.reviewing() {
            self.sync.cancel_review();
            self.preview = None;
            self.profile_report.clear();
        }
        self.sync.fields.clear_auth();
        self.sync.retry = None;
    }

    fn sync_current(&self, candidate: &Candidate) -> bool {
        self.sync_ready() && candidate.tx.session.matches(&self.source, &self.runtime, &self.pins, &self.settings)
    }

    pub(in crate::dashboard) fn sync_event(&mut self, event: Event) -> Task<Message> {
        if let Event::Preferences(action) = event { return self.preference_event(action); }
        let editable = self.page == Page::Profile && !self.feeds.open && self.can_choose_file()
            && self.sync.preferences.review.is_none();
        if self.sync.choosing_preferences() && !matches!(&event,
            Event::Input(..) | Event::Provider(_) | Event::PathStyle(_) | Event::Clear) { return Task::none(); }
        if matches!(&event, Event::Provider(provider) if *provider == self.sync.fields.provider) {
            return Task::none();
        }
        if editable && matches!(&event, Event::Input(..) | Event::Provider(_) | Event::PathStyle(_) | Event::Clear) {
            self.sync.note = "";
            self.sync.retry = None;
        }
        match event {
            Event::Input(index, value) if editable => self.sync.fields.change(index, value.0),
            Event::Provider(provider) if editable => {
                self.sync.fields = Fields::default();
                self.sync.fields.provider = provider;
            }
            Event::PathStyle(on) if editable => {
                self.sync.fields.clear_auth();
                self.sync.fields.path_style = on;
            }
            Event::Clear if editable => {
                self.sync.fields.clear_auth();
                self.sync.note = "已清除本次账户和口令。";
            }
            Event::Retry if editable => {
                if let Some(op) = self.sync.retry { return self.sync_event(Event::Start(op)); }
            }
            Event::Start(op) if editable && self.sync_ready() => {
                if self.sync.builtin && op == Operation::Push { return Task::none(); }
                let Ok(settings_path) = dns::path() else { self.sync.note = FAILED; return Task::none(); };
                self.sync.cancelled = Arc::new(AtomicBool::new(false));
                let session = Session { source: self.source.clone(), builtin: self.sync.builtin, pins: self.pins.clone(),
                    runtime: self.runtime.clone(), generation: self.runtime.policy_generation(),
                    settings: self.settings.clone(), settings_path, cancelled: self.sync.cancelled.clone() };
                let nonce = Arc::new(());
                self.sync.pending = Some((nonce.clone(), op));
                self.sync.retry = None;
                self.sync.note = if op.offline() { "正在读取本机副本…" }
                    else if self.sync.fields.provider == Provider::File { "正在处理加密文件…" }
                    else { "正在同步…" };
                self.reading = true;
                self.profile_report.clear();
                self.rewrite.review = None;
                return Task::perform(run(session, self.sync.fields.clone(), op), move |result| {
                    Message::Sync(Event::Finished(nonce.clone(), result))
                });
            }
            Event::Finished(nonce, result) => {
                if !self.sync.pending.as_ref().is_some_and(|(key, _)| Arc::ptr_eq(key, &nonce)) { return Task::none(); }
                self.reading = false;
                let Some(reply) = self.sync.finish(&nonce, result) else { return Task::none(); };
                self.sync.note = match &*reply {
                    Outcome::Note(note) => note,
                    Outcome::StagedPush(candidate, stage) if self.sync_current(candidate) => {
                        let tx = &candidate.tx;
                        match tx.store.publish(&tx.before, &candidate.next, stage, || tx.session.check()) {
                            Ok(()) => "已确认远端与所选 YAML 一致，已保存本机基线。",
                            Err(_) => "推送后本机副本未更新，请检查状态并重新审阅。",
                        }
                    }
                    Outcome::Preview(candidate, review, report) if self.sync_current(candidate) => {
                        self.sync.review = Some(Inspection { nonce, candidate: candidate.clone(), report: report.clone(), expanded: false });
                        self.preview = Some(review.clone());
                        self.pin_note = "";
                        self.sync.note = "";
                        return hub::top();
                    }
                    _ => STALE,
                };
            }
            Event::Details(nonce) if !self.reading => {
                if let Some(active) = self.sync.review.as_mut().filter(|r| Arc::ptr_eq(&r.nonce, &nonce)) {
                    active.expanded = !active.expanded;
                }
            }
            Event::Confirm(nonce) if self.sync_ready() => {
                let Some(review) = self.preview.clone() else { return Task::none(); };
                let Ok(candidate) = self.sync.reviewed(&nonce, &review) else {
                    self.sync.note = STALE;
                    return Task::none();
                };
                if !self.sync_current(&candidate) { self.sync.note = STALE; return Task::none(); }
                self.reading = true;
                self.sync.pending = Some((nonce.clone(), candidate.tx.op));
                let fields = (candidate.tx.op == Operation::Pull).then(|| self.sync.fields.clone());
                self.sync.note = if fields.is_some() && self.sync.fields.provider == Provider::File { "正在核对加密文件和本机状态…" }
                    else if fields.is_some() { "正在核对远端版本、路由和本机副本…" }
                    else { "正在离线校验路由、手选和本机副本…" };
                return Task::perform(worker(move || {
                    let remote = fields.map(|fields| {
                        if fields.target()?.id != candidate.tx.target.id { return Err(STALE); }
                        Ok(fields.connect(Operation::Pull)?.vault)
                    }).transpose()?;
                    candidate.prepare(&review, remote.as_deref())
                }), move |result| Message::Sync(Event::Prepared(nonce.clone(), result)));
            }
            Event::Prepared(nonce, result) => {
                if !self.sync.pending.as_ref().is_some_and(|(key, _)| Arc::ptr_eq(key, &nonce)) { return Task::none(); }
                let (_, op) = self.sync.pending.take().unwrap();
                self.reading = false;
                let Some(review) = self.preview.as_ref() else { return Task::none(); };
                let committed = result.and_then(|prepared| {
                    let candidate = self.sync.reviewed(&nonce, review)?;
                    if !self.sync_current(&candidate) { return Err(STALE); }
                    candidate.commit(review, &prepared)?;
                    Ok((candidate.tx.op, prepared))
                });
                let review = self.preview.take().unwrap();
                self.sync.review = None;
                self.profile_report.clear();
                match committed {
                    Err(note) => self.sync.failed(note, op),
                    Ok((op, prepared)) => {
                        self.replace_runtime(prepared.replacement.runtime.clone());
                        let task = self.update(Message::Applied(Ok((review, prepared.replacement.config.clone(), None))));
                        self.sync.note = match op {
                            Operation::Undo => "已离线回退，远端和同步基线未变。下次同步将比较本地修改。",
                            Operation::Reopen => "已打开本机副本，未访问远端。",
                            _ => "已采用审阅版本并保存本机基线，仍处于断开状态。",
                        };
                        self.profile_report = self.sync.note.into();
                        return task;
                    }
                }
            }
            _ => (),
        }
        Task::none()
    }

    fn sync_field(&self, index: usize, label: &'static str) -> Column<'_, Message> {
        let value = &self.sync.fields.values[index];
        let mut entry = if index == 1 { input(label, value) } else { code_input(label, value) }
            .secure(index == 1 || index >= 5);
        if self.can_choose_file() { entry = entry.on_input(move |s| Message::Sync(Event::Input(index, Field(s)))); }
        column![caption(label), entry]
    }

    pub(super) fn sync_target_fields(&self, preferences: bool) -> Column<'_, Message> {
        let fields = &self.sync.fields;
        let editable = self.can_choose_file();
        let provider = |kind, label: &'static str| action(label, Tone::PanelChoice(fields.provider == kind),
            editable.then_some(Message::Sync(Event::Provider(kind))));
        let mut controls = row![provider(Provider::WebDav, "WebDAV"), provider(Provider::S3, "S3"),
            provider(Provider::File, "加密文件"), action("清除凭据", Tone::Panel, editable.then_some(Message::Sync(Event::Clear)))].spacing(8);
        if !preferences {
            controls = controls.push(action("选择偏好", Tone::Panel,
                (editable && self.can_switch_profile() && !self.pins.blocked()).then_some(Message::Sync(Event::Preferences(preferences::Event::Open)))));
        }
        let mut body = column![controls].spacing(10);
        if fields.provider == Provider::File {
            return body.push(caption(if preferences { "仅新建独立偏好文件，不覆盖配置备份。" }
                else { "仅新建，不覆盖已有文件。打开时先验证口令和内容，确认后才切换。" }))
                .push(self.sync_field(0, "加密文件绝对路径（.cns）"));
        }
        let s3 = fields.provider == Provider::S3;
        body = body.push(self.sync_field(0, if s3 { "HTTPS 端点（AWS 可留空）" } else { "HTTPS 文件地址" }));
        if s3 {
            body = body.push(row![self.sync_field(2, "区域"), self.sync_field(3, "存储桶")].spacing(8))
                .push(self.sync_field(4, "对象键"))
                .push(action(if fields.path_style { "路径式寻址 · 开" } else { "路径式寻址 · 关" }, Tone::Panel,
                    editable.then_some(Message::Sync(Event::PathStyle(!fields.path_style)))));
        } else { body = body.push(self.sync_field(1, "WebDAV 用户名")); }
        body
    }

    pub(super) fn sync_secrets(&self) -> Column<'_, Message> {
        let mut body = column![].spacing(10);
        let provider = self.sync.fields.provider;
        if provider == Provider::S3 { body = body.push(self.sync_field(5, "Access Key ID")); }
        if provider != Provider::File {
            body = body.push(self.sync_field(6, if provider == Provider::S3 { "Secret Access Key" } else { "WebDAV 密码" }));
        }
        body.push(self.sync_field(7, "独立同步加密口令"))
    }

    pub(in crate::dashboard) fn sync_panel(&self) -> Element<'_, Message> {
        let form = &self.sync;
        let editable = self.can_choose_file();
        let ready = editable && self.sync_ready();
        let file = form.fields.provider == Provider::File;
        let start = |op: Operation| {
            let label = match (file, op) {
                (true, Operation::Push) => "新建加密备份",
                (true, Operation::Pull) => "打开并审阅",
                _ => op.label(),
            };
            action(label, Tone::Panel, (ready && !(form.builtin && op == Operation::Push))
                .then_some(Message::Sync(Event::Start(op))))
        };
        let mut body = column![
            Page::Profile.heading("PROFILE SYNC", "手动同步", 20),
            caption("本机保留两版明文。离开配置页清除凭据。断开后可操作，不会自动连接。"),
            caption(if form.builtin { "未选择本地原文。可审阅备份，或先预览并应用本地 Clash YAML。".to_owned() }
                else if self.source.0 != "clash" || form.generated { "请先打开 Clash YAML 原文，合成配置不能同步。".to_owned() }
                else { format!("同步当前已应用的 YAML 原文 · {} · {} 字节（不含本机覆写）", self.pins.scope.label, self.source.1.len()) }),
            self.sync_target_fields(false),
        ];
        if file {
            return panel(body.push(self.sync_secrets())
                .push(row![start(Operation::Push), start(Operation::Pull)].spacing(8))
                .push(caption("只读本机副本或回退时无需口令，也不访问原文件。"))
                .push(row![start(Operation::Reopen), start(Operation::Undo)].spacing(8))
                .push(caption(form.note)));
        }
        body = body.push(caption("离线操作只需填写上方目标，不需要密码或访问密钥。"))
            .push(row![start(Operation::Reopen), start(Operation::Undo)].spacing(8));
        let mut recovery = row![start(Operation::Compare)].spacing(8);
        if let Some(op) = form.retry {
            recovery = recovery.push(action(format!("重试：{}", op.label()), Tone::Primary,
                ready.then_some(Message::Sync(Event::Retry))));
        }
        body = body.push(self.sync_secrets())
            .push(row![start(Operation::Inspect), start(Operation::Push), start(Operation::Pull)].spacing(8))
            .push(recovery).push(caption(form.note));
        panel(body)
    }

    fn sync_changes<'a>(&self, summary: &'a Comparison, effective: Option<&'a str>) -> Element<'a, Message> {
        let changes = column![Page::Routing.tint(title(summary.routing.as_str(), 16)),
            Page::Rules.tint(title(summary.rules.as_str(), 15)), title(summary.inventory.as_str(), 15)].width(Length::Fill);
        let mut settings = column![].width(Length::Fill).spacing(5);
        if let Some(value) = effective { settings = settings.push(title(value, 15)); }
        settings = settings.push(Page::Profile.tint(title(summary.range.as_str(), 15)));
        if !summary.settings.is_empty() { settings = settings.push(caption(summary.settings.trim_start())); }
        record(self.policy_columns(changes.into(), settings.into()))
    }

    pub(in crate::dashboard) fn sync_review(&self) -> Option<Column<'_, Message>> {
        let Inspection { nonce, candidate, report, expanded } = self.sync.review.as_ref()?;
        let review = self.preview.as_ref()?;
        let op = candidate.tx.op;
        let (label, note) = match op {
            Operation::Compare => ("远端对照", "只读。保留两端及本机基线，不合并、不覆盖。"),
            Operation::Undo => ("离线回退", "恢复上一版本，不回退远端或基线。下次同步按本地修改比较。"),
            Operation::Reopen => ("本机副本", "只切换本次窗口，不访问远端。"),
            Operation::Pull if candidate.tx.target.settings.provider == "file" =>
                ("备份审阅", "确认时重新读取加密文件。文件已变化或不可用时不采用。"),
            _ => ("远端候选", "确认时会重新读取远端，版本和内容都未变才保存副本及基线。原始文件不会改写。"),
        };
        let mut body = column![
            row![Page::Profile.heading("SYNC REVIEW", label, 20),
                caption(format!("当前：{} → 候选：{}", self.pins.scope.label, report.destination))]
                .spacing(20).align_y(iced::Alignment::Center),
            caption(note),
            self.sync_changes(&report.current, Some(&report.effective)),
        ];
        if let Some(saved) = &report.saved {
            body = body.push(Page::Profile.tint(title("本机副本与候选的差异", 16)))
                .push(self.sync_changes(saved, None));
        }
        if op != Operation::Compare {
            body = body.push(caption("核对路由和手选，明确的直连规则可能放行流量。确认后仍需手动重连，不启用接管。"))
                .push(self.pin_actions(&review.pins, true));
        }
        let mut buttons = row![action("保留当前配置", Tone::Panel, (!self.reading).then_some(Message::DiscardEdit))].spacing(8);
        if op != Operation::Compare {
            buttons = buttons.push(action(if op == Operation::Undo { "确认离线回退" } else { "确认采用此版本" },
                Tone::Primary, (self.sync_ready() && !review.pins.blocked()).then(|| Message::Sync(Event::Confirm(nonce.clone())))));
        }
        buttons = buttons.push(action(if *expanded { "收起详情" } else { "技术详情" }, Tone::Panel,
            (!self.reading).then(|| Message::Sync(Event::Details(nonce.clone())))));
        body = body.push(buttons);
        if !self.sync.note.is_empty() { body = body.push(caption(self.sync.note)); }
        if *expanded { body = body.push(record(report_text(&report.details))); }
        Some(column![panel(body)])
    }
}
