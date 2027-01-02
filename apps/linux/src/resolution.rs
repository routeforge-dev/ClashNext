//! DNS outcomes belong to the query ledger, not the connection list. A
//! missing cell means the resolver cannot produce that outcome, not zero.
use super::*;
use iced::widget::column;
use instruments::Readout;

const ROUTES: [(&str, &str, usize); 3] = [
    ("proxy", "代理", 1), ("direct", "直连", 6), ("tailnet", "Tailnet", 4),
];
const RESULTS: [(&str, &str, usize); 6] = [
    ("fake_ip", "Fake-IP", 1), ("cache", "缓存", 0), ("upstream", "上游", 6),
    ("local", "本地", series::STEEL), ("blocked", "规则拦截", 7), ("failed", "失败", 2),
];

type Counters = BTreeMap<String, BTreeMap<String, u64>>;
type Counts = [Option<u64>; RESULTS.len()];

fn sum(row: Counts) -> Option<u64> { row.into_iter().flatten().reduce(u64::saturating_add) }
fn count(value: Option<u64>) -> String { value.map_or_else(|| "—".into(), |n| n.to_string()) }

struct Matrix {
    rows: [Counts; ROUTES.len()],
    columns: Counts,
    total: u64,
}

impl Matrix {
    fn new(data: &Counters) -> Self {
        let rows = ROUTES.map(|(route, _, _)| RESULTS.map(|(key, _, _)| data.get(route)?.get(key).copied()));
        let columns = std::array::from_fn(|i| rows.iter().filter_map(|r| r[i]).reduce(u64::saturating_add));
        Self { rows, columns, total: sum(columns).unwrap_or(0) }
    }

    fn table(&self) -> Element<'static, Message> {
        let mut head = row![title("路由", 14).width(Length::Fill)].align_y(Center).spacing(8);
        for (_, label, slot) in RESULTS {
            head = head.push(row![swatch(slot), title(label, 13)].spacing(4).align_y(Center).width(Length::Fill));
        }
        let mut table = column![Page::Dns.tint(title("路由 × 结果", 18)),
            caption(format!("今日共 {} 次查询 │ 每次只按最后结果计一次，重试不重复计。", self.total)),
            head.push(title("合计", 14).width(Length::Fill))];
        for (i, values) in self.rows.iter().chain([&self.columns]).enumerate() {
            let mut route = row![].spacing(4).align_y(Center).width(Length::Fill);
            if let Some(&(_, label, slot)) = ROUTES.get(i) {
                route = route.push(swatch(slot)).push(title(label, 14));
            } else { route = route.push(title("合计", 14)); }
            let mut line = row![route].align_y(Center).spacing(8);
            for &n in values { line = line.push(display(count(n), 14).width(Length::Fill)); }
            table = table.push(record(line.push(display(count(sum(*values)), 14).width(Length::Fill))));
        }
        panel(table.push(caption("“—” 表示不适用，0 表示没有查询。本地包括 Hosts 等静态解析，不计为缓存。")))
    }

    fn legend(&self, ring: bool) -> Column<'static, Message> {
        let mut body = column![Page::Dns.tint(title("DNS 查询结果", 15)),
            caption(format!("今日 │ 分母 {} 次查询 │ 每次只计最后结果", self.total))].spacing(6);
        if self.total == 0 { return body.push(caption("今日还没有查询。")); }
        let mut slices = Vec::new();
        let mut list = column![].spacing(4).width(Length::Fill);
        for ((_, label, slot), n) in RESULTS.into_iter().zip(self.columns) {
            let Some(amount @ 1..) = n else { continue; };
            let share = amount as f32 / self.total as f32;
            if ring { slices.push(Segment { slot, share, unknown: false, label, amount }); }
            list = list.push(row![swatch(slot), text(label).size(13).width(Length::Fill),
                display(amount.to_string(), 13), display(format!("{:.1}%", share * 100.0), 13)].align_y(Center).spacing(8));
        }
        if ring {
            let idle = Readout { label: "DNS 查询次数", value: self.total.to_string(), note: "今日".into() };
            body = body.push(row![dial(slices, 150.0, idle, true), list].spacing(12).align_y(Center));
        } else { body = body.push(list); }
        body
    }

    fn hit_rate(&self) -> String {
        match self.columns[1] {
            Some(hits) if self.total > 0 => format!("{:.1}%", hits as f64 * 100.0 / self.total as f64),
            _ => "未采样".into(),
        }
    }
}

impl Dashboard {
    pub(super) fn dns_total(&self) -> Option<u64> {
        self.sample.dns_today.as_ref().map(|c| Matrix::new(c).total)
    }

    pub(super) fn dns_results(&self) -> Column<'static, Message> {
        match self.sample.dns_today.as_ref() {
            Some(counters) => Matrix::new(counters).legend(false),
            None => column![Page::Dns.tint(title("DNS 查询结果", 15)), caption("今日未采样")],
        }
    }

    pub(super) fn dns_dashboard(&self) -> Column<'_, Message> {
        if let Some(form) = &self.dns_lab { return form.view(self.takeover_scope()); }
        let shortcuts = panel(column![
            row![column![title("普通功能", 16), caption("规则、全局或直连决定流量走哪条路。")]
                .spacing(4).width(Length::Fill),
                action("路由策略", Tone::Panel, jump(Page::Routing)),
                action("规则列表", Tone::Panel, jump(Page::Rules))].spacing(8).align_y(Center),
            ui::rule(),
            row![column![title("增强功能", 16), caption("TUN 决定接管范围，Fake-IP 与 Redir-Host 决定 DNS 如何返回地址。")]
                .spacing(4).width(Length::Fill),
                action("接管与覆写", Tone::Panel, jump(Page::Settings)),
                action("测试与抓包", Tone::Panel, Some(Message::DnsLab(crate::dashboard::dns_lab::Event::Open)))]
                .spacing(8).align_y(Center),
        ]);
        let matrix = self.sample.dns_today.as_ref().map(Matrix::new);
        let (table, mut results, rate) = if let Some(m) = matrix {
            (m.table(), m.legend(true), m.hit_rate())
        } else {
            (empty("今日 DNS 路由与结果未采样。"), self.dns_results(), "未采样".into())
        };
        let entries = self.sample.dns_cache_entries.map(|n| format!("{n} 条")).unwrap_or_else(|| "未采样".into());
        results = results.push(Page::Dns.tint(title("缓存", 15)))
            .push(record(caption(format!("缓存条目 {entries} │ 命中率 {rate}（命中 ÷ 全部查询）"))))
            .push(caption("清空上游缓存不会清除 Fake-IP 映射。池用量与命中率分别统计。"))
            .push(action("清空缓存", Tone::Panel, self.can_clear_cache().then_some(Message::ClearCache)));
        column![shortcuts, table, self.pair("lookup", self.query_panel(), "dns-results", panel(results), 424.0)].spacing(16)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_are_not_added_and_static_answers_are_not_cache_hits() {
        let data = serde_json::from_value(serde_json::json!({
            "proxy":{"fake_ip":3,"cache":0,"blocked":1},
            "direct":{"cache":2,"local":3,"failed":0}, "tailnet":{"upstream":1}
        })).unwrap();
        let matrix = Matrix::new(&data);
        assert_eq!(count(matrix.rows[1][0]), "—");
        assert_eq!(count(matrix.rows[0][1]), "0");
        assert_eq!(matrix.total, 10);
        assert_eq!(sum(matrix.rows[1]), Some(5));
        assert_eq!(matrix.hit_rate(), "20.0%");
        assert_eq!(Matrix::new(&Counters::new()).hit_rate(), "未采样");
    }
}
