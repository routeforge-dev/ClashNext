use crate::live_cli::ControllerArgs;
use serde_json::Value;

#[cfg_attr(target_os = "ios", allow(dead_code))]
pub(crate) const NON_TTY_TUI_HINT: &str =
    "non-interactive terminal; use 'cn status --json' or 'cn connections'";

#[derive(clap::Args, Clone, Debug)]
pub(crate) struct TuiArgs {
    /// Review a local certificate without connecting or installing trust.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["review_profile", "convert", "test", "capture", "control", "http_controller", "secret"])]
    pub certificate_dir: Option<std::path::PathBuf>,
    /// Import, edit and compare a managed Clash profile or review an offline undo.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["convert", "test", "capture", "control", "http_controller", "secret"])]
    pub review_profile: Option<std::path::PathBuf>,
    /// Open offline node, template and full-profile tools (F9 when connected).
    #[arg(long, conflicts_with_all = ["control", "http_controller", "secret"])]
    pub convert: bool,
    /// Open offline tests without capture (F11; connected sessions also offer latency and routing tests).
    #[arg(long, conflicts_with_all = ["convert", "control", "http_controller", "secret"])]
    pub test: bool,
    /// Open offline sample capture (F1; connected sessions can also capture authorized TUN headers).
    #[arg(long, conflicts_with_all = ["convert", "test", "control", "http_controller", "secret"])]
    pub capture: bool,
    #[command(flatten)]
    pub controller: ControllerArgs,
    #[cfg(not(target_os = "ios"))]
    #[command(flatten)]
    pub network_files: crate::settings::NetworkFiles,
    /// Poll interval for live runtime snapshots in milliseconds.
    #[arg(long, default_value_t = 500)]
    pub refresh_ms: u64,
    /// URL used when triggering a live latency probe (`t`).
    #[arg(long, default_value = "https://www.gstatic.com/generate_204")]
    pub probe_url: String,
    /// Optional exit-IP metadata URL used when triggering a live probe (`t`).
    #[arg(long)]
    pub exit_url: Option<String>,
    /// Probe timeout in milliseconds (`t`).
    #[arg(long, default_value_t = 4000)]
    pub timeout_ms: u64,
}

#[cfg(target_os = "ios")]
pub(crate) fn run(_args: TuiArgs) -> Result<Option<Value>, String> {
    Err("interactive TUI is not supported on iOS; use controller API".into())
}

// Text identifies a destination even before there are any samples to plot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TitleInk {
    Policies,
    Requests,
    Rules,
    Dns,
    Nodes,
    Subscriptions,
    Trace,
    Diagnostics,
}

impl TitleInk {
    pub(crate) const UPLOAD: Self = Self::Rules;
    pub(crate) const DOWNLOAD: Self = Self::Requests;

    pub(crate) fn breakdown(by: crate::live_cli::Breakdown) -> Self {
        use crate::live_cli::Breakdown;
        match by {
            Breakdown::Policy => Self::Policies,
            Breakdown::Node => Self::Nodes,
            Breakdown::Exit => Self::Trace,
        }
    }
}

// The inline picker and the fullscreen dashboard use different terminal backends,
// but must agree on display cells, light/dark detection and indexed colors.
#[cfg(not(target_os = "ios"))]
pub(crate) mod terminal_ui {
    use ratatui::{style::Style, text::Span};
    use cn_client::RuntimeSnapshotV2;
    use serde_json::Value;

    pub(crate) enum Tool<'a> {
        Profile(&'a std::path::Path),
        Certificate(&'a std::path::Path),
        Convert(Option<&'a crate::live_cli::LiveClient>),
        Test(Option<&'a crate::live_cli::LiveClient>),
        Capture(Option<&'a crate::live_cli::LiveClient>),
        Diagnostics(&'a RuntimeSnapshotV2),
        Network(&'a crate::live_cli::LiveClient, &'a crate::settings::NetworkFiles),
    }

    pub(crate) enum Link { Back, Probe, Rules, Refresh, DnsCache }

    impl<'a> Tool<'a> {
        pub(crate) fn offline(convert: bool, test: bool, capture: bool, profile: Option<&'a std::path::Path>, ca: Option<&'a std::path::Path>) -> Option<Self> {
            if let Some(path) = ca { Some(Self::Certificate(path)) }
            else if let Some(path) = profile { Some(Self::Profile(path)) }
            else if convert { Some(Self::Convert(None)) }
            else if test { Some(Self::Test(None)) }
            else if capture { Some(Self::Capture(None)) }
            else { None }
        }

        pub(crate) fn shortcut(
            key: crossterm::event::KeyEvent, client: Option<&'a crate::live_cli::LiveClient>, snapshot: &'a RuntimeSnapshotV2,
            files: &'a crate::settings::NetworkFiles,
        ) -> Option<Self> {
            use crossterm::event::{KeyCode, KeyModifiers};
            match key.code {
                KeyCode::F(1) => Some(Self::Capture(client)),
                KeyCode::F(9) => Some(Self::Convert(client)),
                KeyCode::F(11) => Some(Self::Test(client)),
                KeyCode::Char('d' | 'D') if key.modifiers == KeyModifiers::CONTROL => Some(Self::Diagnostics(snapshot)),
                KeyCode::Char('e' | 'E') if key.modifiers == KeyModifiers::CONTROL => Some(Self::Network(client?, files)),
                _ => None,
            }
        }

        pub(crate) fn run(self, draw: impl FnMut(&[(crate::conversion_ui::Ink, String)], usize) -> Result<(), String>) -> Result<Link, String> {
            match self {
                Self::Capture(client) => crate::capture::ui::run(client, draw)?,
                Self::Test(client) => return crate::dns_lab_ui::run(client, draw),
                Self::Convert(client) => crate::conversion_ui::run(client, draw)?,
                Self::Profile(path) => crate::source_ui::run(path, draw)?,
                Self::Certificate(path) => crate::certificate_ui::run(path, draw)?,
                Self::Diagnostics(snapshot) => diagnostics(snapshot, draw)?,
                Self::Network(client, files) => return crate::network_ui::run(client, Some(files), draw),
            }
            Ok(Link::Back)
        }
    }

    fn diagnostics(snapshot: &RuntimeSnapshotV2, mut draw: impl FnMut(&[(crate::conversion_ui::Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
        use crate::conversion_ui::Ink;
        use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
        let mut offset: usize = 0;
        loop {
            let (cols, rows) = crossterm::terminal::size().map_err(|e| e.to_string())?;
            let w = usize::from(cols.saturating_sub(1));
            let h = usize::from(rows.saturating_sub(1));
            let count = h.saturating_sub(3);
            offset = offset.min(snapshot.events.len().saturating_sub(count));
            let mut lines = vec![
                (Ink::Title(super::TitleInk::Diagnostics), " // RUNTIME DIAGNOSTICS 运行诊断".into()),
                (Ink::Text, format!(" 最近快照 │ {} │ Recent events: {}", snapshot.takeover.guard().label(), snapshot.events.len())),
            ];
            lines.extend(snapshot.events.iter().rev().skip(offset).take(count).map(|ev| {
                let text = format!(" #{} {:?} {} - {}", ev.seq, ev.kind, ev.subject, ev.detail);
                (Ink::Detail, truncate_to_cols(&text, w))
            }));
            lines.push((Ink::Help, " PgUp/PgDn 翻页  Home 首屏  Esc 返回".into()));
            lines.truncate(h);
            draw(&lines, w)?;
            let Event::Key(key) = event::read().map_err(|e| e.to_string())? else { continue };
            if key.kind != KeyEventKind::Press { continue; }
            match key.code {
                KeyCode::PageUp => offset = offset.saturating_sub(count),
                KeyCode::PageDown => offset = offset.saturating_add(count),
                KeyCode::Home => offset = 0,
                KeyCode::Esc => return Ok(()),
                KeyCode::Char('c' | 'C') if key.modifiers.contains(KeyModifiers::CONTROL) => return Ok(()),
                _ => (),
            }
        }
    }

    // Keep optional controller extensions alongside the typed view of the same poll.
    pub struct Sample {
        pub typed: RuntimeSnapshotV2,
        pub raw: Value,
    }

    impl From<RuntimeSnapshotV2> for Sample {
        fn from(typed: RuntimeSnapshotV2) -> Self {
            let raw = serde_json::to_value(&typed).unwrap_or(Value::Null);
            Self { typed, raw }
        }
    }

    impl TryFrom<Value> for Sample {
        type Error = serde_json::Error;

        fn try_from(raw: Value) -> Result<Self, Self::Error> {
            let typed = serde_json::from_value(raw.clone())?;
            Ok(Self { typed, raw })
        }
    }

    pub fn feature_keys(cols: usize) -> &'static str {
        match cols {
            108.. if cfg!(target_os = "linux") => " 普通功能 F6 路由 │ 增强功能 Ctrl+E 网络增强 / F5 TUN / F10 DNS 缓存 │ F11 测试 │ F1 抓包 │ Ctrl+D 诊断",
            96.. => " 普通功能 F6 路由 │ 增强功能 Ctrl+E 网络增强 / F10 DNS 缓存 │ F11 测试 │ F1 抓包 │ Ctrl+D 诊断",
            68.. => " 普通 F6 路由 │ Ctrl+E 网络增强 │ F11 测试 │ F1 抓包 │ Ctrl+D 诊断",
            46.. => " Ctrl+E 网络增强 F11 测试 F1 抓包 Ctrl+D 诊断",
            34.. => " Ctrl+E 增强  F11 测试  F1 抓包",
            _ => " F11 测试 │ F1 抓包",
        }
    }

    pub fn takeover_keys(cols: usize) -> &'static str {
        if cols >= 100 {
            "F3/F4/F5 端口/系统/增强模式（TUN）"
        } else {
            "F3/F4/F5 端口/系统/TUN"
        }
    }

    pub fn rule_line(snapshot: &RuntimeSnapshotV2, sampled: bool, index: usize) -> String {
        let hits = sampled.then(|| snapshot.rule_hits.get(&index).copied().unwrap_or(0));
        let mut label = format!("命中 {}", crate::live_cli::optional_count(hits));
        if let Some(kind) = snapshot.rule_kinds.get(&index) {
            label.push_str(&format!(" │ {kind}"));
        }
        if let Some(target) = snapshot.rule_targets.get(&index) {
            label.push_str(&format!(" → {target}"));
        }
        label
    }

    // Keep the insertion point in view; never slice through a combining sequence.
    pub fn query_tail(query: &str, cells: usize) -> &str {
        let span = Span::raw(query);
        let mut width = span.width();
        let mut start = 0;
        for g in span.styled_graphemes(Style::default()) {
            if width <= cells {
                break;
            }
            width -= Span::raw(g.symbol).width();
            start += g.symbol.len();
        }
        &query[start..]
    }

    // A durable change is only confirmable when its entire review fits. Unlike a
    // status line it must not silently abbreviate two similar group/member names.
    pub fn review_rows(note: &str, cells: usize, limit: usize) -> Option<Vec<String>> {
        if limit == 0 || note.chars().any(char::is_control) {
            return None;
        }
        let mut rows = Vec::new();
        let mut line = String::new();
        let mut used = 0;
        for g in Span::raw(note).styled_graphemes(Style::default()) {
            let width = Span::raw(g.symbol).width();
            if width > cells {
                return None;
            }
            if used + width > cells {
                rows.push(std::mem::take(&mut line));
                if rows.len() == limit {
                    return None;
                }
                used = 0;
            }
            line.push_str(g.symbol);
            used += width;
        }
        rows.push(line);
        Some(rows)
    }

    fn clip(text: &str, cells: usize, gutter: usize) -> (String, usize) {
        if cells <= gutter {
            return (String::new(), cells);
        }
        let span = Span::raw(text);
        let mut out = String::with_capacity(cells);
        let mut left = cells - gutter;
        let mut last = (0, 0);
        for g in span.styled_graphemes(Style::default()) {
            if g.symbol.chars().any(char::is_control) {
                continue;
            }
            let width = Span::raw(g.symbol).width();
            if width == 0 {
                continue;
            }
            if width > left {
                // An exact fit needs no ellipsis. Only reclaim the last whole
                // grapheme once we know another printable one follows it.
                if left == 0 {
                    out.truncate(last.0);
                    left = last.1;
                }
                out.push('…');
                left -= 1;
                break;
            }
            last = (out.len(), width);
            out.push_str(g.symbol);
            left -= width;
        }
        (out, left + gutter)
    }

    pub fn truncate_to_cols(text: &str, cells: usize) -> String {
        clip(text, cells, 0).0
    }

    fn padded(text: &str, cells: usize, gutter: usize) -> String {
        let (mut out, left) = clip(text, cells, gutter);
        out.extend(std::iter::repeat_n(' ', left));
        out
    }

    pub fn field(text: &str, cells: usize) -> String {
        padded(text, cells, 0)
    }

    // A non-final column owns its gutter, including when the value fits exactly.
    pub fn column(text: &str, cells: usize) -> String {
        padded(text, cells, 1)
    }

    type Rgb = (u8, u8, u8);

    fn xterm(i: u8) -> Rgb {
        if i >= 232 {
            let v = 8 + 10 * (i - 232);
            return (v, v, v);
        }
        let k = usize::from(i - 16);
        let levels = [0, 95, 135, 175, 215, 255];
        (levels[k / 36], levels[k / 6 % 6], levels[k % 6])
    }

    pub struct Palette<C> {
        pub paper: C,
        pub panel: C,
        pub muted: C,
        pub text: C,
        pub command: C,
        pub command_text: C,
        pub signal: C,
        pub signal_text: C,
        pub title: [C; 8],
        pub command_title: [C; 8],
        pub data: [C; 8],
    }

    impl<C: Copy> Palette<C> {
        pub fn detect(rgb: fn(u8, u8, u8) -> C, indexed: fn(u8) -> C) -> Option<Self> {
            if std::env::var_os("NO_COLOR").is_some()
                || std::env::var("TERM").as_deref() == Ok("dumb")
            {
                return None;
            }
            let term = std::env::var("COLORTERM").unwrap_or_default().to_ascii_lowercase();
            let bg = std::env::var("COLORFGBG")
                .ok()
                .and_then(|s| s.rsplit(';').next()?.trim().parse::<u8>().ok());
            let light = match bg.unwrap_or(0) {
                7 | 9..=15 => true,
                0..=15 => false,
                i => {
                    let (r, g, b) = xterm(i);
                    299 * u32::from(r) + 587 * u32::from(g) + 114 * u32::from(b) >= 128_000
                }
            };
            Some(Self::build(
                term.contains("truecolor") || term.contains("24bit"),
                light,
                rgb,
                indexed,
            ))
        }

        pub fn build(
            truecolor: bool,
            light: bool,
            rgb: fn(u8, u8, u8) -> C,
            indexed: fn(u8) -> C,
        ) -> Self {
            let color = |(r, g, b): Rgb| {
                if truecolor {
                    return rgb(r, g, b);
                }
                // Skip the user's configurable ANSI slots. Resolve each token once.
                let sq = |a: u8, z: u8| i32::from(a.abs_diff(z)).pow(2);
                indexed(
                    (16..=255)
                        .min_by_key(|&i| {
                            let (x, y, z) = xterm(i);
                            sq(r, x) + sq(g, y) + sq(b, z)
                        })
                        .unwrap_or(16),
                )
            };
            // TitleInk order. Graphite bars stay dark even on light paper.
            let command_title = [
                (144, 181, 255), (86, 213, 216), (255, 170, 101), (255, 133, 183),
                (120, 222, 173), (190, 163, 255), (224, 190, 130), (176, 192, 208),
            ].map(color);
            let title = if light {
                [
                    (34, 86, 174), (0, 108, 113), (149, 68, 9), (158, 32, 88),
                    (23, 104, 67), (99, 61, 169), (121, 88, 24), (68, 86, 104),
                ].map(color)
            } else {
                command_title
            };
            // cn_client::series order, shared with Linux and its tray.
            let data = if light {
                [
                    (26, 154, 159), (210, 54, 122), (217, 112, 26), (62, 123, 250),
                    (46, 158, 104), (132, 87, 240), (168, 133, 64), (110, 122, 136),
                ]
            } else {
                [
                    (46, 196, 201), (230, 74, 140), (255, 138, 42), (90, 140, 255),
                    (91, 214, 154), (155, 107, 255), (201, 168, 106), (125, 138, 153),
                ]
            };
            Self {
                paper: color(if light { (246, 245, 240) } else { (21, 22, 28) }),
                panel: color(if light { (255, 255, 255) } else { (29, 31, 39) }),
                muted: color(if light { (94, 90, 96) } else { (169, 173, 184) }),
                text: color(if light { (30, 32, 39) } else { (236, 237, 239) }),
                command: color(if light { (51, 53, 61) } else { (44, 47, 59) }),
                command_text: color((236, 237, 239)),
                // signal-frame.css is the final layer after endfield.css §15.
                signal: color(if light { (229, 223, 25) } else { (214, 209, 25) }),
                signal_text: color((22, 22, 22)),
                title,
                command_title,
                data: data.map(color),
            }
        }
    }
}

#[cfg(not(target_os = "ios"))]
mod imp {
    use super::terminal_ui::{column, query_tail, review_rows, rule_line, takeover_keys, Link, Palette, Sample, Tool};
    use super::{TitleInk, TuiArgs, NON_TTY_TUI_HINT};
    use crate::live_cli::{
        block_on_cli, daily_window, dns_report, format_bytes, format_rate,
        format_total, mode_label, network_scope_label, node_exit, optional_count, probe_reading, sample_age, share, sparkline, success_rate,
        traffic_chart, Breakdown, ControllerPreview, LiveClient, NodeExit, NodeFilter, UNSAMPLED as NA, UNSAVED_TRAFFIC,
    };
    use cn_client::{series, ConnectionSnapshotV2, RouteTraceV2, RuntimeSnapshotV2};
    use crossterm::{
        cursor::{Hide, Show},
        event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
        execute,
        terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
    };
    use ratatui::{
        backend::CrosstermBackend,
        layout::{Constraint, Direction, Layout, Rect},
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
        Frame, Terminal,
    };
    use serde_json::Value;
    use std::{
        io::{self, IsTerminal},
        sync::Once,
        time::{Duration, Instant},
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum TuiPane {
        Home,
        Traffic,
        Groups,
        Nodes,
        Connections,
        TraceEvents,
        Config,
        Requests,
        Advanced,
        Settings,
    }

    const PAGES: [(TuiPane, &str); 6] = [
        (TuiPane::Home, "首页"),
        (TuiPane::Groups, "策略"),
        (TuiPane::Connections, "连接"),
        (TuiPane::Config, "配置"),
        (TuiPane::Advanced, "网络增强"),
        (TuiPane::Settings, "偏好"),
    ];

    impl TuiPane {
        fn ink(self) -> TitleInk {
            match self {
                Self::Home | Self::Traffic | Self::Connections | Self::Requests => TitleInk::Requests,
                Self::Groups => TitleInk::Policies,
                Self::Nodes => TitleInk::Nodes,
                Self::Config => TitleInk::Subscriptions,
                Self::TraceEvents | Self::Advanced => TitleInk::Trace,
                Self::Settings => TitleInk::Diagnostics,
            }
        }

        fn page(self) -> usize {
            match self {
                Self::Home | Self::Traffic => 0,
                Self::Groups | Self::Nodes => 1,
                Self::Connections | Self::TraceEvents => 2,
                Self::Config | Self::Requests => 3,
                Self::Advanced => 4,
                Self::Settings => 5,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum ConnSort {
        Rate,
        TotalBytes,
        Age,
    }

    impl ConnSort {
        fn next(self) -> Self {
            match self {
                Self::Rate => Self::TotalBytes,
                Self::TotalBytes => Self::Age,
                Self::Age => Self::Rate,
            }
        }

        fn label(self) -> &'static str {
            match self {
                Self::Rate => "速率",
                Self::TotalBytes => "流量",
                Self::Age => "连接时长",
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum TuiAction {
        None,
        Quit,
        #[cfg(target_os = "linux")]
        DesktopTakeover(u8),
        SelectGroup { group: String, member: String },
        ProbeTarget(String),
        CloseConnection(u64),
        TraceConnection(u64),
    }

    use theme::{border_style, Theme};

    pub(crate) struct TuiState {
        raw: Value,
        theme: Theme,
        overview_page: usize,
        diagnostics_page: usize,
        breakdown: Breakdown,
        week: bool,
        rule_idx: usize,
        rule_filter: Option<usize>,
        request_rule: Option<usize>,
        request_page: usize,
        trace_scroll: usize,
        filter_before: String,
        pub snapshot: RuntimeSnapshotV2,
        pub endpoint: String,
        pub connected: bool,
        pub last_error: Option<String>,
        pub status_note: String,
        pub pane: TuiPane,
        pub group_idx: usize,
        pub node_idx: usize,
        node_filter: NodeFilter,
        pub conn_idx: usize,
        pub sort: ConnSort,
        pub filter_editing: bool,
        pub filter_query: String,
        pub active_trace: Option<RouteTraceV2>,
    }

    impl TuiState {
        pub(crate) fn new(sample: impl Into<Sample>, endpoint: String) -> Self {
            let Sample {
                typed: snapshot,
                raw,
            } = sample.into();
            let mut st = Self {
                raw,
                theme: Theme::detect(),
                overview_page: 0,
                diagnostics_page: 0,
                breakdown: Breakdown::Policy,
                week: false,
                rule_idx: 0,
                rule_filter: None,
                request_rule: None,
                request_page: 0,
                trace_scroll: 0,
                filter_before: String::new(),
                snapshot,
                endpoint,
                connected: true,
                last_error: None,
                status_note: "就绪".to_owned(),
                pane: TuiPane::Home,
                group_idx: 0,
                node_idx: 0,
                node_filter: NodeFilter::All,
                conn_idx: 0,
                sort: ConnSort::Rate,
                filter_editing: false,
                filter_query: String::new(),
                active_trace: None,
            };
            st.clamp_indices();
            st
        }

        pub(crate) fn update_snapshot(&mut self, sample: impl Into<Sample>) {
            let Sample { typed: snap, raw } = sample.into();
            self.raw = raw;
            let selected = self.filtered_connections().get(self.conn_idx).map(|c| c.id);
            self.snapshot = snap;
            self.rule_idx = self.rule_idx.min(self.snapshot.rule_count.saturating_sub(1) as usize);
            if !self.snapshot.capabilities.traffic_history && self.pane == TuiPane::Traffic {
                self.pane = TuiPane::Home;
            }
            if !self.snapshot.capabilities.requests && self.pane == TuiPane::Requests {
                self.pane = TuiPane::Config;
                self.request_rule = None;
                self.request_page = 0;
            }
            self.connected = true;
            self.last_error = None;
            self.clamp_indices();
            if let Some(index) = self
                .filtered_connections()
                .iter()
                .position(|c| Some(c.id) == selected)
            {
                self.conn_idx = index;
            } else {
                self.trace_scroll = 0;
                self.active_trace = None;
            }
        }

        pub(crate) fn mark_disconnected(&mut self, err: String) {
            self.connected = false;
            self.last_error = Some(err);
        }

        pub(crate) fn ordered_groups(&self) -> Vec<String> {
            let mut out = Vec::new();
            for g in &self.snapshot.group_order {
                if self.snapshot.groups.contains_key(g) {
                    out.push(g.clone());
                }
            }
            for g in self.snapshot.groups.keys() {
                if !out.iter().any(|x| x == g) {
                    out.push(g.clone());
                }
            }
            out
        }

        pub(crate) fn selected_group_name(&self) -> Option<String> {
            let groups = self.ordered_groups();
            groups.get(self.group_idx).cloned()
        }

        pub(crate) fn current_candidates(&self) -> Vec<String> {
            self.selected_group_name()
                .and_then(|g| self.snapshot.groups.get(&g))
                .map(|g| g.all.iter().filter(|name| self.node_filter == NodeFilter::All ||
                    self.node_filter.matches(name, &self.raw["nodes"][name.as_str()], self.snapshot.sampled_unix_ms))
                    .cloned().collect())
                .unwrap_or_default()
        }

        pub(crate) fn filtered_connections(&self) -> Vec<ConnectionSnapshotV2> {
            let q = self.filter_query.trim().to_ascii_lowercase();
            let mut list: Vec<ConnectionSnapshotV2> = self
                .snapshot
                .connections
                .iter()
                .filter(|c| {
                    if self.rule_filter.is_some() && c.rule_index != self.rule_filter {
                        return false;
                    }
                    if q.is_empty() {
                        return true;
                    }
                    c.host.to_ascii_lowercase().contains(&q)
                        || c.network.to_ascii_lowercase().contains(&q)
                        || c.rule.to_ascii_lowercase().contains(&q)
                        || c.selected_node.as_ref().is_some_and(|n| n.to_ascii_lowercase().contains(&q))
                        || c.destination_ip
                            .as_deref()
                            .is_some_and(|ip| ip.to_ascii_lowercase().contains(&q))
                        || c.chains
                            .iter()
                            .any(|hop| hop.to_ascii_lowercase().contains(&q))
                })
                .cloned()
                .collect();

            list.sort_by(|a, b| match self.sort {
                ConnSort::Rate => (b.download_bps.saturating_add(b.upload_bps))
                    .cmp(&(a.download_bps.saturating_add(a.upload_bps)))
                    .then_with(|| b.download.cmp(&a.download))
                    .then_with(|| a.id.cmp(&b.id)),
                ConnSort::TotalBytes => (b.download.saturating_add(b.upload))
                    .cmp(&(a.download.saturating_add(a.upload)))
                    .then_with(|| a.id.cmp(&b.id)),
                ConnSort::Age => a.started_unix_ms.cmp(&b.started_unix_ms),
            });
            list
        }

        fn clamp_indices(&mut self) {
            let g_len = self.ordered_groups().len();
            if g_len == 0 {
                self.group_idx = 0;
            } else if self.group_idx >= g_len {
                self.group_idx = g_len - 1;
            }

            let n_len = self.current_candidates().len();
            if n_len == 0 {
                self.node_idx = 0;
            } else if self.node_idx >= n_len {
                self.node_idx = n_len - 1;
            }

            let c_len = self.filtered_connections().len();
            if c_len == 0 {
                self.conn_idx = 0;
            } else if self.conn_idx >= c_len {
                self.conn_idx = c_len - 1;
            }
        }

        pub(crate) fn handle_key(&mut self, key: KeyEvent) -> TuiAction {
            if key.kind != KeyEventKind::Press {
                return TuiAction::None;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
            {
                return TuiAction::Quit;
            }

            if self.filter_editing {
                match key.code {
                    KeyCode::Esc | KeyCode::Enter => {
                        if key.code == KeyCode::Esc {
                            self.filter_query = std::mem::take(&mut self.filter_before);
                            self.clamp_indices();
                        }
                        self.filter_editing = false;
                        self.pane = TuiPane::Connections;
                    }
                    KeyCode::Char('u' | 'U') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        self.filter_query.clear();
                        self.conn_idx = 0;
                    }
                    KeyCode::Backspace => {
                        self.filter_query.pop();
                        self.clamp_indices();
                    }
                    KeyCode::Char(ch) if !ch.is_control() && !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                        if self.filter_query.len() < 64 {
                            self.filter_query.push(ch);
                            self.clamp_indices();
                        }
                    }
                    _ => {}
                }
                return TuiAction::None;
            }

            match key.code {
                #[cfg(target_os = "linux")]
                KeyCode::F(n @ 3..=5) => TuiAction::DesktopTakeover(n),
                KeyCode::Char('q') | KeyCode::Char('Q') => TuiAction::Quit,
                KeyCode::Char('v') if self.pane == TuiPane::Home && self.snapshot.capabilities.traffic_history => {
                    self.pane = TuiPane::Traffic;
                    self.overview_page = 0;
                    TuiAction::None
                }
                KeyCode::Char('v') | KeyCode::Esc if self.pane == TuiPane::Traffic => {
                    self.pane = TuiPane::Home;
                    self.overview_page = 0;
                    TuiAction::None
                }
                KeyCode::Char('w') if self.pane == TuiPane::Traffic => {
                    self.week = !self.week;
                    self.overview_page = 0;
                    TuiAction::None
                }
                KeyCode::Char('b') if self.pane.page() == 0 => {
                    self.breakdown = match self.breakdown {
                        Breakdown::Policy => Breakdown::Node,
                        Breakdown::Node => Breakdown::Exit,
                        Breakdown::Exit => Breakdown::Policy,
                    };
                    self.overview_page = 0;
                    TuiAction::None
                }
                KeyCode::PageUp | KeyCode::PageDown | KeyCode::Home if self.pane == TuiPane::Advanced => {
                    self.diagnostics_page = match key.code {
                        KeyCode::PageUp => self.diagnostics_page.saturating_sub(1),
                        KeyCode::PageDown => self.diagnostics_page.saturating_add(1),
                        _ => 0,
                    };
                    TuiAction::None
                }
                KeyCode::Char('p') if self.pane == TuiPane::Config && self.snapshot.capabilities.requests => {
                    self.request_rule = (self.snapshot.rule_count > 0).then_some(self.rule_idx);
                    self.request_page = 0;
                    self.pane = TuiPane::Requests;
                    TuiAction::None
                }
                KeyCode::Esc if self.pane == TuiPane::Requests => {
                    self.pane = TuiPane::Config;
                    TuiAction::None
                }
                KeyCode::Char('r') if self.pane == TuiPane::Requests => {
                    self.request_rule = None;
                    self.request_page = 0;
                    TuiAction::None
                }
                KeyCode::PageUp | KeyCode::PageDown | KeyCode::Home if self.pane == TuiPane::Requests => {
                    self.request_page = match key.code {
                        KeyCode::PageUp => self.request_page.saturating_sub(1),
                        KeyCode::PageDown => self.request_page.saturating_add(1),
                        _ => 0,
                    };
                    TuiAction::None
                }
                KeyCode::Home | KeyCode::End if self.pane == TuiPane::Config => {
                    self.rule_idx = if key.code == KeyCode::End { self.snapshot.rule_count.saturating_sub(1) as usize } else { 0 };
                    TuiAction::None
                }
                KeyCode::Char('r') if self.pane.page() == 2 => {
                    self.rule_filter = None;
                    self.conn_idx = 0;
                    self.active_trace = None;
                    self.trace_scroll = 0;
                    TuiAction::None
                }
                KeyCode::PageDown if self.pane.page() == 0 => {
                    self.overview_page = self.overview_page.saturating_add(1);
                    TuiAction::None
                }
                KeyCode::PageUp if self.pane.page() == 0 => {
                    self.overview_page = self.overview_page.saturating_sub(1);
                    TuiAction::None
                }
                KeyCode::Home if self.pane.page() == 0 => {
                    self.overview_page = 0;
                    TuiAction::None
                }
                KeyCode::Char(ch @ '1'..='6') => {
                    self.pane = PAGES[(ch as u8 - b'1') as usize].0;
                    TuiAction::None
                }
                KeyCode::Tab => {
                    self.pane = PAGES[(self.pane.page() + 1) % PAGES.len()].0;
                    TuiAction::None
                }
                KeyCode::BackTab => {
                    self.pane = PAGES[(self.pane.page() + PAGES.len() - 1) % PAGES.len()].0;
                    TuiAction::None
                }
                KeyCode::Char('/') => {
                    self.filter_before.clone_from(&self.filter_query);
                    self.filter_editing = true;
                    self.pane = TuiPane::Connections;
                    TuiAction::None
                }
                KeyCode::Char('s') | KeyCode::Char('S') if self.pane.page() == 2 => {
                    self.sort = self.sort.next();
                    self.clamp_indices();
                    self.status_note = format!("已按{}排序", self.sort.label());
                    TuiAction::None
                }
                KeyCode::Char('t' | 'T') if self.pane.page() == 2 => self.request_trace(),
                KeyCode::F(12) if self.pane.page() == 1 => {
                    self.node_filter = self.node_filter.next();
                    self.node_idx = 0;
                    self.pane = TuiPane::Nodes;
                    self.status_note = format!("节点筛选：{}", self.node_filter.label());
                    TuiAction::None
                }
                KeyCode::Char('t' | 'T') if self.pane.page() == 1 => {
                    let target = if self.pane == TuiPane::Nodes {
                        let Some(member) = self.current_candidates().get(self.node_idx).cloned() else {
                            self.status_note = "没有匹配的成员，未发起探测".into();
                            return TuiAction::None;
                        };
                        Some(member).filter(|n| !matches!(n.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
                    } else {
                        None
                    }
                    .or_else(|| self.selected_group_name());
                    match target {
                        Some(t) => TuiAction::ProbeTarget(t),
                        None => TuiAction::None,
                    }
                }
                KeyCode::Char('x') | KeyCode::Char('c') if self.pane.page() == 2 => {
                    let conns = self.filtered_connections();
                    if let Some(c) = conns.get(self.conn_idx) {
                        TuiAction::CloseConnection(c.id)
                    } else {
                        TuiAction::None
                    }
                }
                KeyCode::Left | KeyCode::Char('h') | KeyCode::Esc => {
                    if self.pane == TuiPane::Nodes {
                        self.pane = TuiPane::Groups;
                    } else if self.pane == TuiPane::TraceEvents {
                        self.pane = TuiPane::Connections;
                    }
                    TuiAction::None
                }
                KeyCode::Right | KeyCode::Char('l') => {
                    if self.pane == TuiPane::Groups {
                        self.pane = TuiPane::Nodes;
                    } else if self.pane == TuiPane::Connections {
                        self.trace_scroll = 0;
                        self.pane = TuiPane::TraceEvents;
                    }
                    TuiAction::None
                }
                KeyCode::Home if self.pane == TuiPane::TraceEvents => {
                    self.trace_scroll = 0;
                    TuiAction::None
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    match self.pane {
                        TuiPane::Config => self.rule_idx = self.rule_idx.saturating_sub(1),
                        TuiPane::Groups => {
                            if self.group_idx > 0 {
                                self.group_idx -= 1;
                                self.node_idx = 0;
                                self.clamp_indices();
                            }
                        }
                        TuiPane::Nodes => {
                            if self.node_idx > 0 {
                                self.node_idx -= 1;
                            }
                        }
                        TuiPane::TraceEvents => {
                            self.trace_scroll = self.trace_scroll.saturating_sub(1);
                        }
                        TuiPane::Connections => {
                            if self.conn_idx > 0 {
                                self.conn_idx -= 1;
                            }
                        }
                        _ => {}
                    }
                    TuiAction::None
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    match self.pane {
                        TuiPane::Config => {
                            self.rule_idx = (self.rule_idx + 1).min(self.snapshot.rule_count.saturating_sub(1) as usize);
                        }
                        TuiPane::Groups => {
                            let max = self.ordered_groups().len().saturating_sub(1);
                            if self.group_idx < max {
                                self.group_idx += 1;
                                self.node_idx = 0;
                                self.clamp_indices();
                            }
                        }
                        TuiPane::Nodes => {
                            let max = self.current_candidates().len().saturating_sub(1);
                            if self.node_idx < max {
                                self.node_idx += 1;
                            }
                        }
                        TuiPane::TraceEvents => {
                            let end = trace_rows(self).len().saturating_sub(1);
                            self.trace_scroll = (self.trace_scroll + 1).min(end);
                        }
                        TuiPane::Connections => {
                            let max = self.filtered_connections().len().saturating_sub(1);
                            if self.conn_idx < max {
                                self.conn_idx += 1;
                            }
                        }
                        _ => {}
                    }
                    TuiAction::None
                }
                KeyCode::Enter => match self.pane {
                    TuiPane::Config if self.snapshot.rule_count != 0 => {
                        self.rule_filter = Some(self.rule_idx);
                        self.filter_query.clear();
                        self.conn_idx = 0;
                        self.trace_scroll = 0;
                        self.active_trace = None;
                        self.pane = TuiPane::Connections;
                        TuiAction::None
                    }
                    TuiPane::Groups => {
                        self.pane = TuiPane::Nodes;
                        TuiAction::None
                    }
                    TuiPane::Nodes => {
                        let Some(group) = self.selected_group_name() else {
                            return TuiAction::None;
                        };
                        let Some(member) = self.current_candidates().get(self.node_idx).cloned()
                        else {
                            return TuiAction::None;
                        };
                        TuiAction::SelectGroup { group, member }
                    }
                    TuiPane::Connections | TuiPane::TraceEvents => self.request_trace(),
                    _ => TuiAction::None,
                },
                _ => TuiAction::None,
            }
        }

        fn request_trace(&mut self) -> TuiAction {
            if let Some(c) = self.filtered_connections().get(self.conn_idx) {
                self.pane = TuiPane::TraceEvents;
                self.trace_scroll = 0;
                self.active_trace = None;
                TuiAction::TraceConnection(c.id)
            } else {
                TuiAction::None
            }
        }
    }

    mod theme {
        use super::{Palette, TitleInk};
        use ratatui::style::{Color, Modifier, Style};

        pub(super) struct Theme {
            pub paper: Style,
            pub panel: Style,
            pub muted: Style,
            pub command: Style,
            pub selected: Style,
            title: [Style; 8],
            command_title: [Style; 8],
            pub data: [Style; 8],
        }

        impl Theme {
            pub(super) fn title(&self, ink: TitleInk) -> Style {
                self.title[ink as usize]
            }

            pub(super) fn bar(&self, ink: TitleInk) -> Style {
                self.command_title[ink as usize]
            }

            pub(super) fn detect() -> Self {
                Self::build(Palette::detect(Color::Rgb, Color::Indexed))
            }

            pub(super) fn build(palette: Option<Palette<Color>>) -> Self {
                let base = Style::default();
                let bold = base.add_modifier(Modifier::BOLD);
                let Some(p) = palette else {
                    return Self {
                        paper: base,
                        panel: base,
                        muted: base,
                        command: bold,
                        selected: bold.add_modifier(Modifier::REVERSED),
                        title: [base; 8],
                        command_title: [bold; 8],
                        data: [base; 8],
                    };
                };
                Self {
                    paper: base.bg(p.paper).fg(p.text),
                    panel: base.bg(p.panel).fg(p.text),
                    muted: base.fg(p.muted),
                    command: bold.bg(p.command).fg(p.command_text),
                    selected: bold.bg(p.signal).fg(p.signal_text),
                    title: p.title.map(|color| base.fg(color)),
                    command_title: p.command_title.map(|color| bold.bg(p.command).fg(color)),
                    data: p.data.map(|color| base.fg(color)),
                }
            }
        }

        pub(super) fn border_style(active: bool) -> Style {
            Style::default().add_modifier(if active {
                Modifier::BOLD
            } else {
                Modifier::DIM
            })
        }
    }

    pub(crate) fn draw_ui(frame: &mut Frame<'_>, state: &TuiState) {
        let area = frame.area();
        frame.render_widget(Block::default().style(state.theme.paper), area);
        if area.width < 12 || area.height < 10 {
            let mode = mode_label(&state.snapshot.mode);
            let prefix = if usize::from(area.width) >= "cn tui []".len() + mode.len() { "cn tui " } else { "" };
            let tiny = Paragraph::new(format!("{prefix}[{mode}]"));
            frame.render_widget(tiny, area);
            return;
        }

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(if area.height < 13 { 2 } else if area.width < 58 { 4 } else { 3 }),
                Constraint::Min(1),
                Constraint::Length(if area.height >= 16 { 3 } else { 2 }),
            ])
            .split(area);

        let mut tabs = Vec::with_capacity(PAGES.len() + 1);
        if area.width >= 68 {
            tabs.push(Span::styled(" // CLASHNEXT   ", state.theme.command));
        }
        for (i, (pane, name)) in PAGES.iter().enumerate() {
            let active = i == state.pane.page();
            if !active && area.width < 28 {
                continue;
            }
            let (text, style) = if active {
                (format!("[{}:{name}]", i + 1), state.theme.selected)
            } else if area.width < 52 {
                (format!(" {} ", i + 1), state.theme.bar(pane.ink()))
            } else {
                (format!(" {}:{name} ", i + 1), state.theme.bar(pane.ink()))
            };
            tabs.push(Span::styled(text, style));
        }
        frame.render_widget(
            Paragraph::new(Line::from(tabs)).style(state.theme.command),
            chunks[0],
        );
        render_header(frame, chunks[1], state);
        render_body(frame, chunks[2], state);
        render_footer(frame, chunks[3], state);
    }


    fn text_of(v: &Value) -> Option<&str> {
        v.as_str().map(str::trim).filter(|s| !s.is_empty())
    }

    fn runtime_state(raw: &Value, status: &str) -> &'static str {
        // A successful controller poll (status=ok) says nothing about the tunnel.
        let value = text_of(&raw["connection_state"])
            .or_else(|| text_of(&raw["connection"]["state"]))
            .unwrap_or(status);
        match value.trim().to_ascii_lowercase().as_str() {
            "off" | "disconnected" | "未连接" => "未连接",
            "connecting" | "正在连接" => "正在连接",
            "on" | "connected" | "已连接" => "已连接",
            "stopping" | "disconnecting" | "正在断开" => "正在断开",
            "failed" | "error" | "连接失败" => "连接失败",
            _ => NA,
        }
    }

    fn protocol_counts(s: &RuntimeSnapshotV2) -> (String, String) {
        let mut tcp = 0usize;
        let mut udp = 0usize;
        for c in &s.connections {
            if c.network.eq_ignore_ascii_case("tcp") {
                tcp += 1;
            } else if c.network.eq_ignore_ascii_case("udp") {
                udp += 1;
            }
        }
        if (tcp + udp) as u64 != s.counts.active_connections as u64
            || tcp + udp != s.connections.len()
        {
            return (NA.into(), NA.into());
        }
        (tcp.to_string(), udp.to_string())
    }

    fn render_header(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let s = &state.snapshot;
        let raw = &state.raw;
        let takeover = text_of(&raw["takeover"]["mode"]).unwrap_or(NA);
        let matches = |name: &str| takeover.eq_ignore_ascii_case(name);
        let scope = if s.takeover.tun_active || matches("tun") {
            "增强模式"
        } else if matches("local_port") || matches("local-port") || matches("localport") {
            "仅本地端口"
        } else if matches("system_proxy") || matches("system-proxy") || matches("systemproxy") {
            "系统代理"
        } else {
            takeover
        };
        let phase = match runtime_state(raw, &s.status) {
            NA if s.takeover.mode == cn_client::TakeoverMode::LocalPort && s.takeover.proxy_listening => "端口监听中",
            NA => "连接状态未采样",
            phase => phase,
        };
        let mode = mode_label(&s.mode);
        let status = s.takeover.guard().label();
        // A reachable controller and a bound listener do not mean that traffic
        // is flowing. Never describe the previous snapshot as live on reconnect.
        let command = match rect.width {
            _ if !state.connected => format!(" 上次快照：{status} │ CTRL RECONNECTING │ [{mode}] │ {scope}"),
            100.. => format!(" // {status} │ {phase} │ 模式 [{mode}] │ 接管 {scope} │ CTRL CONNECTED │ {}", state.endpoint),
            58.. => format!(" {status} │ [{mode}] │ {phase} │ {scope}"),
            44.. => format!(" {status} │ [{mode}] │ {phase}"),
            _ => format!(" {status} │ [{mode}]"),
        };
        let mut bar = rect;
        bar.height = 1;
        frame.render_widget(Paragraph::new(command).style(state.theme.command), bar);
        let rect = Rect::new(rect.x, rect.y + 1, rect.width, rect.height.saturating_sub(1));
        let (tcp, udp) = protocol_counts(s);
        let available = s.available_nodes().map_or_else(|| NA.to_owned(), |n| n.to_string());
        let theme = &state.theme;
        let mut counts = Line::from(vec![
            Span::styled(" 规则", theme.title(TitleInk::Rules)),
            Span::raw(format!(" {} │ ", s.rule_count)),
            Span::styled("节点", theme.title(TitleInk::Nodes)),
            Span::raw(format!(" 可用/总 {available}/{}", s.nodes.len())),
        ]);
        let mut lines = Vec::with_capacity(3);
        if rect.width < 58 {
            lines.push(counts);
            counts = Line::from(" ");
        } else {
            counts.push_span(" │ ");
        }
        counts.push_span(Span::styled("活动连接", theme.title(TitleInk::Requests)));
        counts.push_span(format!(" {}  TCP {tcp} / UDP {udp}", s.counts.active_connections));
        lines.push(counts);
        let mut traffic = daily_line(state, " 今日流量").style(theme.muted);
        if rect.width >= 58 {
            traffic.push_span(" │ ");
            traffic.push_span(Span::styled(format!("UP {}", format_rate(s.traffic.up_bps)), theme.title(TitleInk::UPLOAD)));
            traffic.push_span(Span::styled(format!("  DOWN {}", format_rate(s.traffic.down_bps)), theme.title(TitleInk::DOWNLOAD)));
            let history: Vec<u64> = s.traffic.history.iter().map(|p| p.down_bps).collect();
            if !history.is_empty() {
                traffic.push_span(format!("  {}", sparkline(&history)));
            }
        }
        lines.push(traffic);
        frame.render_widget(Paragraph::new(lines).style(state.theme.panel), rect);
    }

    fn push_node_exit(line: &mut Line<'static>, theme: &Theme, exit: &NodeExit<'_>, mismatch: Option<bool>) {
        line.push_span(Span::styled(" ▪ ", theme.data[series::verification(exit.status)]));
        line.push_span(exit.status);
        if exit.status != "已核验" {
            return;
        }
        if let Some(cc) = exit.country() {
            line.push_span(Span::styled(" ■ ", theme.data[series::region(cc)]));
        } else {
            line.push_span(" │ ");
        }
        if mismatch == Some(true) {
            line.push_span(Span::styled("! ", theme.data[series::ORANGE]));
        }
        line.push_span(exit.region_label(mismatch).into_owned());
        if let Some(current) = &exit.current {
            line.push_span(format!(" 出口 {}", current.ip));
        }
    }

    fn exit_rows(state: &TuiState, selected: Option<&str>) -> Rows {
        let s = &state.snapshot;
        let mut counts = [0usize; 4];
        let mut unknown = 0;
        let mut conflicts = 0;
        let mut unconfirmed = 0;
        let mut detail = None;
        for name in s.nodes.keys() {
            let exit = node_exit(&state.raw["nodes"][name.as_str()], s.sampled_unix_ms);
            let statuses = ["已核验", "已过期", "核验失败", "未核验"];
            match statuses.iter().position(|&label| label == exit.status) {
                Some(k) => counts[k] += 1,
                None => unknown += 1,
            }
            let mismatch = exit.mismatch(name);
            match mismatch {
                Some(true) => conflicts += 1,
                Some(false) => (),
                None => unconfirmed += 1,
            }
            if selected == Some(name.as_str()) {
                let mut line = Line::from(format!(" {name} │"));
                push_node_exit(&mut line, &state.theme, &exit, mismatch);
                if let Some(current) = &exit.current {
                    line.push_span(format!(" @{}", current.observed));
                }
                detail = Some(line);
            }
        }
        let values = counts.map(|count| {
            if s.nodes.is_empty() || (unknown > 0 && count == 0) {
                NA.to_owned()
            } else if unknown > 0 {
                format!("≥{count}")
            } else {
                count.to_string()
            }
        });
        let marker = |name: &str| Span::styled(" ▪ ", state.theme.data[series::verification(name)]);
        let mut lines = vec![
            Line::from(vec![marker("已核验"), Span::raw(format!("已核验 {} │", values[0])),
                marker("已过期"), Span::raw(format!("已过期 {}", values[1]))]),
            Line::from(vec![marker("核验失败"), Span::raw(format!("核验失败 {} │", values[2])),
                marker("未核验"), Span::raw(format!("未核验 {}", values[3]))]),
        ];
        if !s.nodes.is_empty() {
            let mut comparison = Line::default();
            if conflicts > 0 {
                comparison.push_span(Span::styled(" ! ", state.theme.data[series::ORANGE]));
                comparison.push_span(format!("出口不符 {conflicts}"));
            } else if unconfirmed == 0 {
                comparison.push_span(" 出口不符 0");
            } else {
                comparison.push_span(" 出口对照");
            }
            comparison.push_span(format!(" │ 未确认 {unconfirmed}"));
            lines.push(comparison);
        }
        if unknown > 0 {
            lines.push(Line::from(format!(" 状态未采样 {unknown}")));
        }
        lines.extend(detail);
        lines
    }

    fn asn(v: &Value) -> Option<String> {
        if let Some(n) = v.as_u64() {
            return (n != 0).then(|| format!("AS{n}"));
        }
        let s = text_of(v)?.to_ascii_uppercase();
        let id = s.strip_prefix("AS").unwrap_or(&s).trim();
        id.parse::<u32>()
            .ok()
            .filter(|&n| n != 0)
            .map(|n| format!("AS{n}"))
    }

    fn verdict(v: &Value) -> String {
        let kind = text_of(&v["kind"]).unwrap_or_default();
        let prefix = match kind {
            "optimized" | "premium" | "优化线路" => "优化线路",
            "ordinary" | "normal" | "普通线路" => "普通线路",
            "subscription" => "订阅标注",
            "dedicated" | "iplc" | "iepl" => "专线（订阅标注）",
            _ => "",
        };
        match text_of(&v["label"]) {
            Some(label) if !prefix.is_empty() && !label.starts_with(prefix) => {
                format!("{prefix} {label}")
            }
            Some(label) => label.into(),
            None if !prefix.is_empty() => prefix.into(),
            None if !kind.is_empty() => kind.into(),
            None => NA.into(),
        }
    }

    fn hop_rows(path: &Value, theme: &Theme) -> Rows {
        let segments = path["segments"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut chain: Vec<String> = Vec::new();
        let mut bands = Vec::new();
        for seg in segments {
            let id = asn(&seg["asn"]).unwrap_or_else(|| NA.into());
            if chain.last() != Some(&id) {
                chain.push(id.clone());
            }
            let style = series::path(text_of(&seg["class"]).unwrap_or_default())
                .map_or_else(Style::default, |i| theme.data[i]);
            let name = text_of(&seg["name"]).unwrap_or(&id);
            let hops = seg["hops"]
                .as_u64()
                .map(|n| n.to_string())
                .unwrap_or_else(|| NA.into());
            let width = seg["hops"].as_u64().unwrap_or(1).clamp(1, 32) as usize;
            bands.push(Span::styled(format!(" {} ", "━".repeat(width)), style));
            bands.push(Span::raw(format!("{name}×{hops} ")));
        }
        let hops = path["hops"]
            .as_u64()
            .map(|n| format!("{n} 跳"))
            .unwrap_or_else(|| NA.into());
        let route = if chain.is_empty() {
            NA.to_owned()
        } else {
            chain.join(" › ")
        };
        let mut rows = vec![Line::from(format!(
            " {hops} │ {route} │ {}",
            verdict(&path["verdict"])
        ))];
        if let Some(ttl) = path["silent_tail_from"].as_u64() {
            rows.push(Line::from(format!(" 第 {ttl} 跳起无响应")));
        } else if let Some(ttl) = path["silent_from"].as_u64() {
            rows.push(Line::from(format!(" 第 {ttl} 跳首次无响应")));
        }
        if !bands.is_empty() {
            rows.push(Line::from(bands));
        }
        rows.push(Line::from(
            " 跳   地址              ASN        RTT        网络 / 类型",
        ));
        let details = path["details"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        if details.is_empty() {
            rows.push(Line::from(NA));
        }
        for hop in details {
            let ttl = hop["ttl"]
                .as_u64()
                .map(|n| n.to_string())
                .unwrap_or_else(|| NA.into());
            let addr = text_of(&hop["addr"]).unwrap_or("*");
            if matches!(addr, "*" | "* * *" | "-") {
                rows.push(Line::from(format!(" {ttl:<4} * * *")));
                continue;
            }
            let id = asn(&hop["asn"]).unwrap_or_else(|| NA.into());
            let segment = segments
                .iter()
                .find(|seg| asn(&seg["asn"]).as_deref() == Some(id.as_str()));
            let name = segment.and_then(|seg| text_of(&seg["name"])).unwrap_or(NA);
            let class = text_of(&hop["class"])
                .or_else(|| segment.and_then(|seg| text_of(&seg["class"])))
                .unwrap_or(NA);
            let rtt = hop["rtt_ms"]
                .as_f64()
                .filter(|n| *n >= 0.0)
                .map(|n| format!("{n:.1}ms"))
                .unwrap_or_else(|| NA.into());
            let color = series::path(class).map_or_else(Style::default, |i| theme.data[i]);
            rows.push(Line::from(vec![Span::styled("▪", color), Span::raw(format!(
                "{ttl:<4} {addr:<17} {id:<10} {rtt:<10} {name} / {class}"
            ))]));
        }
        rows
    }

    fn path_rows(state: &TuiState, preferred: Option<&str>) -> (String, Rows) {
        let nodes = &state.raw["nodes"];
        let has_path = |n: &Value| n["path"].as_object().is_some_and(|o| !o.is_empty());
        let chosen = preferred
            .filter(|name| has_path(&nodes[*name]))
            .or_else(|| {
                nodes
                    .as_object()?
                    .iter()
                    .find(|(_, n)| has_path(n))
                    .map(|(name, _)| name.as_str())
            });
        let Some(name) = chosen else {
            return ("网络路径".into(), vec![Line::from("未探测")]);
        };
        let label = if preferred.is_some() && Some(name) != preferred {
            "其他节点 "
        } else {
            ""
        };
        (
            format!("网络路径 / {label}{name}"),
            hop_rows(&nodes[name]["path"], &state.theme),
        )
    }

    type Rows = Vec<Line<'static>>;

    fn home_grid(rect: Rect) -> [Rect; 5] {
        let wide = rect.width >= 100;
        let slots = if wide { 3 } else { 5 };
        let h = rect.height / slots;
        let row = |i: u16| Rect::new(rect.x, rect.y + h * i, rect.width, h);
        let pair = |i: u16| {
            if !wide {
                return (row(2 * i), row(2 * i + 1));
            }
            let r = row(i);
            let w = r.width / 2;
            (
                Rect::new(r.x, r.y, w, h),
                Rect::new(r.x + w, r.y, r.width - w, h),
            )
        };
        let (a, b) = pair(0);
        let (c, d) = pair(1);
        let mut path = row(slots - 1);
        path.height += rect.height % slots;
        [a, b, c, d, path]
    }

    fn panel(frame: &mut Frame<'_>, r: Rect, name: &str, ink: Style, mut lines: Rows, page: usize) {
        if r.height == 0 || r.width == 0 {
            return;
        }
        if lines.is_empty() {
            lines.push(Line::from(NA));
        }
        let size = usize::from(r.height.saturating_sub(1)).max(1);
        let pages = lines.len().div_ceil(size);
        let p = page % pages;
        let title = if pages > 1 {
            format!(" // {name}  {}/{pages} ", p + 1)
        } else {
            format!(" // {name} ")
        };
        let block = Block::default().borders(Borders::TOP).title(Span::styled(title, ink));
        let visible: Rows = lines.into_iter().skip(p * size).take(size).collect();
        if r.height == 1 {
            let mut line = Line::from(Span::styled(format!("{name} │ "), ink));
            if let Some(value) = visible.into_iter().next() {
                line.spans.extend(value.spans);
            }
            frame.render_widget(Paragraph::new(line), r);
        } else {
            frame.render_widget(Paragraph::new(visible).block(block), r);
        }
    }

    // Runtime chains are leaf first. A later profile may no longer contain this node.
    fn outbound(c: &ConnectionSnapshotV2) -> Option<&str> {
        c.chains.first().map(String::as_str)
    }

    fn route_rows(c: &ConnectionSnapshotV2, theme: &Theme) -> Rows {
        let fallback = match c.fallback_reason.as_deref() {
            Some("candidate_failed") => "候选节点失败 (candidate_failed)",
            Some(reason) => reason,
            None => "—",
        };
        let mut rows = vec![
            Line::from(format!("所选节点: {}", c.selected_node.as_deref().unwrap_or(NA))),
            Line::from(format!("实际出站: {}", outbound(c).unwrap_or(NA))),
            Line::from(format!("回退原因: {fallback}")),
        ];
        let cc = c.exit_observation.as_ref().and_then(|obs| obs.country_code.as_deref());
        let measured = match &c.exit_observation {
            Some(obs) => format!("连接时出口: {} {} {} @{}", obs.exit_ip,
                cc.unwrap_or("出口未确认"), obs.asn.as_deref().unwrap_or(NA), obs.observed_unix_ms),
            None => "连接时出口: 出口未确认".into(),
        };
        rows.push(Line::from(vec![Span::styled("▪ ", theme.data[cc.map_or(series::SLATE, series::region)]),
            Span::raw(measured)]));
        if !c.chains.is_empty() {
            let mut chain = Line::from("策略链: ");
            for (i, name) in c.chains.iter().rev().enumerate() {
                if i != 0 {
                    chain.push_span(" › ");
                }
                chain.push_span(Span::styled("▪ ", theme.data[series::policy(name)]));
                chain.push_span(name.clone());
            }
            rows.push(chain);
        }
        rows
    }

    // Twenty-two equal-angle cells, clockwise from twelve o'clock. Use the midpoint
    // of each cell; the legend retains exact shares even for sub-cell segments.
    fn ring(rows: &mut Rows, total: u128, parts: impl Iterator<Item = (u128, Style, bool)>) {
        if total == 0 {
            return;
        }
        let mut arc = [None; 22];
        let mut end = 0u128;
        let mut i = 0;
        for (amount, style, unknown) in parts {
            end += amount;
            while i < arc.len() && (2 * i as u128 + 1) * total <= 2 * arc.len() as u128 * end {
                arc[i] = Some((style, if unknown { "░" } else { "█" }));
                i += 1;
            }
        }
        if rows.len() < 5 {
            rows.resize_with(5, Line::default);
        }
        for (row, cells) in rows.iter_mut().zip([
            "   TUVABC   ", " RS      DE ", " Q        F ", " PO      HG ", "   NMLKJI   ",
        ]) {
            let mut line = Line::default();
            for cell in cells.bytes() {
                match cell.checked_sub(b'A').and_then(|n| arc[n as usize]) {
                    Some((style, glyph)) => line.push_span(Span::styled(glyph, style)),
                    None => line.push_span(" "),
                }
            }
            line.spans.append(&mut row.spans);
            *row = line;
        }
    }

    fn combined_traffic(theme: &Theme, heading: Span<'static>) -> Line<'static> {
        Line::from(vec![
            heading,
            Span::raw(" │ "),
            Span::styled("上传", theme.title(TitleInk::UPLOAD)),
            Span::raw("+"),
            Span::styled("下载", theme.title(TitleInk::DOWNLOAD)),
        ])
    }

    fn window_rows(label: String, persisted: bool, width: u16) -> Rows {
        if width < 28 {
            let mut rows: Rows = label.split([' ', '–']).map(|part| Line::from(part.to_owned())).collect();
            if !persisted {
                rows.push(Line::from("最新流量统计"));
                rows.push(Line::from("未保存"));
            }
            return rows;
        }
        let mut line = Line::from(label);
        if !persisted {
            let warning = Span::raw(UNSAVED_TRAFFIC);
            if line.width() + 3 + warning.width() > usize::from(width) {
                return vec![line, Line::from(warning)];
            }
            line.push_span(" │ ");
            line.push_span(warning);
        }
        vec![line]
    }

    fn distribution(state: &TuiState, show_ring: bool, width: u16) -> Rows {
        let Some(d) = &state.snapshot.traffic.daily else {
            return vec![Line::from(NA)];
        };
        let window = daily_window(d, Some(state.snapshot.sampled_unix_ms));
        let mut rows = window_rows(window.label, d.persisted, width);
        rows.extend(breakdown_rows(state, d, show_ring, width));
        rows
    }

    fn breakdown_rows(state: &TuiState, d: &cn_client::DailyTraffic, show_ring: bool, width: u16) -> Rows {
        let total = u128::from(d.uploaded) + u128::from(d.downloaded);
        let mut summary = combined_traffic(&state.theme, Span::raw("合计"));
        summary.push_span(format!(" {}", format_total(total)));
        let mut rows = vec![summary];
        if total == 0 {
            rows.push(Line::from("今日暂无流量"));
            return rows;
        }
        let by = state.breakdown;
        let denominator = Span::raw(format!("分母 {total} B │ 含已结束连接"));
        if rows[0].width() + 3 + denominator.width() <= usize::from(width) {
            rows[0].push_span(" │ ");
            rows[0].push_span(denominator);
        } else {
            rows.push(Line::from(denominator));
        }
        let parts = by.rows(d);
        let mut legend = Vec::with_capacity(parts.len());
        for &(name, bytes, cc) in &parts {
            let style = state.theme.data[by.series(name, cc)];
            legend.push(Line::from(vec![
                Span::styled(" ▪ ", style),
                Span::raw(format!("{:>6}  {:>10}  {name}", share(bytes, total), format_total(bytes))),
            ]));
        }
        if show_ring {
            ring(&mut legend, total, parts.iter().map(|&(name, n, cc)| {
                (n, state.theme.data[by.series(name, cc)], by == Breakdown::Exit && cc.is_none())
            }));
        }
        rows.extend(legend);
        rows
    }

    fn daily_line(state: &TuiState, heading: &'static str) -> Line<'static> {
        let theme = &state.theme;
        let mut line = Line::from(Span::styled(heading, theme.title(TitleInk::Requests)));
        if let Some(d) = &state.snapshot.traffic.daily {
            line.push_span(Span::styled(format!(" ↑{}", format_bytes(d.uploaded)), theme.title(TitleInk::UPLOAD)));
            line.push_span(Span::styled(format!(" ↓{}", format_bytes(d.downloaded)), theme.title(TitleInk::DOWNLOAD)));
        } else {
            line.push_span(format!(" {NA}"));
        }
        line
    }

    fn traffic_rows(state: &TuiState, rect: Rect) -> Rows {
        let t = &state.snapshot.traffic;
        let upload = state.theme.title(TitleInk::UPLOAD);
        let download = state.theme.title(TitleInk::DOWNLOAD);
        let mut rows = vec![
            daily_line(state, "今日流量"),
            Line::from(vec![
                Span::raw("本次运行"),
                Span::styled(format!(" ↑{}", format_bytes(t.bytes_uploaded)), upload),
                Span::styled(format!(" ↓{}", format_bytes(t.bytes_downloaded)), download),
                Span::raw(" │ 实时"),
                Span::styled(format!(" ↑{}", format_rate(t.up_bps)), upload),
                Span::styled(format!(" ↓{}", format_rate(t.down_bps)), download),
            ]),
        ];
        if let Some(d) = &t.daily {
            let total = u128::from(d.uploaded) + u128::from(d.downloaded);
            if total != 0 && rect.width >= 42 {
                let up = ((u128::from(d.uploaded) * 24 + total / 2) / total) as usize;
                rows.push(Line::from(vec![
                    Span::styled("上传 ", upload), Span::styled("█".repeat(up), state.theme.data[series::STEEL]),
                    Span::styled("█".repeat(24 - up), state.theme.data[series::TEAL]), Span::styled(" 下载", download),
                ]));
            }
            let window = daily_window(d, Some(state.snapshot.sampled_unix_ms));
            let chart = traffic_chart(d, &window, state.week);
            rows.extend(window_rows(window.label, d.persisted, rect.width));
            if !state.week {
                rows.push(combined_traffic(&state.theme, Span::styled("今日每小时", download)));
            }
            for (index, row) in chart.into_iter().enumerate() {
                if state.week && index == 0 {
                    let ink = state.theme.title(TitleInk::Requests);
                    if rect.width < 48 {
                        rows.extend(row.split(" │ ").map(|s| Line::styled(s.to_owned(), ink)));
                    } else {
                        rows.push(Line::styled(row, ink));
                    }
                } else if !state.week && index == 0 {
                    let ink = state.theme.data[series::TEAL];
                    if rect.width < 30 {
                        let step = if rect.width < 18 { 6 } else { 12 };
                        let mut bars = row.chars().skip(3);
                        for h in (0..24).step_by(step) {
                            let part: String = bars.by_ref().take(step).collect();
                            rows.push(Line::styled(format!("{h:02} {part} {:02}", h + step - 1), ink));
                        }
                    } else {
                        rows.push(Line::styled(row, ink));
                    }
                } else if let Some(i) = row.find('█') {
                    let (text, bars) = row.split_at(i);
                    rows.push(Line::from(vec![Span::raw(text.to_owned()),
                        Span::styled(bars.to_owned(), state.theme.data[series::TEAL])]));
                } else {
                    rows.push(Line::from(row));
                }
            }
            rows.push(Line::styled(state.breakdown.title(), state.theme.bar(TitleInk::breakdown(state.breakdown))));
            let fits = rect.width >= 64 && usize::from(rect.height) >= rows.len() + 8;
            rows.extend(breakdown_rows(state, d, fits, rect.width));
        }
        rows
    }

    fn overview(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let [live, daily, route, exit, path] = home_grid(rect);
        let page = state.overview_page;
        let list = state.filtered_connections();
        let selected = list.get(state.conn_idx);
        let node = selected.and_then(outbound);
        let mut rows: Rows = list
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mark = if i == state.conn_idx { '>' } else { ' ' };
                let label = format!("{mark} #{} {}:{}  {}", c.id, c.host, c.destination_port, series::protocol_label(&c.network));
                let color = series::route(&c.chains);
                let selected = i == state.conn_idx;
                let style = if selected { state.theme.selected } else { Style::default() };
                let rate = if selected { style } else { state.theme.title(TitleInk::DOWNLOAD) };
                Line::from(vec![
                    Span::styled("▪ ", state.theme.data[color]),
                    Span::styled(label, style),
                    Span::styled(format!("  ↓{}", format_rate(c.download_bps)), rate),
                ])
            })
            .collect();
        if rows.is_empty() {
            rows.push(Line::from("没有匹配的连接"));
        }
        let theme = &state.theme;
        panel(frame, live, "实时连接", theme.title(TitleInk::Requests), rows, page);
        let fits = daily.width >= 48 && daily.height >= 8;
        panel(frame, daily, state.breakdown.title(), theme.title(TitleInk::breakdown(state.breakdown)),
            distribution(state, fits, daily.width), page);
        let mut route_lines = Vec::new();
        if let Some(c) = selected {
            route_lines.push(Line::from(format!(" #{} {} │ {}:{} │ {}", c.id, c.rule, c.host, c.destination_port, series::protocol_label(&c.network))));
            route_lines.extend(route_rows(c, &state.theme));
        }
        let trace = theme.title(TitleInk::Trace);
        panel(frame, route, "路由说明", trace, route_lines, page);
        panel(frame, exit, "出口核验", trace, exit_rows(state, node), page);
        let (title, rows) = path_rows(state, node);
        panel(frame, path, &title, trace, rows, page);
    }

    fn request_rows(state: &TuiState) -> Rows {
        let s = &state.snapshot;
        let mut rows = Vec::new();
        if !s.capabilities.requests {
            return rows;
        }
        // The log can be anonymous. Use only its own generated kind[index]
        // label and chain; never join connection IDs to unredacted live data.
        let suffix = state.request_rule.map(|i| format!("[{i}]"));
        for r in s.requests.iter().rev() {
            if let Some(suffix) = &suffix {
                if !r.rule_kind.as_deref().is_some_and(|kind| {
                    !kind.is_empty() && r.rule.strip_prefix(kind) == Some(suffix.as_str())
                }) {
                    continue;
                }
            }
            rows.push(Line::from(format!("#{} @{} │ {} {} │ {}", r.seq, r.unix_ms,
                r.method.as_deref().unwrap_or_else(|| series::protocol_label(&r.protocol)), r.url,
                r.status.map_or_else(|| r.failure.as_deref().unwrap_or(NA).to_string(), |n| n.to_string()))));
            let mut chain = Line::from(format!("  {} │ 实际 {}", r.rule, r.node.as_deref().unwrap_or(NA)));
            for name in r.chains.iter().rev() {
                chain.push_span(format!(" › {name}"));
            }
            rows.push(chain);
        }
        if rows.is_empty() {
            rows.push(Line::from("最近的请求记录中没有匹配项。"));
        }
        rows
    }

    fn render_body(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let snap = &state.snapshot;
        let (title, lines) = match state.pane {
            TuiPane::Groups | TuiPane::Nodes | TuiPane::Connections | TuiPane::TraceEvents => {
                let policy = state.pane.page() == 1;
                if rect.width >= 100 {
                    let left = if policy { 34 } else { 58 };
                    let cols = Layout::default()
                        .direction(Direction::Horizontal)
                        .constraints([
                            Constraint::Percentage(left),
                            Constraint::Percentage(100 - left),
                        ])
                        .split(rect);
                    if policy {
                        render_groups_pane(frame, cols[0], state);
                        render_nodes_pane(frame, cols[1], state);
                    } else {
                        render_connections_pane(frame, cols[0], state);
                        render_trace_events_pane(frame, cols[1], state);
                    }
                } else {
                    // Keep both headings visible; give the active list the extra rows.
                    let secondary = (rect.height / 3).max(2).min(rect.height / 2);
                    let first = if matches!(state.pane, TuiPane::Groups | TuiPane::Connections) {
                        rect.height - secondary
                    } else {
                        secondary
                    };
                    let rows = [
                        Rect::new(rect.x, rect.y, rect.width, first),
                        Rect::new(rect.x, rect.y + first, rect.width, rect.height - first),
                    ];
                    if policy {
                        render_groups_pane(frame, rows[0], state);
                        render_nodes_pane(frame, rows[1], state);
                    } else {
                        render_connections_pane(frame, rows[0], state);
                        render_trace_events_pane(frame, rows[1], state);
                    }
                }
                return;
            }
            TuiPane::Home => return overview(frame, rect, state),
            TuiPane::Traffic => return panel(frame, rect, "TRAFFIC 流量", state.theme.title(TitleInk::Requests),
                traffic_rows(state, rect), state.overview_page),
            TuiPane::Requests => {
                let mut title = format!("REQUESTS 最近 {} 条请求", snap.requests.len());
                if let Some(i) = state.request_rule {
                    title.push_str(&format!(" │ 规则 No.{:04} [r清除]", i + 1));
                }
                return panel(frame, rect, &title, state.theme.title(TitleInk::Requests), request_rows(state), state.request_page);
            }
            TuiPane::Config => {
                let mut rows = vec![
                    Line::styled(format!("Loaded rules: {}", snap.rule_count), state.theme.title(TitleInk::Rules)),
                    Line::from(vec![
                        Span::styled(format!("Policy groups: {}", snap.groups.len()), state.theme.title(TitleInk::Policies)),
                        Span::styled(format!("   Nodes: {}", snap.nodes.len()), state.theme.title(TitleInk::Nodes)),
                    ]),
                    Line::from(format!("Routing mode: {}", mode_label(&snap.mode))),
                ];
                let sampled = state.raw["rule_hits"].is_object();
                let mut title = String::from("本次规则集加载以来");
                if sampled {
                    if let Some((index, n)) = snap.rule_hits.iter().max_by_key(|&(&i, &n)| (n, std::cmp::Reverse(i))) {
                        title.push_str(&format!(" │ 命中最多 No.{:04} {n} 次", index + 1));
                    }
                } else {
                    title.push_str(" │ 命中未采样");
                }
                rows.push(Line::styled(title, state.theme.bar(TitleInk::Rules)));
                let count = snap.rule_count as usize;
                let visible = usize::from(rect.height).saturating_sub(rows.len() + 1).max(1);
                let first = state.rule_idx.saturating_sub(visible - 1);
                for i in first..(first + visible).min(count) {
                    let label = format!("No.{:04} │ {}", i + 1, rule_line(snap, sampled, i));
                    let style = if i == state.rule_idx { state.theme.selected } else { Style::default() };
                    let color = snap.rule_targets.get(&i).map_or(series::SLATE, |target| series::policy(target));
                    rows.push(Line::from(vec![Span::styled("▪ ", state.theme.data[color]), Span::styled(label, style)]));
                }
                return panel(frame, rect, "ACTIVE CONFIGURATION 当前配置", state.theme.title(TitleInk::Subscriptions), rows, 0);
            }
            TuiPane::Advanced => {
                let dns = state.theme.title(TitleInk::Dns);
                let mut rows = vec![
                    Line::styled(if cfg!(target_os = "linux") {
                        " 普通功能 F6 路由 │ 增强功能 Ctrl+E 网络增强 / F5 TUN / F10 DNS 缓存"
                    } else {
                        " 普通功能 F6 路由 │ 增强功能 Ctrl+E 网络增强 / F10 DNS 缓存"
                    }, state.theme.bar(TitleInk::Trace)),
                    Line::from(vec![
                        Span::styled(format!("DNS enabled: {}", snap.takeover.dns_enabled), dns),
                        Span::raw(format!("   {} DNS │ {}   嗅探 │ {}",
                            if state.connected { "当前" } else { "上次快照" },
                            crate::live_cli::dns_mode_label(Some(snap.takeover.dns_enabled), snap.takeover.dns_mode.as_deref()),
                            crate::live_cli::enabled_label(Some(snap.takeover.sniff_enabled)))),
                    ]),
                    Line::from(" Ctrl+E 接管、DNS 设置、嗅探覆写与故障阻断"),
                ];
                if let Some(pool) = &snap.takeover.fake_ip_pool {
                    rows.push(Line::from(format!("Fake-IP usage: IPv4 {}/{}   IPv6 {}/{}",
                        pool.ipv4_used, pool.ipv4_capacity, pool.ipv6_used, pool.ipv6_capacity)));
                }
                let report = dns_report(snap.dns_today.as_ref(), snap.dns_cache_entries.map(|n| n as u64), usize::from(rect.width));
                rows.extend(report.table.into_iter().map(|text| {
                    let color = if text.starts_with("代理 ") { Some(series::MAGENTA) }
                        else if text.starts_with("直连 ") { Some(series::SAND) }
                        else if text.starts_with("Tailnet ") { Some(series::MINT) }
                        else { None };
                    let marker = color.map_or_else(|| Span::raw("  "), |i| Span::styled("▪ ", state.theme.data[i]));
                    let label = if text.starts_with("DNS ") || text.starts_with("今日 DNS ") {
                        Span::styled(text, dns)
                    } else {
                        Span::raw(text)
                    };
                    Line::from(vec![marker, label])
                }));
                let colors = [series::MAGENTA, series::TEAL, series::SAND, series::STEEL, series::SLATE, series::ORANGE];
                let present = report.results.iter().zip(colors).filter_map(|(n, i)| n.map(|_| i));
                let mut legend: Rows = report.legend.into_iter().zip(present).map(|(text, i)| {
                    Line::from(vec![Span::styled(" ▪ ", state.theme.data[i]), Span::raw(text)])
                }).collect();
                if rect.width >= 55 && usize::from(rect.height) >= rows.len() + 6 {
                    let total = report.results.iter().flatten().sum();
                    let segments = report.results.into_iter().zip(colors).filter_map(|(n, i)| {
                        n.map(|value| (value, state.theme.data[i], false))
                    });
                    ring(&mut legend, total, segments);
                }
                rows.extend(legend);
                return panel(frame, rect, "NETWORK 网络增强", state.theme.title(TitleInk::Trace), rows, state.diagnostics_page);
            }
            TuiPane::Settings => (
                "CONTROLLER SETTINGS 控制器设置",
                vec![
                    format!("Endpoint: {}", state.endpoint),
                    format!(
                        "Listener: {}",
                        snap.takeover.listen_addr.as_deref().unwrap_or("off")
                    ),
                    format!(
                        "Network scope: {}   TUN active: {}",
                        network_scope_label(&snap.takeover.network_scope), snap.takeover.tun_active
                    ),
                ],
            ),
        };
        frame.render_widget(
            Paragraph::new(lines.join("\n"))
                .wrap(Wrap { trim: true })
                .block(
                    Block::default()
                        .title(Span::styled(format!(" // {title} "), state.theme.title(state.pane.ink())))
                        .borders(Borders::TOP),
                ),
            rect,
        );
    }

    fn pane_block(title: String, focused: bool, ink: Style) -> Block<'static> {
        let mark = if focused { '>' } else { ' ' };
        Block::default()
            .title(Span::styled(format!("{mark} // {title} "), ink))
            .borders(Borders::TOP)
            .border_style(border_style(focused))
    }

    fn render_groups_pane(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let groups = state.ordered_groups();
        let focused = state.pane == TuiPane::Groups;
        let items: Vec<ListItem<'_>> = groups
            .iter()
            .enumerate()
            .skip(
                state
                    .group_idx
                    .saturating_sub(rect.height.saturating_sub(2) as usize),
            )
            .take(usize::from(rect.height.saturating_sub(1)))
            .map(|(idx, gname)| {
                let g = state.snapshot.groups.get(gname);
                let now = g.map(|x| x.now.as_str()).unwrap_or(NA);
                let kind = g.map(|x| series::group_kind_label(&x.kind)).unwrap_or("?");
                let (prefix, style) = match (focused, idx == state.group_idx) {
                    (true, true) => ('>', state.theme.selected),
                    (false, true) => ('*', Style::default().add_modifier(Modifier::BOLD)),
                    _ => (' ', Style::default()),
                };
                let label = format!("{prefix} {gname} [{kind}] -> {now}");
                ListItem::new(Line::from(vec![
                    Span::styled("▪ ", state.theme.data[series::policy(gname)]),
                    Span::styled(column(&label, rect.width.saturating_sub(2).into()), style),
                ]))
            })
            .collect();
        let block = pane_block(format!("GROUPS  /  {}", groups.len()), focused, state.theme.title(TitleInk::Policies));
        frame.render_widget(List::new(items).block(block), rect);
    }

    fn render_nodes_pane(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let gname = state.selected_group_name().unwrap_or_default();
        let group_now = state
            .snapshot
            .groups
            .get(&gname)
            .map(|g| g.now.as_str())
            .unwrap_or_default();
        let cands = state.current_candidates();
        let focused = state.pane == TuiPane::Nodes;
        let name_width = usize::from((rect.width.saturating_sub(3) / 3).clamp(6, 17));
        let now_ms = state.snapshot.sampled_unix_ms;
        let height = usize::from(rect.height.saturating_sub(1));
        let stride = if rect.width < 86 { 3 } else { 2 };
        let visible = (height / stride).max(1);
        let items: Vec<ListItem<'_>> = cands
            .iter()
            .enumerate()
            .skip(state.node_idx.saturating_sub(visible - 1))
            .take(visible)
            .map(|(idx, member)| {
                let active = if member == group_now { "*" } else { " " };
                let cursor = focused && idx == state.node_idx;
                let cur = if cursor { ">" } else { " " };
                let mut extra = Vec::new();
                let detail = if let Some(n) = state.snapshot.nodes.get(member) {
                    let hs = n
                        .handshake_rtt_ms
                        .map(|v| format!("{v}ms"))
                        .unwrap_or_else(|| NA.into());
                    let pr = probe_reading(n.probe_rtt_ms, n.last_error.as_deref(), NA);
                    let ew = n
                        .ewma_rtt_ms
                        .map(|v| format!("{v}ms"))
                        .unwrap_or_else(|| NA.into());
                    let age = sample_age(now_ms, n.last_sample_unix_ms, NA);
                    let exit = node_exit(&state.raw["nodes"][member], now_ms);
                    let err = n
                        .last_error
                        .as_deref()
                        .map(|e| format!(" ERR={e}"))
                        .unwrap_or_default();
                    let samples = if n.success_count == 0 && n.failure_count == 0 {
                        NA.to_owned()
                    } else {
                        format!("{}/{}", n.success_count, n.failure_count)
                    };
                    let success = success_rate(n.success_ewma_ppm);
                    let drops = optional_count(n.disconnect_count);
                    let mut metrics = Line::from(format!("   EWMA 成功率 {success} │ 掉线 {drops}"));
                    if stride == 3 {
                        extra.push(metrics);
                        metrics = Line::default();
                    }
                    push_node_exit(&mut metrics, &state.theme, &exit, exit.mismatch(member));
                    extra.push(metrics);
                    format!("{} HS={hs} PROBE={pr} EWMA={ew} OK/FAIL={samples} AGE={age}{err}", series::protocol_label(&n.protocol))
                } else {
                    "策略组或内置动作".to_owned()
                };
                let style = if cursor {
                    state.theme.selected
                } else if member == group_now {
                    Style::default().add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                let name = column(member, name_width);
                let index = state.snapshot.nodes.get(member).map_or_else(
                    || series::policy(member), |n| series::protocol(&n.protocol));
                let mut lines = vec![Line::from(vec![
                    Span::styled("▪ ", state.theme.data[index]),
                    Span::styled(format!("{cur}{active} {name}{detail}"), style),
                ])];
                lines.extend(extra);
                ListItem::new(lines)
            })
            .collect();
        let mut title = if state.node_filter == NodeFilter::All {
            format!("NODES  /  {gname}  /  {}", cands.len())
        } else {
            format!("NODES / {} {} / {gname}", state.node_filter.label(), cands.len())
        };
        if focused {
            if let Some(name) = cands.get(state.node_idx) {
                title.push_str("  /  ");
                title.push_str(name);
            }
        }
        let block = pane_block(title, focused, state.theme.title(TitleInk::Nodes));
        frame.render_widget(List::new(items).block(block), rect);
    }

    fn render_connections_pane(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let conns = state.filtered_connections();
        let focused = state.pane == TuiPane::Connections && !state.filter_editing;
        let items: Vec<ListItem<'_>> = conns
            .iter()
            .enumerate()
            .skip(
                state
                    .conn_idx
                    .saturating_sub(rect.height.saturating_sub(3) as usize),
            )
            .take(usize::from(rect.height.saturating_sub(1)))
            .map(|(idx, c)| {
                let cursor = focused && idx == state.conn_idx;
                let cur = if cursor { ">" } else { " " };
                let mut line = format!("{cur} #{} {}:{} [{}] {}", c.id, c.host, c.destination_port,
                    series::protocol_label(&c.network), c.rule);
                // The wire order starts at the leaf. Read from rule to outbound
                // here, just as in the inspector, even after a group switch.
                for name in c.chains.iter().rev() {
                    line.push_str(" › ");
                    line.push_str(name);
                }
                if c.chains.is_empty() {
                    line.push_str(" › ");
                    line.push_str(NA);
                }
                let width = usize::from(rect.width.saturating_sub(2));
                // Reserve the last cell for the gutter. Do not leave half a
                // measurement on narrow rows; the inspector has both readings.
                let remaining = width.saturating_sub(Span::raw(line.as_str()).width() + 1);
                if remaining >= 9 {
                    let rate = format_rate(c.download_bps);
                    if rate.len() + 4 <= remaining {
                        line.push_str(" │ ↓");
                        line.push_str(&rate);
                    }
                }
                let style = if cursor {
                    state.theme.selected
                } else {
                    Style::default()
                };
                let color = series::route(&c.chains);
                ListItem::new(Line::from(vec![Span::styled("▪ ", state.theme.data[color]),
                    Span::styled(column(&line, width), style)]))
            })
            .collect();
        let mut title = if rect.width < 52 {
            format!("{} {} │ ", conns.len(), state.sort.label())
        } else {
            format!("CONNECTIONS  /  {}  /  {}  /  ", conns.len(), state.sort.label())
        };
        if let Some(index) = state.rule_filter {
            title.push_str(&format!("No.{:04} 活动连接 [r清除] ", index + 1));
        }
        title.push_str("筛选 ");
        if state.filter_query.is_empty() && !state.filter_editing {
            title.push_str("全部");
        } else {
            // Keep both delimiters and the most recent whole graphemes visible.
            let reserved = 6 + 4 + usize::from(state.filter_editing);
            let space = usize::from(rect.width).saturating_sub(Span::raw(title.as_str()).width() + reserved);
            let query = &state.filter_query;
            title.push('「');
            if Span::raw(query.as_str()).width() > space {
                title.push('…');
                title.push_str(query_tail(query, space.saturating_sub(1)));
            } else {
                title.push_str(query);
            }
            if state.filter_editing { title.push('|'); }
            title.push('」');
        }
        let block = pane_block(title, focused, state.theme.title(TitleInk::Requests));
        frame.render_widget(List::new(items).block(block), rect);
    }

    fn trace_rows(state: &TuiState) -> Rows {
        let mut lines: Vec<Line<'_>> = Vec::new();
        let conns = state.filtered_connections();
        let selected = conns.get(state.conn_idx);
        if let Some(c) = selected {
            lines.push(Line::from(format!(
                "连接 #{}  {}:{}",
                c.id, c.host, c.destination_port
            )));
            lines.push(Line::from(format!(
                "命中规则: {}  索引 {}",
                c.rule,
                c.rule_index
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| NA.into())
            )));
            lines.extend(route_rows(c, &state.theme));
            lines.push(Line::from(format!("下载: {} │ {}", format_rate(c.download_bps), format_bytes(c.download))));
        } else {
            lines.push(Line::from("没有匹配的连接"));
        }
        if let Some(tr) = state.active_trace.as_ref().filter(|tr| {
            selected.is_some_and(|c| tr.input.as_ref().and_then(|i| i.connection_id) == Some(c.id))
        }) {
            lines.push(Line::styled(
                match tr.origin.as_str() {
                    "live_runtime" => "[OBSERVED / 已观测] 路由追踪",
                    "offline_profile" => "[ESTIMATED / 离线估算] 路由追踪",
                    _ => "路由追踪 / 来源未确认",
                },
                state.theme.title(TitleInk::Trace).add_modifier(Modifier::BOLD),
            ));
            if let Some(inp) = &tr.input {
                let c_id = inp.connection_id.map(|id| id.to_string()).unwrap_or_else(|| NA.into());
                lines.push(Line::from(format!(
                    "目标 {}  端口 {}  {}  ID {}",
                    inp.target,
                    inp.port.map(|v| v.to_string()).unwrap_or_else(|| NA.into()),
                    series::protocol_label(&inp.network),
                    c_id
                )));
            }
            if let Some(dns) = &tr.dns_step {
                lines.push(Line::from(format!(
                    "DNS: {}  IP {}",
                    series::trace_step_label(&dns.status),
                    dns.resolved_ip.as_deref().unwrap_or(NA)
                )));
            }
            if let Some(rule) = &tr.rule_step {
                lines.push(Line::from(format!(
                    "规则: {}  索引 {}  {} -> {}",
                    series::trace_step_label(&rule.status),
                    rule.rule_index.map(|i| i.to_string()).unwrap_or_else(|| NA.into()),
                    rule.kind.as_deref().unwrap_or(NA),
                    rule.target.as_deref().unwrap_or(NA)
                )));
                for step in &rule.sub_rules {
                    lines.push(Line::from(format!("  子规则: {step}")));
                }
            }
            for gh in &tr.group_hops {
                lines.push(Line::from(format!(
                    "策略组: {} ({}) -> {}",
                    gh.group, series::group_kind_label(&gh.kind), gh.selected
                )));
            }
            for oh in &tr.outbound_chain {
                lines.push(Line::from(format!("出站: {} ({})", oh.node, series::protocol_label(&oh.protocol))));
            }
            lines.push(Line::from(format!(
                "最终动作: {}",
                match tr.final_action.as_deref() {
                    Some("direct") => "DIRECT", Some("proxy") => "PROXY", Some("reject") => "REJECT",
                    Some("reject_drop") => "REJECT-DROP", other => other.unwrap_or(NA),
                }
            )));
        } else if selected.is_some() {
            lines.push(Line::from("[t/Enter] 查看路由追踪"));
        }

        lines
    }

    fn render_trace_events_pane(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let mut lines = trace_rows(state);
        let focused = state.pane == TuiPane::TraceEvents;
        let block = pane_block("ROUTE INSPECTOR 路由说明".into(), focused, state.theme.title(TitleInk::Trace));
        let offset = if focused { state.trace_scroll } else { 0 };
        lines.drain(..offset.min(lines.len().saturating_sub(1)));
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: true }).block(block),
            rect,
        );
    }

    fn render_footer(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let mut lines = Vec::with_capacity(3);
        if state.filter_editing {
            let tail = query_tail(&state.filter_query, usize::from(rect.width.saturating_sub(4)));
            lines.push(Line::styled(format!(" / {tail}_"), state.theme.selected));
            lines.push(Line::from(" Enter 应用  Esc 取消  Ctrl+U 清空"));
        } else {
            let keys = match state.pane {
                TuiPane::Home if state.snapshot.capabilities.traffic_history => " v 流量  b 策略/节点/出口  PgUp/PgDn 翻页  Home 首屏",
                TuiPane::Home => " b 策略/节点/出口  PgUp/PgDn 翻页  Home 首屏",
                TuiPane::Traffic => " w 今日/近7天  b 策略/节点/出口  PgUp/PgDn 翻页  Esc 返回",
                TuiPane::Advanced => " Ctrl+E 网络增强  F10 DNS 缓存  PgUp/PgDn 翻页  Home 首屏",
                TuiPane::Requests => " r 清除规则  PgUp/PgDn 翻页  Home 首屏  Esc 返回",
                TuiPane::Config if state.snapshot.capabilities.requests => " F9 转换工具  j/k 规则  p 查看请求  Enter 活动连接  Home/End 首尾",
                TuiPane::Config => " F9 转换工具  j/k 选择规则  Enter 查看活动连接  Home/End 首尾",
                TuiPane::Groups => " F12 节点筛选  j/k 移动  l/Enter 节点  t 探测组",
                TuiPane::Nodes => " F12 筛选  h 返回  j/k 移动  Enter 切换  t 探测  F8 保存选组",
                TuiPane::Connections => " / 筛选  r 清除规则  j/k 移动  s 排序  t/Enter 追踪  x 关闭",
                TuiPane::TraceEvents => " h/Esc 返回  j/k 滚动  Home 首行  t 追踪  x 关闭",
                _ => "",
            };
            let takeover = (cfg!(target_os = "linux") && rect.width >= 90)
                .then(|| takeover_keys(usize::from(rect.width)));
            let available = usize::from(rect.width).saturating_sub(takeover.map_or(0, |s| Span::raw(s).width() + 3));
            let global = if available >= 92 {
                " 1-6/Tab 换页  m/F6 临时  F7 保存 │ Ctrl+E 网络增强 │ F11 测试 │ F1 抓包 │ Ctrl+D 诊断  q 退出"
            } else if available >= 72 {
                " Tab 换页 F6-7 │ Ctrl+E 网络增强 │ F11 测试 │ F1 抓包 │ Ctrl+D 诊断  q 退出"
            } else if available >= 55 {
                " Ctrl+E 网络增强 │ F11 测试 │ F1 抓包 │ Ctrl+D 诊断  q 退出"
            } else {
                super::terminal_ui::feature_keys(available)
            };
            if rect.height >= 3 {
                let mut nav = Line::from(global);
                if let Some(keys) = takeover {
                    nav.push_span(" │ ");
                    nav.push_span(keys);
                }
                lines.push(nav);
            }
            if !keys.is_empty() || rect.height < 3 {
                let hint = if keys.is_empty() { global } else { keys };
                lines.push(Line::styled(hint, state.theme.panel));
            }
        }
        if lines.len() < usize::from(rect.height) {
            let status = if let Some(err) = &state.last_error {
                Line::from(vec![
                    Span::styled(" [RETRY] ", state.theme.selected),
                    Span::raw(format!(" RECONNECTING ({err})")),
                ])
            } else {
                Line::from(vec![Span::styled(" // LIVE │ ", state.theme.bar(TitleInk::Requests)), Span::raw(state.status_note.as_str())])
            };
            lines.push(status);
        }
        frame.render_widget(Paragraph::new(lines).style(state.theme.command), rect);
    }

    fn draw_review(frame: &mut Frame<'_>, state: &TuiState, review: Option<&ControllerPreview>) -> bool {
        let area = frame.area();
        let rows = review_rows(
            &state.status_note,
            usize::from(area.width.saturating_sub(2)),
            usize::from(area.height.saturating_sub(2)),
        );
        let fits = rows.is_some();
        let (title, keys) = ControllerPreview::labels(review);
        let mut lines = vec![Line::styled(title, state.theme.bar(TitleInk::Diagnostics))];
        if let Some(rows) = rows {
            lines.extend(rows.into_iter().map(Line::from));
            lines.push(Line::styled(keys, state.theme.selected));
        } else {
            lines.push(Line::from("无法完整显示，请取消后扩大终端。"));
            lines.push(Line::styled(" [Esc] 取消", state.theme.selected));
        }
        frame.render_widget(Paragraph::new(lines).style(state.theme.panel), area);
        fits
    }

    struct TerminalGuard {
        active: bool,
    }

    impl TerminalGuard {
        fn enter() -> Result<Self, String> {
            static PANIC_HOOK: Once = Once::new();
            PANIC_HOOK.call_once(|| {
                let prev = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    let _ = terminal::disable_raw_mode();
                    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
                    prev(info);
                }));
            });
            terminal::enable_raw_mode().map_err(|e| format!("cannot enable raw mode: {e}"))?;
            if let Err(e) = execute!(io::stdout(), EnterAlternateScreen, Hide) {
                let _ = terminal::disable_raw_mode();
                return Err(format!("cannot enter alternate screen: {e}"));
            }
            Ok(Self { active: true })
        }

        fn restore(&mut self) {
            if self.active {
                self.active = false;
                let _ = terminal::disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
                let _ = io::Write::flush(&mut io::stdout());
            }
        }
    }

    impl Drop for TerminalGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    fn tool(
        terminal: &mut Terminal<CrosstermBackend<io::Stdout>>, theme: &Theme,
        panel: Tool<'_>,
    ) -> Result<Link, String> {
        panel.run(tool_draw(terminal, theme))
    }

    fn tool_draw<'a>(
        terminal: &'a mut Terminal<CrosstermBackend<io::Stdout>>, theme: &'a Theme,
    ) -> impl FnMut(&[(crate::conversion_ui::Ink, String)], usize) -> Result<(), String> + 'a {
        use crate::conversion_ui::Ink;
        move |lines: &[(Ink, String)], _: usize| {
            terminal.draw(|frame| {
                let rows: Vec<_> = lines.iter().map(|(ink, text)| Line::styled(text.as_str(), match ink {
                    Ink::Title(title) => theme.bar(*title),
                    Ink::Focus => theme.selected,
                    Ink::Detail => theme.title(TitleInk::Nodes),
                    Ink::Help => theme.command,
                    Ink::Text => theme.panel,
                })).collect();
                frame.render_widget(Paragraph::new(rows).style(theme.panel), frame.area());
            }).map(|_| ()).map_err(|e| e.to_string())
        }
    }

    pub(crate) fn run(args: TuiArgs) -> Result<Option<Value>, String> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(NON_TTY_TUI_HINT.to_owned());
        }
        if let Some(panel) = Tool::offline(args.convert, args.test, args.capture, args.review_profile.as_deref(), args.certificate_dir.as_deref()) {
            let _guard = TerminalGuard::enter()?;
            let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout())).map_err(|e| e.to_string())?;
            tool(&mut terminal, &Theme::detect(), panel)?;
            return Ok(None);
        }
        let client = LiveClient::from_args(&args.controller)?;
        fn exec_cli<T, F: std::future::Future<Output = Result<T, String>>>(
            fut: F,
        ) -> Result<T, String> {
            block_on_cli(fut)?
        }

        let decode = |raw: Value| {
            Sample::try_from(raw).map_err(|e| format!("invalid runtime snapshot: {e}"))
        };
        let snapshot = || exec_cli(client.snapshot()).and_then(decode);
        let initial = snapshot()?;

        let mut guard = TerminalGuard::enter()?;
        let backend = CrosstermBackend::new(io::stdout());
        let mut terminal =
            Terminal::new(backend).map_err(|e| format!("cannot initialize TUI backend: {e}"))?;
        let _ = terminal.clear();

        let mut state = TuiState::new(initial, client.endpoint_label());
        let refresh = Duration::from_millis(args.refresh_ms.clamp(100, 10_000));
        let mut next_tick = Instant::now() + refresh;
        let mut pending = None;
        let mut review: Option<ControllerPreview> = None;

        loop {
            let mut review_visible = true;
            terminal
                .draw(|f| {
                    if pending.is_some() || review.is_some() {
                        review_visible = draw_review(f, &state, review.as_ref());
                    } else {
                        draw_ui(f, &state);
                    }
                })
                .map_err(|e| format!("TUI draw error: {e}"))?;

            let timeout = next_tick.saturating_duration_since(Instant::now());
            if event::poll(timeout).map_err(|e| format!("TUI event poll error: {e}"))? {
                match event::read().map_err(|e| format!("TUI event read error: {e}"))? {
                    Event::Key(mut key) => {
                        if key.kind != KeyEventKind::Press {
                            continue;
                        }
                        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C')) {
                            break;
                        }
                        if !review_visible {
                            pending = None;
                            review = None;
                            state.status_note = "已取消操作".into();
                            continue;
                        }
                        if !state.filter_editing && pending.is_none() && review.is_none() {
                            if let Some(panel) = Tool::shortcut(key, state.connected.then_some(&client), &state.snapshot, &args.network_files) {
                                match tool(&mut terminal, &state.theme, panel)? {
                                    Link::Back => continue,
                                    Link::Refresh => {
                                        match snapshot() {
                                            Ok(sample) => state.update_snapshot(sample),
                                            Err(_) => state.mark_disconnected("无法读取运行快照".into()),
                                        }
                                        next_tick = Instant::now() + refresh;
                                        continue;
                                    }
                                    Link::DnsCache => {
                                        review = ControllerPreview::dns(&client, &mut state.status_note);
                                        continue;
                                    }
                                    Link::Rules => { state.pane = TuiPane::Config; continue; }
                                    Link::Probe => {
                                        if state.pane.page() != 1 { state.pane = TuiPane::Groups; }
                                        key = KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE);
                                    }
                                }
                            }
                        }
                        if !state.filter_editing && state.connected {
                            if key.kind == KeyEventKind::Press {
                                if let Some(preview) = review.take() {
                                    if let Some(raw) = preview.finish(key, &client, &mut state.status_note) {
                                        match decode(raw) {
                                            Ok(sample) => state.update_snapshot(sample),
                                            Err(e) => state.mark_disconnected(e),
                                        }
                                    }
                                    continue;
                                }
                                if pending.is_none() && key.code == KeyCode::F(10) {
                                    review = ControllerPreview::dns(&client, &mut state.status_note);
                                    continue;
                                }
                                if pending.is_none() && key.code == KeyCode::F(8) && state.pane == TuiPane::Nodes {
                                    if let (Some(group), Some(member)) = (state.selected_group_name(), state.current_candidates().get(state.node_idx).cloned()) {
                                        review = crate::live_cli::GroupPreview::review(&client, group, member, &mut state.status_note)
                                            .map(ControllerPreview::Selection);
                                    }
                                    continue;
                                }
                            }
                            if let Some(update) = crate::live_cli::ModePreview::handle_key(
                                &mut pending, key, &client, &state.snapshot.mode, &mut state.status_note, true,
                            ) {
                                if let Some(raw) = update {
                                    match decode(raw) {
                                        Ok(sample) => state.update_snapshot(sample),
                                        Err(e) => state.mark_disconnected(e),
                                    }
                                }
                                continue;
                            }
                        }
                        match state.handle_key(key) {
                        TuiAction::None => {}
                        TuiAction::Quit => break,
                        #[cfg(target_os = "linux")]
                        TuiAction::DesktopTakeover(key) => {
                            state.status_note = crate::takeover::shortcut(key);
                        }
                        TuiAction::SelectGroup { group, member } => {
                            match exec_cli(client.select_group(&group, &member)) {
                                Ok(()) => {
                                    state.status_note = format!("Selected {group} -> {member}");
                                    if let Ok(s) = snapshot() {
                                        state.update_snapshot(s);
                                    }
                                }
                                Err(e) => state.status_note = format!("Select failed: {e}"),
                            }
                        }
                        TuiAction::ProbeTarget(target) => {
                            if !crate::live_cli::batch::ui::quick(&client, &target, &args.probe_url, args.exit_url.as_deref(),
                                args.timeout_ms, tool_draw(&mut terminal, &state.theme))? {
                                if let Ok(sample) = snapshot() { state.update_snapshot(sample); }
                                continue;
                            }
                            let res = exec_cli(client.probe(
                                Some(&target),
                                &args.probe_url,
                                args.exit_url.as_deref(),
                                args.timeout_ms,
                            ));
                            match res {
                                Ok(report) => {
                                    state.status_note = crate::live_cli::probe_note(&report, &target);
                                    if let Ok(s) = snapshot() {
                                        state.update_snapshot(s);
                                    }
                                }
                                Err(_) => state.status_note = "测速请求失败，请检查连接。".into(),
                            }
                        }
                        TuiAction::CloseConnection(id) => {
                            match exec_cli(client.close_connection(id)) {
                                Ok(()) => {
                                    state.status_note = format!("Closed connection #{id}");
                                    if let Ok(s) = snapshot() {
                                        state.update_snapshot(s);
                                    }
                                }
                                Err(e) => state.status_note = format!("Close failed: {e}"),
                            }
                        }
                        TuiAction::TraceConnection(id) => {
                            match exec_cli(client.trace_typed(
                                None,
                                None,
                                None,
                                None,
                                None,
                                Some(id),
                            )) {
                                Ok(tr) => {
                                    if let Some(err) = &tr.error {
                                        state.status_note =
                                            format!("Trace failed: {}", err.category);
                                        continue;
                                    }
                                    state.active_trace = Some(tr);
                                    state.status_note = format!("已读取连接 #{id} 的路由追踪");
                                }
                                Err(e) => state.status_note = format!("Trace failed: {e}"),
                            }
                        }
                        }
                    }
                    Event::Resize(_, _) => {
                        if pending.take().is_some() || review.take().is_some() {
                            state.status_note = "已取消操作".into();
                        }
                    }
                    _ => {}
                }
            }

            if Instant::now() >= next_tick {
                match exec_cli(client.snapshot_value_with_timeout(Duration::from_millis(800)))
                    .and_then(decode)
                {
                    Ok(snap) => state.update_snapshot(snap),
                    Err(err) => {
                        pending = None;
                        review = None;
                        state.mark_disconnected(err);
                    }
                }
                next_tick = Instant::now() + refresh;
            }
        }

        guard.restore();
        Ok(None)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use cn_client::{
            CountsSnapshotV2, GroupSnapshotV2, RuntimeNodeSnapshotV2, TakeoverSnapshotV2,
            TrafficSnapshotV2,
        };
        use ratatui::backend::TestBackend;
        use std::collections::BTreeMap;

        fn fixture_snapshot() -> RuntimeSnapshotV2 {
            let mut groups = BTreeMap::new();
            groups.insert(
                "Main".to_owned(),
                GroupSnapshotV2 {
                    name: "Main".to_owned(),
                    kind: "select".to_owned(),
                    now: "s1".to_owned(),
                    all: vec!["s1".to_owned(), "s2".to_owned()],
                    url: None,
                },
            );
            let mut nodes = BTreeMap::new();
            nodes.insert(
                "s1".to_owned(),
                RuntimeNodeSnapshotV2 {
                    name: "s1".to_owned(),
                    protocol: "socks5".to_owned(),
                    udp: true,
                    dialer_proxy: None,
                    active_connections: 1,
                    success_count: 5,
                    failure_count: 0,
                    healthy: true,
                    handshake_rtt_ms: Some(12),
                    probe_rtt_ms: Some(25),
                    last_rtt_ms: Some(25),
                    ewma_rtt_ms: Some(24),
                    success_ewma_ppm: None,
                    disconnect_count: None,
                    exit_failed_unix_ms: None,
                    last_error: None,
                    last_sample_unix_ms: Some(9_000),
                    exit_observation: None,
                    path: None,
                },
            );
            RuntimeSnapshotV2 {
                schema_version: cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                capabilities: cn_client::Capabilities::for_host(
                    cn_client::TakeoverCapabilities {
                        local_port: true,
                        ..Default::default()
                    },
                    true,
                ),
                origin: "live_runtime".to_owned(),
                status: "ok".to_owned(),
                sampled_unix_ms: 10_000,
                mode: "rule".to_owned(),
                engine: "rust-native".to_owned(),
                rule_count: 4,
                takeover: TakeoverSnapshotV2 {
                    mode: cn_client::TakeoverMode::LocalPort,
                    available: vec![cn_client::TakeoverMode::LocalPort],
                    proxy_listening: true,
                    listen_addr: Some("127.0.0.1:7890".to_owned()),
                    tun_active: false,
                    network_scope: "standard".to_owned(),
                    dns_enabled: true,
                    dns_mode: None,
                    sniff_enabled: true,
                    fake_ip_pool: None,
                    kill_switch: Some(false),
                    kill_switch_tripped: Some(false),
                },
                dns_today: None,
                dns_cache_entries: None,
                rule_hits: Default::default(),
                rule_kinds: Default::default(),
                rule_targets: Default::default(),
                traffic: TrafficSnapshotV2 {
                    daily: None,
                    up_bps: 1024,
                    down_bps: 20480,
                    bytes_uploaded: 4096,
                    bytes_downloaded: 81920,
                    history: Vec::new(),
                },
                counts: CountsSnapshotV2 {
                    active_connections: 2,
                    total_connections: 2,
                    direct_connections: 0,
                    proxied_connections: 2,
                    rejected_connections: 0,
                },
                groups,
                group_order: vec!["Main".to_owned()],
                nodes,
                connections: vec![
                    ConnectionSnapshotV2 {
                        id: 1,
                        started_unix_ms: 8_000,
                        network: "tcp".to_owned(),
                        source_port: 50001,
                        destination_ip: Some("127.0.0.1".to_owned()),
                        destination_port: 443,
                        host: "idle.example".to_owned(),
                        rule: "MATCH".to_owned(),
                        rule_index: Some(1),
                        rule_kind: Some("MATCH".to_owned()),
                        dns_status: None,
                        selected_node: None,
                        fallback_reason: None,
                        exit_observation: None,
                        chains: vec!["s1".to_owned(), "Main".to_owned()],
                        upload: 100,
                        download: 200,
                        upload_bps: 10,
                        download_bps: 20,
                    },
                    ConnectionSnapshotV2 {
                        id: 2,
                        started_unix_ms: 9_000,
                        network: "tcp".to_owned(),
                        source_port: 50002,
                        destination_ip: Some("127.0.0.1".to_owned()),
                        destination_port: 443,
                        host: "peak-mirror.example".to_owned(),
                        rule: "DOMAIN".to_owned(),
                        rule_index: Some(0),
                        rule_kind: Some("DOMAIN".to_owned()),
                        dns_status: None,
                        selected_node: None,
                        fallback_reason: None,
                        exit_observation: None,
                        chains: vec!["s1".to_owned(), "Main".to_owned()],
                        upload: 1000,
                        download: 50_000,
                        upload_bps: 500,
                        download_bps: 20_000,
                    },
                ],
                events: Vec::new(),
                requests: Vec::new(),
            }
        }

        fn press(code: KeyCode) -> KeyEvent {
            KeyEvent::new(code, KeyModifiers::NONE)
        }

        #[test]
        fn active_tunnel_uses_chinese_scope_and_technical_settings_labels() {
            let mut snap = fixture_snapshot();
            snap.takeover.tun_active = true;
            snap.takeover.network_scope = "tun".into();
            let mut state = TuiState::new(snap, String::new());
            state.pane = TuiPane::Settings;
            let mut term = Terminal::new(TestBackend::new(120, 24)).unwrap();
            term.draw(|f| draw_ui(f, &state)).unwrap();
            let cells = &term.backend().buffer().content;
            // Ignore the filler cell following each double-width glyph in the header.
            let header: String = cells[120..240].iter().map(|c| c.symbol()).filter(|s| *s != " ").collect();
            assert!(header.contains("接管增强模式"));
            let body: String = cells[240..].iter().map(|c| c.symbol()).collect();
            assert!(body.contains("Network scope: TUN"));
            assert!(body.contains("TUN active: true"));
        }

        #[test]
        fn tui_renders_wide_narrow_and_tiny_sizes_sorts_peak_filters_and_reconnects() {
            let mut state = TuiState::new(fixture_snapshot(), "ctrl://127.0.0.1:9000".to_owned());
            // Peak bandwidth connection (#2) sorts first by default
            assert_eq!(state.filtered_connections()[0].id, 2);

            for (w, h) in [(120, 36), (64, 20), (8, 2)] {
                let backend = TestBackend::new(w, h);
                let mut term = Terminal::new(backend).unwrap();
                term.draw(|f| draw_ui(f, &state)).unwrap();
                let screen: String = term.backend().buffer().content.iter().map(|c| c.symbol()).collect();
                assert!(screen.contains("[RULE]"));
            }

            // Filter `/` narrows connections to `idle`
            state.handle_key(press(KeyCode::Char('/')));
            for ch in ['i', 'd', 'l', 'e'] {
                state.handle_key(press(KeyCode::Char(ch)));
            }
            state.handle_key(press(KeyCode::Enter));
            assert_eq!(state.filtered_connections().len(), 1);
            assert_eq!(state.filtered_connections()[0].host, "idle.example");

            // Enter on connection requests live trace
            assert_eq!(
                state.handle_key(press(KeyCode::Enter)),
                TuiAction::TraceConnection(1)
            );

            // Disconnect banner renders cleanly
            state.mark_disconnected("socket closed".to_owned());
            let backend = TestBackend::new(100, 28);
            let mut term = Terminal::new(backend).unwrap();
            term.draw(|f| draw_ui(f, &state)).unwrap();
            let screen: String = term
                .backend()
                .buffer()
                .content
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(screen.contains("RECONNECTING"));
        }

        fn line_text(l: &Line<'_>) -> String {
            l.spans.iter().map(|s| s.content.as_ref()).collect()
        }

        // Incremental draws do not write the continuation cell of a wide
        // character. It may still contain a symbol from the previous frame.
        fn visible_row(row: &[ratatui::buffer::Cell]) -> String {
            let mut text = String::new();
            let mut col = 0;
            while col < row.len() {
                let symbol = row[col].symbol();
                text.push_str(symbol);
                col += Span::raw(symbol).width().max(1);
            }
            text
        }

        #[test]
        fn guard_readout_distinguishes_a_bound_port_from_a_live_traffic_path() {
            let mut sample = fixture_snapshot();
            sample.takeover.kill_switch = Some(true);
            sample.takeover.kill_switch_tripped = Some(true);
            let mut st = TuiState::new(sample.clone(), "local".into());
            for width in [38, 80, 120] {
                let mut term = Terminal::new(TestBackend::new(width, 4)).unwrap();
                let mut read = |state: &TuiState| {
                    term.draw(|f| {
                        let area = f.area();
                        render_header(f, area, state);
                    }).unwrap();
                    visible_row(&term.backend().buffer().content[..usize::from(width)])
                };
                st.update_snapshot(sample.clone());
                assert!(read(&st).contains("内核已阻断"));
                st.mark_disconnected("offline".into());
                let stale = read(&st);
                assert!(stale.starts_with(" 上次快照：内核已阻断"), "{width} columns: {stale}");
                let mut reset = sample.clone();
                reset.takeover.kill_switch_tripped = Some(false);
                st.update_snapshot(reset);
                let current = read(&st);
                assert!(current.contains("故障阻断待命") && !current.contains("已阻断") && !current.contains("上次快照"));
                let mut old = serde_json::to_value(&sample).unwrap();
                old["takeover"]["kill_switch_tripped"] = serde_json::json!("false");
                st.update_snapshot(Sample::try_from(old).unwrap());
                assert!(read(&st).contains("阻断状态未确认"));
            }
        }

        #[test]
        fn availability_counts_observed_nodes_without_promoting_an_untested_peer() {
            let mut s = fixture_snapshot();
            let mut pending = s.nodes["s1"].clone();
            pending.name = "s2".into();
            pending.success_count = 0;
            pending.active_connections = 0;
            pending.last_rtt_ms = None;
            pending.ewma_rtt_ms = None;
            pending.probe_rtt_ms = None;
            s.nodes.insert(pending.name.clone(), pending);
            assert_eq!(s.available_nodes(), Some(1));
            let first = s.nodes.get_mut("s1").unwrap();
            first.healthy = false;
            first.failure_count = 1;
            assert_eq!(s.available_nodes(), Some(0));
            s.nodes.remove("s1");
            assert_eq!(s.available_nodes(), None);
            s.nodes.clear();
            assert_eq!(s.available_nodes(), None);
        }

        #[test]
        fn v4_layout_palette_and_missing_samples() {
            use ratatui::style::Color;
            let plain = Theme::build(None);
            assert_eq!(plain.selected.fg, None);
            assert_eq!(plain.selected.bg, None);
            assert!(plain.selected.add_modifier.contains(Modifier::REVERSED));
            for (light, signal) in [(true, Color::Rgb(229, 223, 25)), (false, Color::Rgb(214, 209, 25))] {
                let palette = |rgb| Palette::build(rgb, light, Color::Rgb, Color::Indexed);
                let t = Theme::build(Some(palette(true)));
                assert_eq!(t.selected.bg, Some(signal));
                assert_eq!(t.selected.fg, Some(Color::Rgb(22, 22, 22)));
                assert_ne!(t.command.fg, t.selected.bg);
                let indexed = Theme::build(Some(palette(false)));
                assert_eq!(indexed.selected.bg, Some(Color::Indexed(184)));
            }
            let wide = home_grid(Rect::new(0, 4, 100, 23));
            for (a, b) in [(0, 1), (2, 3)] {
                assert_eq!(wide[a].y, wide[b].y);
                assert_eq!(wide[a].height, wide[b].height);
                assert_eq!(wide[a].x + wide[a].width, wide[b].x);
            }
            let narrow = home_grid(Rect::new(0, 4, 99, 23));
            assert!(narrow.windows(2).all(|w| w[0].y + w[0].height == w[1].y));
            let mut s = fixture_snapshot();
            assert_eq!(protocol_counts(&s), ("2".to_owned(), "0".to_owned()));
            s.connections.pop();
            assert_eq!(protocol_counts(&s), (NA.to_owned(), NA.to_owned()));
            let st = TuiState::new(s, String::new());
            assert_eq!(runtime_state(&st.raw, "ok"), NA);
            assert_eq!(line_text(&distribution(&st, true, 60)[0]), NA);
            assert_eq!(line_text(&traffic_rows(&st, Rect::default())[0]), "今日流量 未采样");
            assert_eq!(line_text(&path_rows(&st, None).1[0]), "未探测");
        }

        #[test]
        fn filter_keeps_the_caret_visible_and_escape_restores_the_applied_filter() {
            let mut state = TuiState::new(fixture_snapshot(), String::new());
            state.handle_key(press(KeyCode::BackTab));
            assert_eq!(state.pane, TuiPane::Settings);
            state.handle_key(press(KeyCode::Tab));
            assert_eq!(state.pane, TuiPane::Home);
            state.filter_query = "idle".into();
            state.handle_key(press(KeyCode::Char('/')));
            for c in "abcdefghijklmno节点".chars() {
                state.handle_key(press(KeyCode::Char(c)));
            }
            let mut term = Terminal::new(TestBackend::new(20, 16)).unwrap();
            term.draw(|f| draw_ui(f, &state)).unwrap();
            let row = &term.backend().buffer().content[13 * 20..14 * 20];
            assert!(visible_row(row).contains("mno节点_"));
            assert_eq!(row[15].symbol(), "节");
            assert_eq!(row[17].symbol(), "点");
            assert_eq!(row[19].symbol(), "_");
            assert_eq!(query_tail("ae\u{301}节点", 5), "e\u{301}节点");
            state.handle_key(press(KeyCode::Esc));
            assert_eq!(state.filter_query, "idle");
            assert_eq!(state.filtered_connections()[0].host, "idle.example");
        }

        #[test]
        fn review_never_confirms_a_truncated_or_control_character_target() {
            let prompt = "Save selection? [y/Esc] Main -> 节点e\u{301}2";
            let rows = review_rows(prompt, 16, 3).unwrap();
            assert_eq!(rows.concat(), prompt);
            assert!(review_rows(prompt, 16, 2).is_none());
            assert!(review_rows("Main -> a\rb", 80, 4).is_none());
        }

        #[test]
        fn plain_policy_focus_moves_without_hiding_metrics_behind_wide_names() {
            let mut snap = fixture_snapshot();
            let name = "节点".repeat(6);
            let mut node = snap.nodes.remove("s1").unwrap();
            node.name = name.clone();
            snap.nodes.insert(name.clone(), node);
            let group = snap.groups.get_mut("Main").unwrap();
            group.now = name.clone();
            group.all[0] = name;
            let mut state = TuiState::new(snap, String::new());
            state.theme = Theme::build(None);
            state.handle_key(press(KeyCode::Char('2')));
            for (key, focused, other) in [('h', "GROUPS", "NODES"), ('l', "NODES", "GROUPS")] {
                state.handle_key(press(KeyCode::Char(key)));
                for (w, h) in [(64, 20), (99, 24), (100, 24), (114, 36)] {
                    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
                    term.draw(|f| draw_ui(f, &state)).unwrap();
                    let buffer = term.backend().buffer();
                    let screen: String = buffer.content.iter().map(|c| c.symbol()).collect();
                    assert!(screen.contains(&format!("> // {focused}")));
                    assert!(!screen.contains(&format!("> // {other}")));
                    assert!(screen.contains("…  SOCKS5 HS=12ms"));
                    assert_eq!(screen.contains(">* "), key == 'l');
                    assert_eq!(screen.contains("> Main"), key == 'h');
                }
            }
        }

        #[test]
        fn filtered_nodes_never_probe_or_select_a_recovered_member() {
            let mut snap = fixture_snapshot();
            snap.nodes.get_mut("s1").unwrap().last_error = Some("timed_out".into());
            let mut state = TuiState::new(snap, String::new());
            state.handle_key(press(KeyCode::Char('2')));
            state.handle_key(press(KeyCode::F(12)));
            assert_eq!(state.current_candidates(), ["s1"]);
            state.update_snapshot(fixture_snapshot());
            assert!(state.current_candidates().is_empty());
            assert!(matches!(state.handle_key(press(KeyCode::Char('t'))), TuiAction::None));
            assert!(matches!(state.handle_key(press(KeyCode::Enter)), TuiAction::None));
        }

        #[test]
        fn nodes_keep_zero_rtt_and_never_report_a_future_sample_as_fresh() {
            for (error, probe, expected) in [(Some("timed_out"), Some(25), "超时"), (None, Some(0), "0ms"), (None, None, NA)] {
                let mut snap = fixture_snapshot();
                let node = snap.nodes.get_mut("s1").unwrap();
                node.last_error = error.map(str::to_owned);
                node.healthy = error.is_none();
                node.probe_rtt_ms = probe;
                node.last_sample_unix_ms = Some(snap.sampled_unix_ms + 1);
                node.exit_failed_unix_ms = Some(snap.sampled_unix_ms);
                let state = TuiState::new(snap, String::new());
                let mut term = Terminal::new(TestBackend::new(140, 10)).unwrap();
                term.draw(|f| {
                    let rect = f.area();
                    render_nodes_pane(f, rect, &state);
                }).unwrap();
                let output: String = term.backend().buffer().content.iter().map(|c| c.symbol()).collect();
                let text = output.replace(' ', "");
                assert!(text.contains(&format!("PROBE={expected}EWMA=24ms")), "{output}");
                assert!(text.contains("AGE=未采样") && text.contains("核验失败"), "{output}");
            }
        }

        #[test]
        fn plain_nodes_and_verification_panel_agree_without_reinterpreting_connection_history() {
            use serde_json::json;
            let name = "日本 01";
            let mut snap = fixture_snapshot();
            let mut node = snap.nodes.remove("s1").unwrap();
            node.name = name.into();
            snap.nodes.insert(name.into(), node);
            let group = snap.groups.get_mut("Main").unwrap();
            group.now = name.into();
            group.all[0] = name.into();
            let mut raw = serde_json::to_value(snap).unwrap();
            raw["connections"][0]["exit_observation"] = json!({
                "exit_ip": "192.0.2.45", "country_code": "HK", "observed_unix_ms": 1
            });
            for (sample, failed, code, label, summary, current) in [
                (10, Some(8), " fr ", "出口不符 FR", "出口不符 1", true),
                (10, Some(11), " jp ", "出口匹配 JP", "出口不符 0", true),
                (10, None, "XX", "地区未确认", "未确认 1", true),
                (10, Some(9), "FR", "核验失败", "未确认 1", false),
                (8, None, "FR", "未核验", "未确认 1", false),
                (86_400_009, None, "FR", "已过期", "未确认 1", false),
            ] {
                raw["sampled_unix_ms"] = json!(sample);
                raw["nodes"][name]["exit_failed_unix_ms"] = json!(failed);
                raw["nodes"][name]["exit_observation"] = json!({
                    "exit_ip": "192.0.2.8", "country_code": code, "observed_unix_ms": 9
                });
                let mut st = TuiState::new(Sample::try_from(raw.clone()).unwrap(), String::new());
                st.theme = Theme::build(None);
                let panel = exit_rows(&st, Some(name)).iter().map(line_text).collect::<String>();
                assert!(panel.contains(label) && panel.contains(summary), "{panel}");
                assert_eq!(panel.contains("192.0.2.8"), current);
                if summary == "未确认 1" {
                    assert!(!panel.contains("出口不符") && !panel.contains('■'));
                }
                for width in [55, 100] {
                    let mut term = Terminal::new(TestBackend::new(width, 10)).unwrap();
                    term.draw(|f| {
                        let rect = f.area();
                        render_nodes_pane(f, rect, &st);
                    }).unwrap();
                    let screen: String = term.backend().buffer().content.iter().map(|c| c.symbol()).collect();
                    assert!(screen.replace(' ', "").contains(&label.replace(' ', "")), "{screen}");
                    assert_eq!(screen.contains("192.0.2.8"), current);
                    assert_eq!(screen.contains('!'), summary == "出口不符 1");
                    if summary == "未确认 1" {
                        assert!(!screen.contains('■') && !screen.contains("FR") && !screen.contains("XX"));
                    }
                }
                let history = route_rows(&st.snapshot.connections[0], &st.theme)
                    .iter().map(line_text).collect::<String>();
                assert!(history.contains("连接时出口: 192.0.2.45 HK"));
            }
        }

        #[test]
        fn live_distributions_have_a_shared_denominator_palette_and_unknown_exit_bucket() {
            use ratatui::style::Color;
            use serde_json::json;
            let mut snapshot = fixture_snapshot();
            let mut daily: cn_client::DailyTraffic = serde_json::from_value(json!({
                "date":"2026-12-23", "from_unix_ms": 1_798_000_000_000u64,
                "uploaded": 20, "downloaded": 60,
                "hourly": vec![json!({"uploaded":0, "downloaded":0}); 24],
                "days":[{"date":"2026-12-18","uploaded":30,"downloaded":10},
                        {"date":"2026-12-23","uploaded":20,"downloaded":60}],
                "routes":[
                    {"policy":"流媒体","node":"日本 01","country_code":"HK","uploaded":5,"downloaded":15},
                    {"policy":"流媒体","node":"日本 02","country_code":"SG","uploaded":10,"downloaded":10},
                    {"policy":"AI 服务","node":"日本 01","country_code":"JP","uploaded":5,"downloaded":15},
                    {"policy":"DIRECT","node":"DIRECT","country_code":null,"uploaded":0,"downloaded":20}
                ]
            })).unwrap();
            daily.hourly[14] = cn_client::TrafficAmount { uploaded: 20, downloaded: 60 };
            snapshot.traffic.daily = Some(daily);
            let mut st = TuiState::new(snapshot, String::new());
            st.theme = Theme::build(Some(Palette::build(true, true, Color::Rgb, Color::Indexed)));
            let rect = Rect::new(0, 0, 120, 30);
            let traffic = traffic_rows(&st, rect);
            let split = traffic.iter().find(|l| line_text(l).starts_with("上传 ")).unwrap();
            assert_eq!(split.spans[1].style.fg, Some(Color::Rgb(62, 123, 250)));
            assert_eq!(split.spans[1].content.chars().count(), 6);
            assert_eq!(split.spans[2].style.fg, Some(Color::Rgb(26, 154, 159)));
            assert_eq!(split.spans[2].content.chars().count(), 18);
            let policy = distribution(&st, true, 60);
            assert!(line_text(&policy[0]).contains("最新流量统计未保存"));
            assert!(traffic.iter().any(|l| line_text(l).contains("最新流量统计未保存")));
            let narrow = traffic_rows(&st, Rect::new(0, 0, 32, 20));
            assert!(narrow.iter().any(|l| line_text(l) == "最新流量统计未保存"));
            assert!(narrow.iter().any(|l| line_text(l) == "00 --------------█--------- 23"));
            let compact = traffic_rows(&st, Rect::new(0, 0, 20, 16));
            assert!(compact.iter().any(|l| line_text(l) == "00 ------------ 11"));
            assert!(compact.iter().any(|l| line_text(l) == "12 --█--------- 23"));
            st.snapshot.traffic.daily.as_mut().unwrap().persisted = true;
            assert!(!distribution(&st, true, 60).iter().any(|l| line_text(l).contains("未保存")));
            let legend = |rows: &Rows, label: &str| {
                let line = rows.iter().find(|l| line_text(l).ends_with(label)).unwrap();
                line.spans.iter().find(|s| s.content.trim() == "▪").unwrap().style.fg
            };
            assert_eq!(legend(&policy, "流媒体"), Some(Color::Rgb(26, 154, 159)));
            assert_eq!(legend(&policy, "AI 服务"), Some(Color::Rgb(210, 54, 122)));
            assert_eq!(legend(&policy, "DIRECT"), Some(Color::Rgb(168, 133, 64)));
            assert!(policy.iter().any(|l| line_text(l).contains("50.0%") && line_text(l).ends_with("流媒体")));
            st.handle_key(press(KeyCode::Char('v')));
            st.handle_key(press(KeyCode::Char('w')));
            let timeline = traffic_rows(&st, rect).iter().map(line_text).collect::<Vec<_>>().join("\n");
            assert!(timeline.contains("已记录 2 天 │ 合计 120 B"));
            assert!(!timeline.contains("2026-12-19"));
            st.handle_key(press(KeyCode::Char('b')));
            assert_eq!(legend(&distribution(&st, true, 60), "日本 01"), Some(Color::Rgb(110, 122, 136)));
            st.handle_key(press(KeyCode::Char('b')));
            let exit = distribution(&st, true, 60);
            assert_eq!(legend(&exit, "HK"), Some(Color::Rgb(217, 112, 26)));
            assert_eq!(legend(&exit, "JP"), Some(Color::Rgb(132, 87, 240)));
            assert_eq!(legend(&exit, "SG"), Some(Color::Rgb(46, 158, 104)));
            assert!(exit.iter().any(|l| line_text(l).contains("25.0%") && line_text(l).ends_with("出口未确认")));
            assert!(exit.iter().any(|l| line_text(l).contains('░')));
            let d = st.snapshot.traffic.daily.as_mut().unwrap();
            d.uploaded = 0;
            d.downloaded = 0;
            d.routes.clear();
            let empty = distribution(&st, true, 60).iter().map(line_text).collect::<String>();
            assert!(!empty.contains(['█', '░', '%']));
            assert!(empty.contains("今日暂无流量"));
        }

        #[test]
        fn dns_counts_are_final_results_not_cache_size_or_fake_pool_usage() {
            let counts = serde_json::from_value(serde_json::json!({
                "proxy":{"fake_ip":1,"cache":2,"blocked":0,"failed":1},
                "direct":{"upstream":3,"cache":2}, "tailnet":{"local":1}
            })).unwrap();
            let report = dns_report(Some(&counts), Some(37), 40);
            assert_eq!(report.results, [Some(1), Some(4), Some(3), Some(1), Some(0), Some(1)]);
            let text = report.table.join("\n");
            assert!(text.contains("缓存条目 37") && text.contains("今日 DNS 10 次"));
            assert!(text.contains("拦截 0") && text.contains("Fake-IP —"));
            let wide = dns_report(Some(&counts), Some(37), 100);
            let header = wide.table.iter().find(|line| line.starts_with("路由")).unwrap();
            assert!(header.contains("Fake-IP") && header.contains("合计"));
            assert!(report.legend.iter().any(|row| row.contains("缓存命中率 40.0%")));
            assert!(dns_report(None, Some(0), 80).table.join("\n").contains("今日 DNS 未采样"));
        }

        #[test]
        fn rule_drilldown_does_not_leak_live_metadata_into_anonymous_requests() {
            use serde_json::json;
            let mut raw = serde_json::to_value(fixture_snapshot()).unwrap();
            raw["capabilities"]["requests"] = json!(true);
            raw["rule_hits"] = json!({"0":9});
            raw["connections"][1]["selected_node"] = json!("original");
            raw["connections"][1]["fallback_reason"] = json!("candidate_failed");
            raw["connections"][1]["exit_observation"] = json!({
                "exit_ip":"192.0.2.45", "country_code":"HK", "observed_unix_ms":100
            });
            raw["requests"] = json!([
                {"seq":1,"unix_ms":101,"connection_id":2,"protocol":"https","url":"hidden","rule":"DOMAIN[0]","rule_kind":"DOMAIN","node":"N1"},
                {"seq":2,"unix_ms":102,"connection_id":2,"protocol":"https","url":"other","rule":"DOMAIN[10]","rule_kind":"DOMAIN"}
            ]);
            let mut st = TuiState::new(Sample::try_from(raw).unwrap(), String::new());
            st.handle_key(press(KeyCode::Char('4')));
            st.handle_key(press(KeyCode::Char('p')));
            let log = request_rows(&st).iter().map(line_text).collect::<String>();
            assert!(log.contains("hidden") && log.contains("N1"));
            for forbidden in ["other", "original", "192.0.2.45", "peak-mirror"] {
                assert!(!log.contains(forbidden));
            }
            st.handle_key(press(KeyCode::Esc));
            st.handle_key(press(KeyCode::Enter));
            assert_eq!(st.filtered_connections().len(), 1);
            let trace = trace_rows(&st).iter().map(line_text).collect::<String>();
            assert!(trace.contains("所选节点: original") && trace.contains("实际出站: s1"));
            assert!(trace.contains("candidate_failed") && trace.contains("192.0.2.45 HK"));
            st.handle_key(press(KeyCode::Char('r')));
            assert_eq!(st.filtered_connections().len(), 2);
            st.update_snapshot(fixture_snapshot());
            st.handle_key(press(KeyCode::Char('4')));
            st.handle_key(press(KeyCode::Char('p')));
            assert_eq!(st.pane, TuiPane::Config);
        }

        #[test]
        fn v4_raw_extensions_survive_single_envelope_decode() {
            use serde_json::json;
            let mut raw = serde_json::to_value(fixture_snapshot()).unwrap();
            raw["connection_state"] = json!("disconnecting");
            raw["traffic"]["daily"] = json!({
                "date": "2026-12-23", "from_unix_ms": 1_798_000_000_000u64,
                "uploaded": 128, "downloaded": 128,
                "hourly": vec![json!({"uploaded":0,"downloaded":0}); 24],
                "days": [{"date":"2026-12-23","uploaded":128,"downloaded":128}],
                "routes": [{"policy":"Main", "node":"s1", "country_code":null,"uploaded":128,"downloaded":128}]
            });
            raw["traffic"]["daily"]["hourly"][1] = json!({"uploaded":128,"downloaded":128});
            raw["nodes"]["s1"]["path"] = json!({
                "hops": 9, "silent_from": 2, "silent_tail_from": 8,
                "silent_hops": 3, "unmapped_hops": 0,
                "segments": [
                    {"asn":4812,"class":"metro","hops":1,"first_ttl":1},
                    {"asn":4812,"class":"metro","hops":1,"first_ttl":3},
                    {"asn":4134,"class":"backbone","hops":2,"first_ttl":4},
                    {"asn":4809,"class":"premium","hops":2,"first_ttl":6}
                ],
                "details": [{"ttl":1,"addr":"192.0.2.1","asn":4812,"class":"metro","rtt_ms":1.5},
                            {"ttl":8,"addr":null,"class":"unknown"}],
                "observed_verdict":{"kind":"optimized","label":"CN2 GT"},
                "verdict_source":"可见 ASN 启发式", "note":"",
                "verdict":{"kind":"optimized","label":"CN2 GT"}
            });
            let mut st = TuiState::new(Sample::try_from(raw).unwrap(), String::new());
            assert_eq!(runtime_state(&st.raw, &st.snapshot.status), "正在断开");
            assert_eq!(line_text(&traffic_rows(&st, Rect::default())[0]), "今日流量 ↑128 B ↓128 B");
            assert_eq!(outbound(&st.snapshot.connections[0]), Some("s1"));
            assert!(traffic_rows(&st, Rect::default()).iter().any(|l| line_text(l).contains("峰值 01:00 │ 256 B")));
            let (title, rows) = path_rows(&st, None);
            assert!(title.contains("s1"));
            let body = rows.iter().map(line_text).collect::<Vec<_>>().join("\n");
            assert!(body.contains("9 跳 │ AS4812 › AS4134 › AS4809 │ 优化线路 CN2 GT"));
            assert!(body.contains("第 8 跳起无响应"));
            let gap = json!({"silent_from":2,"silent_tail_from":null});
            let gap_rows = hop_rows(&gap, &st.theme);
            assert_eq!(line_text(&gap_rows[1]).trim(), "第 2 跳首次无响应");
            assert!(body.contains("* * *") && body.contains("1.5ms"));
            st.update_snapshot(fixture_snapshot());
            assert_eq!(line_text(&path_rows(&st, None).1[0]), "未探测");
        }
    }
}

#[cfg(not(target_os = "ios"))]
pub(crate) fn run(args: TuiArgs) -> Result<Option<Value>, String> {
    imp::run(args)
}
