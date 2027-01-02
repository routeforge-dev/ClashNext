use crate::live_cli::ControllerArgs;
use serde_json::Value;

#[cfg_attr(target_os = "ios", allow(dead_code))]
pub(crate) const NON_TTY_CUI_HINT: &str =
    "non-interactive terminal; use 'cn groups --group <GROUP> --select <MEMBER>' or 'cn mode <rule|global|direct>'";

#[derive(clap::Args, Clone, Debug)]
pub(crate) struct CuiArgs {
    /// Review a local certificate without connecting or installing trust.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["review_profile", "convert", "test", "capture", "control", "http_controller", "secret", "group", "json"])]
    pub certificate_dir: Option<std::path::PathBuf>,
    /// Import, edit and compare a managed Clash profile or review an offline undo.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["convert", "test", "capture", "control", "http_controller", "secret", "group", "json"])]
    pub review_profile: Option<std::path::PathBuf>,
    /// Open offline node, template and full-profile tools (F9 when connected).
    #[arg(long, conflicts_with_all = ["control", "http_controller", "secret", "group", "json"])]
    pub convert: bool,
    /// Open offline tests without capture (F11; connected sessions also offer latency and routing tests).
    #[arg(long, conflicts_with_all = ["convert", "control", "http_controller", "secret", "group", "json"])]
    pub test: bool,
    /// Open offline sample capture (F1; connected sessions can also capture authorized TUN headers).
    #[arg(long, conflicts_with_all = ["convert", "test", "control", "http_controller", "secret", "group", "json"])]
    pub capture: bool,
    #[command(flatten)]
    pub controller: ControllerArgs,
    #[cfg(not(target_os = "ios"))]
    #[command(flatten)]
    pub network_files: crate::settings::NetworkFiles,
    /// Optional policy group name to pre-focus.
    #[arg(long)]
    pub group: Option<String>,
    /// URL used when triggering a live latency probe (`t`).
    #[arg(long, default_value = "https://www.gstatic.com/generate_204")]
    pub probe_url: String,
    /// Optional exit-IP metadata URL used when triggering a live probe (`t`).
    #[arg(long)]
    pub exit_url: Option<String>,
    /// Probe timeout in milliseconds (`t`).
    #[arg(long, default_value_t = 4000)]
    pub timeout_ms: u64,
    /// Emit structured Contract v3 JSON confirmation after selection.
    #[arg(long)]
    pub json: bool,
}

#[cfg(target_os = "ios")]
pub(crate) fn run(_args: CuiArgs) -> Result<Option<Value>, String> {
    Err("interactive CUI is not supported on iOS; use controller API".into())
}

#[cfg(not(target_os = "ios"))]
mod imp {
    use super::{CuiArgs, NON_TTY_CUI_HINT};
    use crate::live_cli::{block_on_cli, mode_label, node_exit, optional_count, probe_reading, sample_age, success_rate, write_stdout, ControllerPreview, LiveClient, NodeFilter};
    use crate::tui::terminal_ui::{column, field, query_tail, review_rows, rule_line, takeover_keys, truncate_to_cols, Link, Sample, Tool};
    use crate::tui::TitleInk;
    use cn_client::{series, GroupSnapshotV2, RuntimeNodeSnapshotV2, RuntimeSnapshotV2};
    use crossterm::{
        cursor::{Hide, MoveToColumn, MoveUp, Show},
        event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
        execute, queue,
        style::{ResetColor, SetBackgroundColor, SetForegroundColor},
        terminal::{self, Clear, ClearType},
    };
    use serde_json::{json, Value};
    use std::{
        io::{self, IsTerminal, Write},
        sync::Once,
        time::Duration,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum CuiFocus {
        Groups,
        Candidates,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum CuiCommand {
        #[cfg(target_os = "linux")]
        DesktopTakeover(u8),
        None,
        Cancel,
        Probe {
            target: String,
            url_override: Option<String>,
        },
        Confirm {
            group: String,
            member: String,
        },
    }

    pub(crate) struct CuiModel {
        pub snapshot: RuntimeSnapshotV2,
        raw: Value,
        pub endpoint: String,
        pub focus: CuiFocus,
        pub group_query: String,
        pub candidate_query: String,
        node_filter: NodeFilter,
        pub filter_locked: bool,
        pub selected_group_name: String,
        pub group_cursor: usize,
        pub candidate_cursor: usize,
        pub status_note: String,
        rule_page: Option<RulePage>,
    }

    pub(crate) fn fuzzy_score(query: &str, candidate: &str) -> Option<i64> {
        let q = query.trim();
        if q.is_empty() {
            return Some(0);
        }
        let q_low = q.to_ascii_lowercase();
        let c_low = candidate.to_ascii_lowercase();
        if c_low == q_low {
            return Some(10_000);
        }
        if c_low.starts_with(&q_low) {
            return Some(5_000 - (c_low.len() as i64));
        }
        if let Some(pos) = c_low.find(&q_low) {
            return Some(2_500 - (pos as i64) * 8 - (c_low.len() as i64));
        }
        let q_chars: Vec<char> = q_low.chars().collect();
        let c_chars: Vec<char> = c_low.chars().collect();
        let mut qi = 0usize;
        let mut score = 500i64;
        let mut prev_match_idx: Option<usize> = None;
        for (ci, &ch) in c_chars.iter().enumerate() {
            if qi < q_chars.len() && ch == q_chars[qi] {
                if let Some(prev) = prev_match_idx {
                    if ci == prev + 1 {
                        score += 24;
                    } else {
                        score -= (ci - prev - 1) as i64;
                    }
                }
                if ci == 0 || matches!(c_chars[ci - 1], '-' | '_' | '.' | '/' | ' ' | ':') {
                    score += 18;
                }
                prev_match_idx = Some(ci);
                qi += 1;
            }
        }
        if qi == q_chars.len() {
            Some(score - (c_chars.len() as i64))
        } else {
            None
        }
    }

    fn ordered_group_names(snap: &RuntimeSnapshotV2) -> Vec<String> {
        let mut out = Vec::new();
        for name in &snap.group_order {
            if snap.groups.contains_key(name) {
                out.push(name.clone());
            }
        }
        for name in snap.groups.keys() {
            if !out.iter().any(|g| g == name) {
                out.push(name.clone());
            }
        }
        out
    }

    fn choose_initial_group(
        snap: &RuntimeSnapshotV2,
        requested: Option<&str>,
    ) -> Result<String, String> {
        let order = ordered_group_names(snap);
        if order.is_empty() {
            return Err("runtime snapshot contains no policy groups".into());
        }
        if let Some(req) = requested {
            if snap.groups.contains_key(req) {
                return Ok(req.to_owned());
            }
            if let Some(found) = order.iter().find(|g| g.eq_ignore_ascii_case(req)) {
                return Ok(found.clone());
            }
            return Err(format!("unknown policy group '{req}'"));
        }
        if snap.mode.eq_ignore_ascii_case("global") && snap.groups.contains_key("GLOBAL") {
            return Ok("GLOBAL".to_owned());
        }
        if let Some(g) = order.iter().find(|g| {
            g.as_str() != "GLOBAL"
                && snap
                    .groups
                    .get(*g)
                    .is_some_and(|info| info.kind == "select")
        }) {
            return Ok(g.clone());
        }
        if let Some(g) = order.iter().find(|g| {
            snap.groups
                .get(*g)
                .is_some_and(|info| info.kind == "select")
        }) {
            return Ok(g.clone());
        }
        Ok(order[0].clone())
    }

    mod theme {
        use crate::tui::terminal_ui::Palette;
        use crate::tui::TitleInk;
        use crossterm::style::Color;

        pub(super) type Theme = Palette<Color>;

        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(super) enum Tone {
            Body,
            Panel,
            Detail,
            Bar,
            Heading(TitleInk),
            Current,
            Data(usize),
        }

        pub(super) fn rgb(r: u8, g: u8, b: u8) -> Color {
            Color::Rgb { r, g, b }
        }

        pub(super) fn colors(p: &Theme, tone: Tone) -> (Color, Color) {
            match tone {
                Tone::Body => (p.text, p.paper),
                Tone::Panel => (p.text, p.panel),
                Tone::Detail => (p.muted, p.paper),
                Tone::Bar => (p.command_text, p.command),
                Tone::Heading(ink) => (p.command_title[ink as usize], p.command),
                Tone::Current => (p.signal_text, p.signal),
                Tone::Data(i) => (p.data[i], p.paper),
            }
        }
    }

    use theme::{Theme, Tone};
    type Row = Vec<(Tone, String)>;
    const MISSING: &str = "未采样";

    fn format_opt_ms(v: Option<u64>) -> String {
        v.map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| MISSING.into())
    }

    struct RulePage {
        entries: Vec<String>,
        len: usize,
        cursor: usize,
    }

    impl RulePage {
        fn from_json(raw: &Value) -> Self {
            // Only a complete, ordered array can establish comparison order.
            let entries: Vec<_> = raw["rules"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|v| {
                    if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                        return s.to_owned();
                    }
                    let parts: Vec<_> = ["type", "payload", "proxy"]
                        .iter()
                        .filter_map(|&k| v[k].as_str().filter(|s| !s.trim().is_empty()))
                        .collect();
                    if parts.is_empty() {
                        MISSING.into()
                    } else {
                        parts.join(" │ ")
                    }
                })
                .collect();
            let len = raw["rule_count"].as_u64().map_or(entries.len(), |n| n as usize);
            Self { entries, len, cursor: 0 }
        }

        fn up(&mut self) {
            self.cursor = self.cursor.saturating_sub(1);
        }

        fn down(&mut self) {
            self.cursor = self
                .cursor
                .saturating_add(1)
                .min(self.len.saturating_sub(1));
        }
    }

    fn format_node_metrics(node: &RuntimeNodeSnapshotV2, hs: &str, probe: &str, width: usize) -> String {
        let health = match node.observed_health() {
            Some(true) => "UP",
            Some(false) => "DOWN",
            None => MISSING,
        };
        let ewma = format_opt_ms(node.ewma_rtt_ms);
        let (ok, fail) = (node.success_count, node.failure_count);
        let stability = if ok == 0 && fail == 0 {
            format!("OK/FAIL={MISSING}")
        } else if (ok.max(1).ilog10() + fail.max(1).ilog10()) as usize + "OK/FAIL=0/0".len() > width {
            format!("OK={ok} FAIL={fail}")
        } else {
            format!("OK/FAIL={ok}/{fail}")
        };
        let err = node
            .last_error
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(MISSING);
        format!(
            "[{}] {} HS={} PROBE={} EWMA={} {} ERR={}",
            series::protocol_label(&node.protocol), health, hs, probe, ewma, stability, err
        )
    }

    // Break between readings, not inside a label or its value. Leave the marker
    // gutter on continuation lines so they cannot look like another node.
    fn member_detail(rows: &mut Vec<Row>, index: usize, text: &str, width: usize) {
        let cells = width - 2;
        let mut start = 0;
        let mut used = 0;
        let mut push = |start: usize, end: usize| {
            rows.push(vec![
                (Tone::Data(index), if start == 0 { "▪ " } else { "  " }.into()),
                (Tone::Detail, field(&text[start..end], cells)),
            ]);
        };
        let mut pos = 0;
        for word in text.split(' ') {
            let size = ratatui::text::Span::raw(word).width();
            if used != 0 && used + size > cells {
                push(start, pos - 1);
                start = pos;
                used = 0;
            }
            used += size + 1;
            pos += word.len() + 1;
        }
        push(start, text.len());
    }

    fn viewport(len: usize, cursor: usize, n: usize) -> usize {
        cursor.saturating_sub(n / 2).min(len.saturating_sub(n))
    }

    fn row(tone: Tone, label: &str, width: usize) -> Row {
        vec![(tone, field(label, width))]
    }

    // Header and data share the exact cell boundaries, including the exit chip.
    const EXIT_WIDTH: usize = 13;
    const METRIC_WIDTHS: [usize; 4] = [10, 12, 13, 8];

    fn member_columns(tone: Tone, w: usize, label: &str, metrics: [&str; 4]) -> Row {
        let name_width = w - EXIT_WIDTH - METRIC_WIDTHS.iter().sum::<usize>();
        let mut head = Vec::with_capacity(7);
        head.push((tone, column(label, name_width)));
        for (text, width) in metrics.into_iter().zip(METRIC_WIDTHS) {
            head.push((tone, column(text, width)));
        }
        head
    }

    impl CuiModel {
        pub(crate) fn new(
            sample: impl Into<Sample>,
            endpoint: String,
            requested_group: Option<&str>,
        ) -> Result<Self, String> {
            let Sample { typed: snapshot, raw } = sample.into();
            let initial_group = choose_initial_group(&snapshot, requested_group)?;
            let mut model = Self {
                snapshot,
                raw,
                endpoint,
                focus: CuiFocus::Candidates,
                group_query: String::new(),
                candidate_query: String::new(),
                node_filter: NodeFilter::All,
                filter_locked: false,
                selected_group_name: initial_group,
                group_cursor: 0,
                candidate_cursor: 0,
                rule_page: None,
                status_note: "输入筛选 │ Ctrl+U 清空 │ Ctrl+T 探测".into(),
            };
            model.sync_cursors_to_current();
            Ok(model)
        }

        fn update_snapshot(&mut self, sample: Sample, note: Option<String>) {
            let current_candidate = self.highlighted_candidate();
            self.raw = sample.raw;
            self.snapshot = sample.typed;
            if !self.snapshot.groups.contains_key(&self.selected_group_name) {
                if let Ok(fallback) = choose_initial_group(&self.snapshot, None) {
                    self.selected_group_name = fallback;
                }
            }
            let groups = self.filtered_groups();
            if let Some(pos) = groups.iter().position(|g| g == &self.selected_group_name) {
                self.group_cursor = pos;
            } else {
                self.group_cursor = self.group_cursor.min(groups.len().saturating_sub(1));
                if let Some(g) = groups.get(self.group_cursor) {
                    self.selected_group_name = g.clone();
                }
            }
            let cands = self.filtered_candidates();
            if let Some(prev) = current_candidate {
                if let Some(pos) = cands.iter().position(|c| c == &prev) {
                    self.candidate_cursor = pos;
                } else {
                    self.candidate_cursor =
                        self.candidate_cursor.min(cands.len().saturating_sub(1));
                }
            } else {
                self.candidate_cursor = self.candidate_cursor.min(cands.len().saturating_sub(1));
            }
            if let Some(msg) = note {
                self.status_note = msg;
            }
        }

        fn sync_cursors_to_current(&mut self) {
            let groups = self.filtered_groups();
            if let Some(pos) = groups.iter().position(|g| g == &self.selected_group_name) {
                self.group_cursor = pos;
            } else if let Some(first) = groups.first() {
                self.group_cursor = 0;
                self.selected_group_name = first.clone();
            }
            self.align_candidate_cursor_to_now();
        }

        fn align_candidate_cursor_to_now(&mut self) {
            let now_opt = self
                .snapshot
                .groups
                .get(&self.selected_group_name)
                .map(|g| g.now.clone());
            let cands = self.filtered_candidates();
            if let Some(now) = now_opt {
                if let Some(pos) = cands.iter().position(|m| m == &now) {
                    self.candidate_cursor = pos;
                    return;
                }
            }
            self.candidate_cursor = 0;
        }

        pub(crate) fn filtered_groups(&self) -> Vec<String> {
            let order = ordered_group_names(&self.snapshot);
            if self.group_query.trim().is_empty() {
                return order;
            }
            let mut scored: Vec<(i64, usize, String)> = order
                .into_iter()
                .enumerate()
                .filter_map(|(idx, name)| {
                    let mut best = fuzzy_score(&self.group_query, &name);
                    if best.is_none() {
                        if let Some(g) = self.snapshot.groups.get(&name) {
                            best = fuzzy_score(&self.group_query, &g.now).map(|s| s - 200);
                        }
                    }
                    best.map(|s| (s, idx, name))
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            scored.into_iter().map(|(_, _, name)| name).collect()
        }

        pub(crate) fn filtered_candidates(&self) -> Vec<String> {
            let Some(group) = self.snapshot.groups.get(&self.selected_group_name) else {
                return Vec::new();
            };
            let candidates = group.all.iter().filter(|member| self.node_filter == NodeFilter::All ||
                self.node_filter.matches(member, &self.raw["nodes"][member.as_str()], self.snapshot.sampled_unix_ms));
            if self.candidate_query.trim().is_empty() {
                return candidates.cloned().collect();
            }
            let mut scored: Vec<(i64, usize, String)> = candidates.enumerate()
                .filter_map(|(idx, member)| {
                    let mut best = fuzzy_score(&self.candidate_query, member);
                    if best.is_none() {
                        if let Some(node) = self.snapshot.nodes.get(member) {
                            let exit = node_exit(&self.raw["nodes"][member], self.snapshot.sampled_unix_ms);
                            let meta = exit.current.map(|current| format!("{} {current}", node.protocol));
                            best = fuzzy_score(&self.candidate_query, meta.as_deref().unwrap_or(&node.protocol))
                                .map(|s| s - 300);
                        }
                    }
                    best.map(|s| (s, idx, member.clone()))
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            scored.into_iter().map(|(_, _, m)| m).collect()
        }

        pub(crate) fn active_group(&self) -> Option<&GroupSnapshotV2> {
            self.snapshot.groups.get(&self.selected_group_name)
        }

        pub(crate) fn highlighted_candidate(&self) -> Option<String> {
            let cands = self.filtered_candidates();
            cands.get(self.candidate_cursor).cloned()
        }

        fn active_query(&self) -> &str {
            match self.focus {
                CuiFocus::Groups => &self.group_query,
                CuiFocus::Candidates => &self.candidate_query,
            }
        }

        fn active_query_mut(&mut self) -> &mut String {
            match self.focus {
                CuiFocus::Groups => &mut self.group_query,
                CuiFocus::Candidates => &mut self.candidate_query,
            }
        }

        fn move_up(&mut self) {
            match self.focus {
                CuiFocus::Groups => {
                    let groups = self.filtered_groups();
                    if groups.is_empty() {
                        return;
                    }
                    if self.group_cursor > 0 {
                        self.group_cursor -= 1;
                    } else {
                        self.group_cursor = groups.len() - 1;
                    }
                    self.selected_group_name = groups[self.group_cursor].clone();
                    self.candidate_query.clear();
                    self.align_candidate_cursor_to_now();
                }
                CuiFocus::Candidates => {
                    let cands = self.filtered_candidates();
                    if cands.is_empty() {
                        return;
                    }
                    if self.candidate_cursor > 0 {
                        self.candidate_cursor -= 1;
                    } else {
                        self.candidate_cursor = cands.len() - 1;
                    }
                }
            }
        }

        fn move_down(&mut self) {
            match self.focus {
                CuiFocus::Groups => {
                    let groups = self.filtered_groups();
                    if groups.is_empty() {
                        return;
                    }
                    self.group_cursor = (self.group_cursor + 1) % groups.len();
                    self.selected_group_name = groups[self.group_cursor].clone();
                    self.candidate_query.clear();
                    self.align_candidate_cursor_to_now();
                }
                CuiFocus::Candidates => {
                    let cands = self.filtered_candidates();
                    if cands.is_empty() {
                        return;
                    }
                    self.candidate_cursor = (self.candidate_cursor + 1) % cands.len();
                }
            }
        }

        pub(crate) fn handle_key(&mut self, key: KeyEvent) -> CuiCommand {
            if key.kind == KeyEventKind::Release {
                return CuiCommand::None;
            }
            #[cfg(target_os = "linux")]
            if self.rule_page.is_none() && key.kind == KeyEventKind::Press && matches!(key.code, KeyCode::F(3..=5)) {
                if let KeyCode::F(n) = key.code { return CuiCommand::DesktopTakeover(n); }
            }
            if key.code == KeyCode::F(2) {
                if key.kind != KeyEventKind::Press {
                    return CuiCommand::None;
                }
                self.rule_page = if self.rule_page.is_some() {
                    None
                } else {
                    Some(RulePage::from_json(&self.raw))
                };
                return CuiCommand::None;
            }
            if let Some(page) = &mut self.rule_page {
                let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                match key.code {
                    KeyCode::Esc => return CuiCommand::Cancel,
                    KeyCode::Char('c' | 'C') if ctrl => return CuiCommand::Cancel,
                    KeyCode::Up | KeyCode::Char('k') => page.up(),
                    KeyCode::Down | KeyCode::Char('j') => page.down(),
                    KeyCode::Char('p' | 'P') if ctrl => page.up(),
                    KeyCode::Char('n' | 'N') if ctrl => page.down(),
                    KeyCode::Home => page.cursor = 0,
                    KeyCode::End => page.cursor = page.len.saturating_sub(1),
                    KeyCode::Enter | KeyCode::Tab | KeyCode::BackTab => self.rule_page = None,
                    _ => {}
                }
                return CuiCommand::None;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) {
                match key.code {
                    KeyCode::Char('c') | KeyCode::Char('C') => return CuiCommand::Cancel,
                    KeyCode::Char('p') | KeyCode::Char('P') => {
                        self.move_up();
                        return CuiCommand::None;
                    }
                    KeyCode::Char('n') | KeyCode::Char('N') => {
                        self.move_down();
                        return CuiCommand::None;
                    }
                    KeyCode::Char('u') | KeyCode::Char('U') => {
                        self.active_query_mut().clear();
                        self.filter_locked = false;
                        match self.focus {
                            CuiFocus::Groups => {
                                let groups = self.filtered_groups();
                                if let Some(pos) =
                                    groups.iter().position(|g| g == &self.selected_group_name)
                                {
                                    self.group_cursor = pos;
                                }
                            }
                            CuiFocus::Candidates => {
                                self.align_candidate_cursor_to_now();
                            }
                        }
                        return CuiCommand::None;
                    }
                    KeyCode::Char('t') | KeyCode::Char('T') => {
                        return self.build_probe_command();
                    }
                    _ => return CuiCommand::None,
                }
            }

            match key.code {
                KeyCode::Esc => CuiCommand::Cancel,
                KeyCode::F(12) if key.kind == KeyEventKind::Press => {
                    self.node_filter = self.node_filter.next();
                    self.focus = CuiFocus::Candidates;
                    self.align_candidate_cursor_to_now();
                    self.status_note = format!("节点筛选：{}", self.node_filter.label());
                    CuiCommand::None
                }
                KeyCode::Tab | KeyCode::BackTab => {
                    self.focus = match self.focus {
                        CuiFocus::Groups => CuiFocus::Candidates,
                        CuiFocus::Candidates => CuiFocus::Groups,
                    };
                    self.filter_locked = false;
                    CuiCommand::None
                }
                KeyCode::Left => {
                    self.focus = CuiFocus::Groups;
                    self.filter_locked = false;
                    CuiCommand::None
                }
                KeyCode::Right => {
                    self.focus = CuiFocus::Candidates;
                    self.filter_locked = false;
                    CuiCommand::None
                }
                KeyCode::Up => {
                    self.move_up();
                    CuiCommand::None
                }
                KeyCode::Down => {
                    self.move_down();
                    CuiCommand::None
                }
                KeyCode::Backspace => {
                    if self.active_query_mut().pop().is_none() {
                        self.filter_locked = false;
                    }
                    self.clamp_after_filter_edit();
                    CuiCommand::None
                }
                KeyCode::Enter => match self.focus {
                    CuiFocus::Groups => {
                        let groups = self.filtered_groups();
                        if let Some(chosen) = groups.get(self.group_cursor).cloned() {
                            self.selected_group_name = chosen;
                            self.candidate_query.clear();
                            self.align_candidate_cursor_to_now();
                            self.focus = CuiFocus::Candidates;
                            self.filter_locked = false;
                        }
                        CuiCommand::None
                    }
                    CuiFocus::Candidates => {
                        let Some(group) = self.active_group() else {
                            self.status_note = "No active group available".to_owned();
                            return CuiCommand::None;
                        };
                        if group.kind != "select" {
                            self.status_note = format!(
                                "策略组「{}」由 {} 自动选择，请按 Tab/← 切换到手选组",
                                group.name, series::group_kind_label(&group.kind)
                            );
                            return CuiCommand::None;
                        }
                        let Some(member) = self.highlighted_candidate() else {
                            self.status_note = "No matching candidate node".to_owned();
                            return CuiCommand::None;
                        };
                        CuiCommand::Confirm {
                            group: self.selected_group_name.clone(),
                            member,
                        }
                    }
                },
                KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::ALT) => {
                    let query_empty = self.active_query().is_empty() && !self.filter_locked;
                    if query_empty {
                        match ch {
                            'j' => {
                                self.move_down();
                                return CuiCommand::None;
                            }
                            'k' => {
                                self.move_up();
                                return CuiCommand::None;
                            }
                            't' => {
                                return self.build_probe_command();
                            }
                            '/' => {
                                self.filter_locked = true;
                                self.status_note =
                                    "Filter input locked (type any char, Backspace/Ctrl+U to clear)"
                                        .to_owned();
                                return CuiCommand::None;
                            }
                            _ => {}
                        }
                    }
                    if !ch.is_control() {
                        self.active_query_mut().push(ch);
                        self.clamp_after_filter_edit();
                    }
                    CuiCommand::None
                }
                _ => CuiCommand::None,
            }
        }

        fn clamp_after_filter_edit(&mut self) {
            match self.focus {
                CuiFocus::Groups => {
                    let groups = self.filtered_groups();
                    self.group_cursor = 0;
                    if let Some(first) = groups.first() {
                        if first != &self.selected_group_name {
                            self.selected_group_name = first.clone();
                            self.candidate_query.clear();
                            self.align_candidate_cursor_to_now();
                        }
                    }
                }
                CuiFocus::Candidates => {
                    if self.candidate_query.is_empty() {
                        self.align_candidate_cursor_to_now();
                    } else {
                        self.candidate_cursor = 0;
                    }
                }
            }
        }

        fn build_probe_command(&mut self) -> CuiCommand {
            let url_override = self.active_group().and_then(|g| g.url.clone());
            let target = match self.focus {
                CuiFocus::Groups => self.selected_group_name.clone(),
                CuiFocus::Candidates => match self.highlighted_candidate() {
                    None => {
                        self.status_note = "没有匹配的成员，未发起探测".into();
                        return CuiCommand::None;
                    }
                    Some(member) if matches!(member.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP") => self.selected_group_name.clone(),
                    Some(member) => member,
                },
            };
            self.status_note = format!("Probing '{target}'...");
            CuiCommand::Probe {
                target,
                url_override,
            }
        }

        fn group_rows(&self, w: usize, h: usize) -> Vec<Row> {
            let mut rows = Vec::new();
            let groups = self.filtered_groups();
            let order = ordered_group_names(&self.snapshot);
            if h >= 2 {
                let title = format!("// GROUPS 策略组 │ {}", groups.len());
                rows.push(row(Tone::Heading(TitleInk::Policies), &title, w));
            }
            let n = h - rows.len();
            let start = viewport(groups.len(), self.group_cursor, n);
            for (i, name) in groups.iter().enumerate().skip(start).take(n) {
                let selected = name == &self.selected_group_name;
                let focused = self.focus == CuiFocus::Groups && i == self.group_cursor;
                let mark = match (focused, selected) {
                    (true, true) => ">*",
                    (true, false) => "> ",
                    (false, true) => " *",
                    _ => "  ",
                };
                // Fuzzy ranking changes the viewport, not a group's order number.
                let number = order
                    .iter()
                    .position(|s| s == name)
                    .map(|i| format!("{:02}", i + 1))
                    .unwrap_or_else(|| MISSING.to_owned());
                let detail = self
                    .snapshot
                    .groups
                    .get(name)
                    .map(|g| format!("{} -> {}", series::group_kind_label(&g.kind), g.now))
                    .unwrap_or_else(|| MISSING.to_owned());
                let label = format!("{mark}{number} {name} ({detail})");
                let tone = if focused { Tone::Current } else { Tone::Body };
                if w >= 12 {
                    rows.push(vec![
                        (Tone::Data(series::policy(name)), "▪ ".into()),
                        (tone, field(&label, w - 2)),
                    ]);
                } else {
                    rows.push(row(tone, &label, w));
                }
            }
            if groups.is_empty() && n > 0 {
                rows.push(row(Tone::Body, "没有匹配的策略组", w));
            }
            rows
        }

        fn member_block(&self, i: usize, member: &str, w: usize) -> Vec<Row> {
            let cursor = self.focus == CuiFocus::Candidates && i == self.candidate_cursor;
            let tone = if cursor { Tone::Current } else { Tone::Body };
            let marker = if cursor { ">" } else { " " };
            let active = self.active_group().is_some_and(|g| g.now == member);
            let tag = if active { "[ACTIVE] " } else { "" };
            let label = format!("{marker} {tag}{member}");
            let node = self.snapshot.nodes.get(member);
            let hs = format_opt_ms(node.and_then(|n| n.handshake_rtt_ms));
            let probe = probe_reading(node.and_then(|n| n.probe_rtt_ms),
                node.and_then(|n| n.last_error.as_deref()), MISSING);
            let success = success_rate(node.and_then(|n| n.success_ewma_ppm));
            let drops = optional_count(node.and_then(|n| n.disconnect_count));
            let reading = node_exit(&self.raw["nodes"][member], self.snapshot.sampled_unix_ms);
            let verified = reading.status;
            let mismatch = reading.mismatch(member);
            let exit = if node.is_some() { reading.region_label(mismatch) } else { MISSING.into() };
            let (detail, address) = if let Some(n) = node {
                let address = match &reading.current {
                    Some(current) => format!("{verified} │ 出口 {current}"),
                    // The first line already names the verification state. Use
                    // this space for actual activity, not a duplicate exit label.
                    None => {
                        let age = sample_age(self.snapshot.sampled_unix_ms, n.last_sample_unix_ms, MISSING);
                        format!("活动连接 {} │ 最近采样 {age}", n.active_connections)
                    }
                };
                (format_node_metrics(n, &hs, &probe, w.saturating_sub(2)), address)
            } else if let Some(g) = self.snapshot.groups.get(member) {
                (format!("[GROUP: {} -> {}]", series::group_kind_label(&g.kind), g.now), String::new())
            } else {
                ("[BUILTIN]".to_owned(), String::new())
            };
            let mut rows = Vec::new();
            let mut head = if w >= 72 {
                member_columns(tone, w, &label, [&hs, &probe, &success, &drops])
            } else if w >= 34 {
                vec![(tone, column(&label, w - EXIT_WIDTH))]
            } else {
                row(tone, &label, w)
            };
            if w >= 34 {
                if let Some(cc) = reading.country() {
                    head.push((Tone::Data(series::region(cc)), "■".into()));
                } else {
                    head.push((tone, " ".into()));
                }
                head.push(if mismatch == Some(true) {
                    (Tone::Data(series::ORANGE), "!".into())
                } else {
                    (tone, " ".into())
                });
                head.push((tone, field(&exit, EXIT_WIDTH - 2)));
            }
            rows.push(head);
            if w < 34 {
                rows.push(if mismatch == Some(true) && w > 0 {
                    vec![(Tone::Data(series::ORANGE), "!".into()), (Tone::Body, field(&exit, w - 1))]
                } else if mismatch.is_some() {
                    row(Tone::Body, &exit, w)
                } else {
                    row(Tone::Body, &format!("出口 {exit}"), w)
                });
            }
            if w < 72 {
                let fields = [
                    format!("握手 RTT {hs}"),
                    format!("端到端 RTT {probe}"),
                    format!("EWMA 成功率 {success}"),
                    format!("掉线次数 {drops}"),
                ];
                if w >= 38 {
                    for pair in fields.chunks_exact(2) {
                        let mid = w / 2 + 1;
                        rows.push(vec![
                            (Tone::Body, column(&pair[0], mid)),
                            (Tone::Body, field(&pair[1], w - mid)),
                        ]);
                    }
                } else {
                    rows.extend(fields.iter().map(|s| row(Tone::Body, s, w)));
                }
            }
            if let Some(n) = node.filter(|_| w >= 2) {
                member_detail(&mut rows, series::verification(verified), &address, w);
                member_detail(&mut rows, series::protocol(&n.protocol), &detail, w);
            } else {
                rows.push(row(Tone::Detail, &detail, w));
            }
            rows
        }

        fn member_rows(&self, members: &[String], w: usize, h: usize, stacked: bool) -> Vec<Row> {
            if h == 0 { return Vec::new(); }
            let cursor = self.candidate_cursor.min(members.len().saturating_sub(1));
            let selected = members.get(cursor).map(|m| self.member_block(cursor, m, w)).unwrap_or_default();
            let mut rows = Vec::new();
            if stacked {
                let groups = (h / 3).max(1).min(self.snapshot.groups.len() + 1);
                let reserve = if self.focus == CuiFocus::Candidates { selected.len().max(1) } else { 0 };
                let minimum = usize::from(h > 1 || self.focus == CuiFocus::Groups);
                rows = self.group_rows(w, groups.min(h.saturating_sub(reserve).max(minimum)));
            }
            if w >= 72 && h - rows.len() > selected.len().max(1) {
                let mut title = member_columns(
                    Tone::Heading(TitleInk::Nodes),
                    w,
                    "成员",
                    ["握手 RTT", "端到端 RTT", "EWMA 成功率", "掉线/次"],
                );
                title.push((Tone::Heading(TitleInk::Trace), field("出口", EXIT_WIDTH)));
                rows.push(title);
            }
            if members.is_empty() {
                if rows.len() < h { rows.push(row(Tone::Body, "  没有匹配的成员", w)); }
                return rows;
            }
            // Records have different heights. Fit whole preceding records only
            // after reserving the selected one; a fixed stride can hide focus.
            let first = rows.len();
            let available = h - first;
            let spare = available.saturating_sub(selected.len());
            for i in (0..cursor).rev() {
                let used = rows.len() - first;
                if used >= spare || (cursor + 1 < members.len() && used >= spare / 2) { break; }
                let block = self.member_block(i, &members[i], w);
                if block.len() > spare - used { break; }
                rows.extend(block.into_iter().rev());
            }
            rows[first..].reverse();
            rows.extend(selected.into_iter().take(h - rows.len()));
            for (i, name) in members.iter().enumerate().skip(cursor + 1) {
                if rows.len() >= h { break; }
                rows.extend(self.member_block(i, name, w).into_iter().take(h - rows.len()));
            }
            rows
        }
        fn rule_rows(&self, page: &RulePage, w: usize, h: usize) -> Vec<Row> {
            let mut lines = Vec::new();
            if h >= 3 {
                let title = format!(
                    "// RULES 规则 {} │ 快照：{} │ 本次加载以来 │ 编号即比对顺序",
                    self.snapshot.rule_count, self.snapshot.takeover.guard().label()
                );
                lines.push(row(Tone::Heading(TitleInk::Rules), &title, w));
            }
            if page.entries.is_empty() && self.snapshot.rule_kinds.is_empty() && (h >= 4 || page.len == 0) {
                lines.push(row(Tone::Body, "规则明细：未采样", w));
            }
            if page.len > 0 {
                let n = h.saturating_sub(lines.len() + 1).max(1);
                let start = viewport(page.len, page.cursor, n);
                for i in start..(start + n).min(page.len) {
                    let (mark, tone) = if i == page.cursor {
                        (">", Tone::Current)
                    } else {
                        (" ", Tone::Body)
                    };
                    let detail = rule_line(&self.snapshot, self.raw["rule_hits"].is_object(), i);
                    let line = match page.entries.get(i) {
                        Some(label) => format!("{mark}{:04} │ {label} │ {detail}", i + 1),
                        None => format!("{mark}{:04} │ {detail}", i + 1),
                    };
                    lines.push(row(tone, &line, w));
                }
            }
            if lines.len() < h {
                lines.push(row(
                    Tone::Bar,
                    "F2 返回  F11 测试 │ F1 抓包  ↑↓/jk 移动  Home/End 首尾  Esc 取消",
                    w,
                ));
            }
            lines
        }

        fn frame(&self, cols: u16, rows: u16) -> Vec<Row> {
            let w = usize::from(cols.saturating_sub(1));
            let h = usize::from(rows.saturating_sub(1));
            if w == 0 || h == 0 {
                return Vec::new();
            }
            if let Some(page) = &self.rule_page {
                return self.rule_rows(page, w, h);
            }
            let mut lines = Vec::new();
            if h >= 4 {
                let (pane, ink) = if self.focus == CuiFocus::Groups {
                    ("GROUPS", TitleInk::Policies)
                } else {
                    ("NODES", TitleInk::Nodes)
                };
                let guard = self.snapshot.takeover.guard().label();
                let mode = mode_label(&self.snapshot.mode);
                let title = if w >= 60 {
                    format!(" // CLASHNEXT  [{pane}]  │  {mode}  │  快照：{guard}  │  {}  │  {} ", self.snapshot.engine, self.endpoint)
                } else {
                    format!("快照：{guard} │ [{pane}]  │  {mode}")
                };
                lines.push(row(Tone::Heading(ink), &title, w));
            }
            let members = self.filtered_candidates();
            if h >= 6 {
                let lock = if self.filter_locked { "[LOCK] " } else { "" };
                let prefix = if self.node_filter != NodeFilter::All && self.focus == CuiFocus::Candidates {
                    format!("{} {lock}> ", self.node_filter.label())
                } else if w < 32 {
                    "/ ".to_owned()
                } else if self.focus == CuiFocus::Groups {
                    format!("筛选策略组 {lock}> ")
                } else {
                    format!("筛选「{}」成员 {lock}> ", truncate_to_cols(&self.selected_group_name, w / 4))
                };
                let available = w.saturating_sub(ratatui::text::Span::raw(prefix.as_str()).width() + 1);
                let mut query = format!("{prefix}{}_", query_tail(self.active_query(), available));
                // The focused name gets the full row's remaining space even when
                // adjacent metric columns constrain its label in the table.
                if let Some(name) = members.get(self.candidate_cursor).filter(|_| self.focus == CuiFocus::Candidates) {
                    let used = ratatui::text::Span::raw(query.as_str()).width();
                    if w > used + 3 {
                        query.push_str(" │ ");
                        query.push_str(name);
                    }
                }
                lines.push(row(Tone::Panel, &query, w));
            }
            let features = h >= 14;
            let budget = h - lines.len() - usize::from(h >= 2) - usize::from(h >= 7) - usize::from(features);
            if cols >= 100 {
                let l = (w / 4).min(32);
                let r = w - l - 3;
                let mut left = self.group_rows(l, budget).into_iter();
                let mut right = self.member_rows(&members, r, budget, false).into_iter();
                for _ in 0..left.len().max(right.len()) {
                    let mut pair = left.next().unwrap_or_else(|| row(Tone::Body, "", l));
                    pair.push((Tone::Body, " │ ".to_owned()));
                    pair.extend(right.next().unwrap_or_else(|| row(Tone::Body, "", r)));
                    lines.push(pair);
                }
            } else {
                lines.extend(self.member_rows(&members, w, budget, true));
            }
            if h >= 7 {
                let label = if w >= 56 { format!(" // STATUS │ {}", self.status_note) } else { self.status_note.clone() };
                lines.push(row(Tone::Heading(TitleInk::Requests), &label, w));
            }
            if features {
                lines.push(row(Tone::Heading(TitleInk::Diagnostics), crate::tui::terminal_ui::feature_keys(w), w));
            }
            if h >= 2 {
                let action = if self.focus == CuiFocus::Groups { "Enter 展开" } else { "Enter 切换" };
                let help = match w {
                    64.. if !features => "Ctrl+E 网络增强 │ F11 测试 │ F1 抓包  Enter Esc Tab F2 F6-10 F12".to_owned(),
                    47.. if !features => "Ctrl+E 增强 F11 测试 F1 抓包 Enter Esc Tab".to_owned(),
                    78.. if cfg!(target_os = "linux") => format!("{action} Esc Tab F12筛 F2规则 F9转换 F10缓存 {} F6切 F7存 F8组", takeover_keys(w)),
                    80.. => format!("{action} Esc取消 Tab换栏 /筛 t测 F12状态 F2规则 F6切 F7存 F8组 F9转换 F10缓存"),
                    47.. => "Enter Esc Tab F12筛 F2规则 F6-8 F9转换 F10缓存".to_owned(),
                    30.. => "F11 测试 │ F1 抓包  Enter Esc".to_owned(),
                    _ => "Enter Esc Tab / t".to_owned(),
                };
                lines.push(row(Tone::Bar, &help, w));
            }
            lines
        }

        #[cfg(test)]
        pub(crate) fn render_lines(&self, cols: u16, rows: u16) -> Vec<String> {
            self.frame(cols, rows)
                .into_iter()
                .map(|r| r.into_iter().map(|(_, s)| s).collect::<String>())
                .collect()
        }
    }

    fn install_panic_hook_once() {
        static HOOK_ONCE: Once = Once::new();
        HOOK_ONCE.call_once(|| {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let _ = terminal::disable_raw_mode();
                let mut out = io::stdout();
                if std::env::var_os("NO_COLOR").is_none() {
                    let _ = queue!(out, ResetColor);
                }
                let _ = execute!(out, MoveToColumn(0), Show);
                let _ = out.flush();
                prev(info);
            }));
        });
    }

    struct RawModeGuard {
        lines_drawn: usize,
        restored: bool,
        theme: Option<Theme>,
    }

    impl RawModeGuard {
        fn enter() -> Result<Self, String> {
            install_panic_hook_once();
            terminal::enable_raw_mode().map_err(|e| format!("failed to enable raw mode: {e}"))?;
            let mut out = io::stdout();
            if let Err(e) = execute!(out, Hide) {
                let _ = terminal::disable_raw_mode();
                return Err(format!("failed to configure terminal cursor: {e}"));
            }
            Ok(Self {
                lines_drawn: 0,
                restored: false,
                theme: Theme::detect(theme::rgb, crossterm::style::Color::AnsiValue),
            })
        }

        fn tool(&mut self, panel: Tool<'_>) -> Result<Link, String> {
            panel.run(self.tool_draw())
        }

        fn tool_draw(&mut self) -> impl FnMut(&[(crate::conversion_ui::Ink, String)], usize) -> Result<(), String> + '_ {
            use crate::conversion_ui::Ink;
            move |lines: &[(Ink, String)], w| {
                let rows: Vec<_> = lines.iter().map(|(ink, text)| row(match ink {
                    Ink::Title(title) => Tone::Heading(*title),
                    Ink::Focus => Tone::Current,
                    Ink::Detail => Tone::Data(1),
                    Ink::Help => Tone::Bar,
                    Ink::Text => Tone::Panel,
                }, text, w)).collect();
                self.draw(&rows)
            }
        }

        fn draw(&mut self, lines: &[Row]) -> Result<(), String> {
            let mut out = io::stdout().lock();
            if self.lines_drawn > 1 {
                let up = u16::try_from(self.lines_drawn - 1).unwrap_or(u16::MAX);
                queue!(out, MoveUp(up)).map_err(|e| e.to_string())?;
            }
            queue!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown))
                .map_err(|e| e.to_string())?;
            for (idx, line) in lines.iter().enumerate() {
                if idx > 0 {
                    out.write_all(b"\r\n").map_err(|e| e.to_string())?;
                }
                let mut style = None;
                for (tone, text) in line {
                    if let Some(palette) = self.theme.as_ref().filter(|_| style != Some(*tone)) {
                        let (fg, bg) = theme::colors(palette, *tone);
                        queue!(out, SetBackgroundColor(bg), SetForegroundColor(fg))
                            .map_err(|e| e.to_string())?;
                        style = Some(*tone);
                    }
                    out.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
                }
                if style.is_some() {
                    queue!(out, ResetColor).map_err(|e| e.to_string())?;
                }
            }
            out.flush().map_err(|e| e.to_string())?;
            self.lines_drawn = lines.len().max(1);
            Ok(())
        }

        fn restore(&mut self) {
            if self.restored {
                return;
            }
            self.restored = true;
            let mut out = io::stdout();
            if self.lines_drawn > 1 {
                let up = u16::try_from(self.lines_drawn - 1).unwrap_or(u16::MAX);
                let _ = queue!(out, MoveUp(up));
            }
            if self.theme.is_some() {
                let _ = queue!(out, ResetColor);
            }
            let _ = queue!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown), Show);
            let _ = out.flush();
            let _ = terminal::disable_raw_mode();
        }
    }

    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    pub(crate) fn edit_recipe(path: Option<&std::path::Path>) -> Result<Value, String> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err("cn sub recipe requires an interactive terminal".into());
        }
        let mut chain = crate::recipe_ui::Chain::default();
        if let Some(path) = path { chain.load(path)?; }
        let mut guard = RawModeGuard::enter()?;
        let saved = chain.run(guard.tool_draw())?;
        Ok(serde_json::json!({"status": if saved { "saved" } else { "cancelled" }}))
    }

    pub(crate) fn run(args: CuiArgs) -> Result<Option<Value>, String> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(NON_TTY_CUI_HINT.into());
        }
        if let Some(panel) = Tool::offline(args.convert, args.test, args.capture, args.review_profile.as_deref(), args.certificate_dir.as_deref()) {
            RawModeGuard::enter()?.tool(panel)?;
            return Ok(None);
        }
        let client = LiveClient::from_args(&args.controller)?;
        let decode = |raw: Value| Sample::try_from(raw).map_err(|e| format!("invalid runtime snapshot: {e}"));
        let initial_snap = decode(block_on_cli(client.snapshot())??)?;
        let mut model =
            CuiModel::new(initial_snap, client.endpoint_label(), args.group.as_deref())?;

        let mut guard = RawModeGuard::enter()?;
        let timeout_ms = args.timeout_ms.clamp(50, 30_000);
        let mut pending = None;
        let mut review: Option<ControllerPreview> = None;

        loop {
            let (cols, rows) = terminal::size().unwrap_or((100, 24));
            let reviewing = pending.is_some() || review.is_some();
            let mut visible = true;
            if reviewing {
                let w = usize::from(cols.saturating_sub(1));
                let h = usize::from(rows.saturating_sub(1));
                let (title, keys) = ControllerPreview::labels(review.as_ref());
                let mut lines = vec![row(Tone::Heading(TitleInk::Diagnostics), title, w)];
                if let Some(parts) = review_rows(&model.status_note, w, h.saturating_sub(2)) {
                    lines.extend(parts.iter().map(|s| row(Tone::Panel, s, w)));
                    lines.push(row(Tone::Current, keys, w));
                } else {
                    visible = false;
                    lines.push(row(Tone::Body, "无法完整显示，请取消后扩大终端。", w));
                    lines.push(row(Tone::Current, " [Esc] 取消", w));
                    lines.truncate(h);
                }
                guard.draw(&lines)?;
            } else {
                guard.draw(&model.frame(cols, rows))?;
            }

            // Poll size as well: not every PTY delivers a resize event. Idle polls
            // must not erase and repaint the picker or re-rank all members.
            let ev = loop {
                let ready = event::poll(Duration::from_millis(200)).map_err(|e| e.to_string())?;
                if let Ok((width, height)) = terminal::size() {
                    if (width, height) != (cols, rows) {
                        break Event::Resize(width, height);
                    }
                }
                if ready {
                    break event::read().map_err(|e| e.to_string())?;
                }
            };
            let Event::Key(mut key) = ev else {
                if reviewing && matches!(ev, Event::Resize(..)) {
                    pending = None;
                    review = None;
                    model.status_note = "已取消操作".into();
                }
                continue;
            };
            if key.kind == KeyEventKind::Release || (reviewing && key.kind != KeyEventKind::Press) {
                continue;
            }
            if reviewing && key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C')) {
                pending = None;
                review = None;
            } else if !visible {
                pending = None;
                review = None;
                model.status_note = "已取消操作".into();
                continue;
            }

            if !reviewing && key.kind == KeyEventKind::Press && (model.rule_page.is_none() || key.code != KeyCode::F(9)) {
                if let Some(panel) = Tool::shortcut(key, Some(&client), &model.snapshot, &args.network_files) {
                    match guard.tool(panel)? {
                        Link::Back => continue,
                        link @ (Link::Refresh | Link::DnsCache) => {
                            match block_on_cli(client.snapshot())?.and_then(decode) {
                                Ok(sample) => model.update_snapshot(sample, None),
                                Err(_) => {
                                    model.status_note = "快照未刷新，请检查连接".into();
                                    continue;
                                }
                            }
                            if matches!(link, Link::DnsCache) {
                                model.rule_page = None;
                                review = ControllerPreview::dns(&client, &mut model.status_note);
                            }
                            continue;
                        }
                        Link::Rules => {
                            model.rule_page = Some(RulePage::from_json(&model.raw));
                            continue;
                        }
                        Link::Probe => {
                            model.rule_page = None;
                            key = KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL);
                        }
                    }
                }
            }
            if model.rule_page.is_none() {
                if key.kind == KeyEventKind::Press {
                    if !reviewing && key.code == KeyCode::F(10) && !model.filter_locked {
                        review = ControllerPreview::dns(&client, &mut model.status_note);
                        continue;
                    }
                    if let Some(preview) = review.take() {
                        if let Some(raw) = preview.finish(key, &client, &mut model.status_note) {
                            match decode(raw) {
                                Ok(snap) => model.update_snapshot(snap, None),
                                Err(_) => model.status_note = "Invalid runtime snapshot".into(),
                            }
                        }
                        continue;
                    }
                    if pending.is_none() && key.code == KeyCode::F(8) {
                        if model.focus == CuiFocus::Candidates && model.active_group().is_some_and(|g| g.kind == "select") {
                            if let Some(member) = model.highlighted_candidate() {
                                review = crate::live_cli::GroupPreview::review(&client,
                                    model.selected_group_name.clone(), member, &mut model.status_note).map(ControllerPreview::Selection);
                                continue;
                            }
                        }
                        model.status_note = "Choose a manual group member".into();
                        continue;
                    }
                }
                if let Some(update) = crate::live_cli::ModePreview::handle_key(
                    &mut pending, key, &client, &model.snapshot.mode, &mut model.status_note, false,
                ) {
                    if let Some(raw) = update {
                        match decode(raw) {
                            Ok(snap) => model.update_snapshot(snap, None),
                            Err(_) => model.status_note = "Invalid runtime snapshot".into(),
                        }
                    }
                    continue;
                }
            }
            match model.handle_key(key) {
                CuiCommand::None => {}
                #[cfg(target_os = "linux")]
                CuiCommand::DesktopTakeover(key) => {
                    model.status_note = crate::takeover::shortcut(key);
                }
                CuiCommand::Cancel => {
                    guard.restore();
                    if args.json {
                        return Ok(Some(json!({
                            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                            "origin": "live_runtime",
                            "status": "cancelled",
                            "changed": false,
                        })));
                    }
                    let _ = writeln!(io::stderr(), "Cancelled (selection unchanged)");
                    return Ok(None);
                }
                CuiCommand::Probe {
                    target,
                    url_override,
                } => {
                    let probe_url = url_override.as_deref().unwrap_or(&args.probe_url);
                    if !crate::live_cli::batch::ui::quick(&client, &target, probe_url, args.exit_url.as_deref(), timeout_ms, guard.tool_draw())? {
                        model.status_note.clear();
                        if let Ok(sample) = block_on_cli(client.snapshot())?.and_then(decode) { model.update_snapshot(sample, None); }
                        continue;
                    }
                    let (cols, rows) = terminal::size().unwrap_or((100, 24));
                    guard.draw(&model.frame(cols, rows))?;
                    let probe_res = block_on_cli(async {
                        let res = client
                            .probe(
                                Some(&target),
                                probe_url,
                                args.exit_url.as_deref(),
                                timeout_ms,
                            )
                            .await;
                        let snap = client.snapshot().await.and_then(decode);
                        (res, snap)
                    })?;
                    match probe_res {
                        (Ok(report), Ok(snap)) => {
                            model.update_snapshot(snap, Some(crate::live_cli::probe_note(&report, &target)));
                        }
                        (Err(_), Ok(snap)) => {
                            model.update_snapshot(snap, Some("测速请求失败，请检查连接。".into()));
                        }
                        (_, Err(e)) => {
                            model.status_note = format!("Snapshot refresh failed: {e}");
                        }
                    }
                }
                CuiCommand::Confirm { group, member } => {
                    let prev_now = model
                        .active_group()
                        .map(|g| g.now.clone())
                        .unwrap_or_default();
                    let outcome = block_on_cli(async {
                        client.select_group(&group, &member).await?;
                        client.snapshot().await.and_then(decode)
                    })?;
                    match outcome {
                        Ok(updated) => {
                            let verified_now = updated
                                .typed
                                .groups
                                .get(&group)
                                .map(|g| g.now.clone())
                                .unwrap_or_default();
                            if verified_now != member {
                                model.update_snapshot(
                                    updated,
                                    Some(format!(
                                        "Selection mismatch: expected '{member}', runtime has '{verified_now}'"
                                    )),
                                );
                                continue;
                            }
                            guard.restore();
                            if args.json {
                                return Ok(Some(json!({
                                    "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                                    "origin": "live_runtime",
                                    "status": "ok",
                                    "group": group,
                                    "previous": prev_now,
                                    "selected": verified_now,
                                    "changed": prev_now != verified_now,
                                })));
                            }
                            write_stdout(&format!("Selected: {group} -> {verified_now}\n"))?;
                            return Ok(None);
                        }
                        Err(e) => {
                            model.status_note = format!("Selection failed: {e}");
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use cn_client::{
            CountsSnapshotV2, ExitObservation, GroupSnapshotV2, RuntimeNodeSnapshotV2,
            RuntimeSnapshotV2, TakeoverSnapshotV2, TrafficSnapshotV2,
        };
        use crossterm::event::KeyEventState;
        use std::collections::BTreeMap;

        fn key_press(code: KeyCode) -> KeyEvent {
            KeyEvent {
                code,
                modifiers: KeyModifiers::NONE,
                kind: KeyEventKind::Press,
                state: KeyEventState::NONE,
            }
        }

        fn key_release(code: KeyCode) -> KeyEvent {
            KeyEvent {
                code,
                modifiers: KeyModifiers::NONE,
                kind: KeyEventKind::Release,
                state: KeyEventState::NONE,
            }
        }

        fn sample_snapshot() -> RuntimeSnapshotV2 {
            let mut groups = BTreeMap::new();
            groups.insert(
                "GLOBAL".to_owned(),
                GroupSnapshotV2 {
                    name: "GLOBAL".to_owned(),
                    kind: "select".to_owned(),
                    now: "Main".to_owned(),
                    all: vec![
                        "Main".to_owned(),
                        "s1-alpha".to_owned(),
                        "s2-bravo".to_owned(),
                    ],
                    url: None,
                },
            );
            groups.insert(
                "Main".to_owned(),
                GroupSnapshotV2 {
                    name: "Main".to_owned(),
                    kind: "select".to_owned(),
                    now: "s1-alpha".to_owned(),
                    all: vec![
                        "s1-alpha".to_owned(),
                        "s2-bravo".to_owned(),
                        "DIRECT".to_owned(),
                    ],
                    url: Some("http://127.0.0.1:8080/generate_204".to_owned()),
                },
            );

            let mut nodes = BTreeMap::new();
            nodes.insert(
                "s1-alpha".to_owned(),
                RuntimeNodeSnapshotV2 {
                    name: "s1-alpha".to_owned(),
                    protocol: "socks5".to_owned(),
                    udp: true,
                    dialer_proxy: None,
                    active_connections: 1,
                    success_count: 12,
                    failure_count: 0,
                    healthy: true,
                    handshake_rtt_ms: Some(14),
                    probe_rtt_ms: Some(28),
                    last_rtt_ms: Some(28),
                    ewma_rtt_ms: Some(25),
                    success_ewma_ppm: None,
                    disconnect_count: None,
                    exit_failed_unix_ms: None,
                    last_error: None,
                    last_sample_unix_ms: Some(1_700_000_000_000),
                    exit_observation: Some(ExitObservation {
                        exit_ip: "198.51.100.10".to_owned(),
                        country_code: Some("SG".to_owned()),
                        asn: Some("AS13335".to_owned()),
                        observed_unix_ms: 1_700_000_000_000,
                    }),
                    path: None,
                },
            );
            nodes.insert(
                "s2-bravo".to_owned(),
                RuntimeNodeSnapshotV2 {
                    name: "s2-bravo".to_owned(),
                    protocol: "vless".to_owned(),
                    udp: true,
                    dialer_proxy: None,
                    active_connections: 0,
                    success_count: 5,
                    failure_count: 1,
                    healthy: true,
                    handshake_rtt_ms: Some(9),
                    probe_rtt_ms: Some(19),
                    last_rtt_ms: Some(19),
                    ewma_rtt_ms: Some(18),
                    success_ewma_ppm: None,
                    disconnect_count: None,
                    exit_failed_unix_ms: None,
                    last_error: Some("tls_handshake".to_owned()),
                    last_sample_unix_ms: Some(1_700_000_000_500),
                    exit_observation: Some(ExitObservation {
                        exit_ip: "203.0.113.88".to_owned(),
                        country_code: Some("JP".to_owned()),
                        asn: Some("AS2516".to_owned()),
                        observed_unix_ms: 1_700_000_000_500,
                    }),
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
                sampled_unix_ms: 1_700_000_001_000,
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
                    down_bps: 4096,
                    bytes_uploaded: 10_000,
                    bytes_downloaded: 40_000,
                    history: Vec::new(),
                },
                counts: CountsSnapshotV2 {
                    active_connections: 1,
                    total_connections: 3,
                    direct_connections: 0,
                    proxied_connections: 3,
                    rejected_connections: 0,
                },
                groups,
                group_order: vec!["GLOBAL".to_owned(), "Main".to_owned()],
                nodes,
                connections: Vec::new(),
                events: Vec::new(),
                requests: Vec::new(),
            }
        }

        #[test]
        fn cui_model_renders_4_metrics_filters_and_confirms_without_release_duplication() {
            let mut model =
                CuiModel::new(sample_snapshot(), "ctrl://127.0.0.1:9001".into(), None).unwrap();
            assert_eq!(model.selected_group_name, "Main");
            assert_eq!(model.highlighted_candidate().as_deref(), Some("s1-alpha"));

            let rendered = model.render_lines(120, 24).join("\n");
            assert!(rendered.contains("[ACTIVE] s1-alpha"));
            assert!(rendered.contains("HS=14ms PROBE=28ms EWMA=25ms OK/FAIL=12/0"));
            assert!(rendered.contains("198.51.100.10 [SG] AS13335"));
            assert!(rendered.contains("ERR=tls_handshake"));
            assert!(rendered.contains("203.0.113.88 [JP] AS2516"));

            // Trigger probe with 't' when query is empty
            assert_eq!(
                model.handle_key(key_press(KeyCode::Char('t'))),
                CuiCommand::Probe {
                    target: "s1-alpha".to_owned(),
                    url_override: Some("http://127.0.0.1:8080/generate_204".to_owned()),
                }
            );

            // Fuzzy filter "s2b" + Windows release events ignored
            for ch in ['s', '2', 'b'] {
                assert_eq!(
                    model.handle_key(key_press(KeyCode::Char(ch))),
                    CuiCommand::None
                );
                assert_eq!(
                    model.handle_key(key_release(KeyCode::Char(ch))),
                    CuiCommand::None
                );
            }
            assert_eq!(model.candidate_query, "s2b");
            assert_eq!(model.filtered_candidates(), vec!["s2-bravo".to_owned()]);

            assert_eq!(
                model.handle_key(key_press(KeyCode::Enter)),
                CuiCommand::Confirm {
                    group: "Main".to_owned(),
                    member: "s2-bravo".to_owned(),
                }
            );

            // Narrow width truncation never exceeds cols - 1
            for line in model.render_lines(48, 12) {
                assert!(ratatui::text::Span::raw(line).width() <= 47);
            }

            // Esc cancels cleanly
            assert_eq!(
                model.handle_key(key_press(KeyCode::Esc)),
                CuiCommand::Cancel
            );
        }

        #[test]
        fn automatic_group_labels_do_not_change_the_selected_identifier() {
            let mut snap = sample_snapshot();
            let group = snap.groups.get_mut("Main").unwrap();
            group.kind = "smart-ewma".into();
            group.now = "rule".into();
            group.all[0] = "rule".into();
            let mut model = CuiModel::new(snap, "local".into(), Some("Main")).unwrap();
            assert!(model.render_lines(96, 24).join("\n").contains("Main (SMART-EWMA -> rule)"));
            assert_eq!(model.handle_key(key_press(KeyCode::Enter)), CuiCommand::None);
            assert!(model.status_note.contains("SMART-EWMA 自动选择"));
        }

        #[test]
        fn cui_pane_switching_selects_other_groups() {
            let mut model =
                CuiModel::new(sample_snapshot(), "http://127.0.0.1:9090".into(), None).unwrap();
            assert_eq!(model.selected_group_name, "Main");
            model.handle_key(key_press(KeyCode::Left));
            assert_eq!(model.focus, CuiFocus::Groups);
            model.handle_key(key_press(KeyCode::Up));
            assert_eq!(model.selected_group_name, "GLOBAL");
            model.handle_key(key_press(KeyCode::Enter));
            assert_eq!(model.focus, CuiFocus::Candidates);
            assert_eq!(model.highlighted_candidate().as_deref(), Some("Main"));
        }

        #[test]
        fn cui_rules_preserve_order_and_return_to_filter() {
            let mut m = CuiModel::new(sample_snapshot(), "local".into(), None).unwrap();
            m.handle_key(key_press(KeyCode::Char('s')));
            m.handle_key(key_press(KeyCode::F(2)));
            assert!(m
                .render_lines(80, 12)
                .join("\n")
                .contains("规则明细：未采样"));
            m.rule_page = Some(RulePage::from_json(&json!({"rules": [
                "DOMAIN,z.example,Main", {"type":"MATCH","proxy":"DIRECT"}
            ]})));
            m.handle_key(key_press(KeyCode::End));
            let page = m.render_lines(80, 12).join("\n");
            assert!(page.contains("0001 │ DOMAIN,z.example,Main"));
            assert!(page.contains(">0002 │ MATCH │ DIRECT"));
            m.handle_key(key_press(KeyCode::F(2)));
            assert!(m.rule_page.is_none());
            assert_eq!(m.candidate_query, "s");
        }

        #[test]
        fn cui_v4_missing_mismatch_and_bounds() {
            let mut snap = sample_snapshot();
            let mut node = snap.nodes.remove("s1-alpha").unwrap();
            node.name = "日本 01".into();
            node.handshake_rtt_ms = None;
            node.success_count = 0;
            snap.nodes.insert(node.name.clone(), node);
            let group = snap.groups.get_mut("Main").unwrap();
            group.now = "日本 01".into();
            group.all[0] = group.now.clone();
            let mut m = CuiModel::new(snap, "local".into(), None).unwrap();
            for (cols, rows) in [(48, 12), (99, 16), (100, 16), (120, 24)] {
                let lines = m.render_lines(cols, rows);
                assert!(lines.len() < usize::from(rows));
                assert!(lines.iter().all(|line| {
                    ratatui::text::Span::raw(line.as_str()).width() < usize::from(cols)
                }));
                let s = lines.join("\n");
                assert!(s.contains("出口不符 SG"));
                assert!(s.contains(MISSING));
                assert!(!s.contains("OK/FAIL=0/0"));
            }
            for (focus, marker) in [(CuiFocus::Candidates, "> [ACTIVE]"), (CuiFocus::Groups, ">*02 Main")] {
                m.focus = focus;
                let frame = m.frame(120, 24);
                let focused: Vec<_> = frame.iter().filter(|line| {
                    line.iter().any(|(tone, _)| *tone == Tone::Current)
                }).collect();
                assert_eq!(focused.len(), 1);
                assert!(focused[0].iter().any(|(tone, s)| *tone == Tone::Current && s.contains(marker)));
            }
            m.handle_key(key_press(KeyCode::Tab));
            m.handle_key(key_press(KeyCode::Up));
            assert!(m.render_lines(48, 12).join("\n").contains("> DIRECT"));
            assert_eq!(success_rate(Some(0)), "0.0%");
            assert_eq!(success_rate(Some(1_000_001)), MISSING);
            assert_eq!(truncate_to_cols("\x1b中\t文", 4), "中文");
        }

        #[test]
        fn picker_intersects_text_and_status_without_probing_hidden_members() {
            let mut snap = sample_snapshot();
            snap.nodes.get_mut("s2-bravo").unwrap().last_error = Some("timed_out".into());
            let mut model = CuiModel::new(snap, "local".into(), None).unwrap();
            model.handle_key(key_press(KeyCode::F(12)));
            assert_eq!(model.filtered_candidates(), ["s2-bravo"]);
            model.candidate_query = "alpha".into();
            assert!(model.filtered_candidates().is_empty());
            assert_eq!(model.build_probe_command(), CuiCommand::None);
            assert_eq!(model.handle_key(key_press(KeyCode::Enter)), CuiCommand::None);
            for _ in 0..3 { model.handle_key(key_press(KeyCode::F(12))); }
            assert_eq!(model.filtered_candidates(), ["s1-alpha"]);
        }

        #[test]
        fn picker_hides_superseded_exit_chips_details_and_search_terms() {
            let mut snap = sample_snapshot();
            let name = "日本 01";
            let mut node = snap.nodes.remove("s1-alpha").unwrap();
            node.name = name.into();
            let at = node.exit_observation.as_ref().unwrap().observed_unix_ms;
            snap.nodes.insert(name.into(), node);
            let group = snap.groups.get_mut("Main").unwrap();
            group.now = name.into();
            group.all[0] = name.into();
            let mut model = CuiModel::new(snap, "local".into(), None).unwrap();
            let chip = &model.member_block(0, name, 80)[0];
            assert!(chip.contains(&(Tone::Data(series::region("SG")), "■".into())));
            assert!(chip.contains(&(Tone::Data(series::ORANGE), "!".into())));
            model.candidate_query = "AS13335".into();
            assert_eq!(model.filtered_candidates(), [name]);
            let mut raw = model.raw.clone();
            for (sample, failed, status) in [
                (at + 86_400_000, None, "已过期"), (at, Some(at), "核验失败"), (at - 1, None, "未核验"),
            ] {
                raw["sampled_unix_ms"] = json!(sample);
                raw["nodes"][name]["exit_failed_unix_ms"] = json!(failed);
                model.update_snapshot(Sample::try_from(raw.clone()).unwrap(), None);
                model.candidate_query = "AS13335".into();
                assert!(model.filtered_candidates().is_empty());
                model.candidate_query.clear();
                for width in [30, 48, 120] {
                    let block = model.member_block(0, name, width);
                    let text = block.iter().flatten().map(|(_, s)| s.as_str()).collect::<String>();
                    assert!(text.contains(status));
                    for hidden in ["198.51.100.10", "AS13335", "SG", "出口不符", "■", "!"] {
                        assert!(!text.contains(hidden), "{text}");
                    }
                }
            }
        }

        #[test]
        fn picker_keeps_the_timeout_in_both_the_summary_and_detail() {
            let mut snap = sample_snapshot();
            let node = snap.nodes.get_mut("s1-alpha").unwrap();
            node.healthy = false;
            node.last_error = Some("timed_out".into());
            node.last_sample_unix_ms = Some(snap.sampled_unix_ms + 1);
            node.exit_observation = None;
            let model = CuiModel::new(snap, "local".into(), None).unwrap();
            for width in [48, 80, 116] {
                let rows = model.member_block(0, "s1-alpha", width);
                let text = rows.iter().flatten().map(|(_, s)| s.as_str()).collect::<String>();
                assert!(!text.contains("28ms"), "{text}");
                assert!(text.contains("最近采样 未采样"), "{text}");
                if width >= 72 {
                    assert!(rows[0].iter().any(|(_, s)| s.trim() == "超时"));
                    assert!(text.contains("PROBE=超时 EWMA=25ms"), "{text}");
                } else {
                    assert!(text.contains("端到端 RTT 超时"), "{text}");
                }
            }
        }

        #[test]
        fn narrow_picker_keeps_counts_errors_and_keyboard_focus_on_the_same_node() {
            let mut snap = sample_snapshot();
            let node = snap.nodes.get_mut("s2-bravo").unwrap();
            node.last_error = Some("timed_out".into());
            node.exit_observation = None;
            let mut model = CuiModel::new(snap, "local".into(), Some("Main")).unwrap();
            model.handle_key(key_press(KeyCode::Down));
            for (cols, height) in [(48, 12), (48, 36), (72, 24), (100, 24), (114, 24), (160, 36)] {
                let lines = model.render_lines(cols, height);
                assert!(lines.len() < height as usize);
                assert!(lines.iter().all(|s| ratatui::text::Span::raw(s.as_str()).width() < cols as usize));
                let visible = lines.join("\n");
                let (_, focused) = visible.split_once("> s2-bravo").expect("the selected row must remain visible");
                for value in ["PROBE=超时", "EWMA=18ms", "OK/FAIL=5/1", "ERR=timed_out"] {
                    assert!(focused.contains(value), "{cols}x{height}: {visible}");
                }
                assert!(!focused.contains("PROBE=19ms"));
            }
            let node = model.snapshot.nodes.get_mut("s2-bravo").unwrap();
            node.success_count = u64::MAX;
            node.failure_count = u64::MAX;
            let lines = model.render_lines(48, 36).join("\n");
            assert!(lines.contains(&format!("OK={}", u64::MAX)) && lines.contains(&format!("FAIL={}", u64::MAX)));
            assert_eq!(model.handle_key(key_press(KeyCode::Enter)), CuiCommand::Confirm {
                group: "Main".into(), member: "s2-bravo".into(),
            });
        }

        #[test]
        fn picker_uses_wire_metrics_and_rules_without_conflating_drop_and_failure_rates() {
            let mut raw = serde_json::to_value(sample_snapshot()).unwrap();
            raw["rules"] = json!(["MATCH,Main"]);
            raw["rule_hits"] = json!({"0": 19});
            raw["nodes"]["s1-alpha"]["success_ewma_ppm"] = json!(875_000);
            raw["nodes"]["s1-alpha"]["disconnect_count"] = json!(0);
            raw["nodes"]["s2-bravo"]["exit_observation"] = Value::Null;
            raw["nodes"]["s2-bravo"]["exit_failed_unix_ms"] = json!(1_700_000_000_700u64);
            let mut model = CuiModel::new(Sample::try_from(raw).unwrap(), "local".into(), None).unwrap();
            let screen = model.render_lines(120, 24).join("\n");
            let row = screen.lines().find(|line| line.contains("87.5%")).unwrap();
            assert!(row.split_once("87.5%").unwrap().1.trim_start().starts_with("0 "));
            assert!(screen.contains("核验失败"));
            model.handle_key(key_press(KeyCode::F(2)));
            let rules = model.render_lines(40, 12).join("\n");
            assert!(rules.contains(">0001 │ MATCH,Main │ 命中 19"));
            assert!(rules.contains("0002 │ 命中 0"));
        }

        #[test]
        fn cui_signal_uses_ink_in_both_themes_and_indexed_terminals() {
            use crossterm::style::Color;
            for (light, signal) in [(true, theme::rgb(229, 223, 25)), (false, theme::rgb(214, 209, 25))] {
                let palette = |rgb| Theme::build(rgb, light, theme::rgb, Color::AnsiValue);
                assert_eq!(
                    theme::colors(&palette(true), Tone::Current),
                    (theme::rgb(22, 22, 22), signal)
                );
                assert_eq!(
                    theme::colors(&palette(false), Tone::Current),
                    (Color::AnsiValue(233), Color::AnsiValue(184))
                );
            }
        }

        #[test]
        fn cui_columns_preserve_graphemes_gutters_and_unabridged_selection() {
            use ratatui::text::Span;
            assert_eq!(column("中e\u{301}", 4), "中e\u{301} ");
            assert_eq!(column("中e\u{301}文", 5), "中e\u{301}… ");
            assert_eq!(column("中文a", 5), "中…  ");
            assert_eq!(column("中", 1), " ");
            assert_eq!(column("中", 0), "");
            let mut snap = sample_snapshot();
            let name = format!("{}A", "节点".repeat(12));
            let mut node = snap.nodes.remove("s1-alpha").unwrap();
            node.name = name.clone();
            node.handshake_rtt_ms = None;
            snap.nodes.insert(name.clone(), node);
            let group = snap.groups.get_mut("Main").unwrap();
            group.now = name.clone();
            group.all[0] = name.clone();
            let mut model = CuiModel::new(snap, "local".into(), None).unwrap();
            for cols in [34, 35, 38, 39, 72, 73, 99, 100, 101, 114, 120] {
                let lines = model.render_lines(cols, 36);
                assert!(lines.iter().all(|s| Span::raw(s.as_str()).width() < usize::from(cols)));
                let selected = lines.iter().find(|s| s.contains("> [ACTIVE]")).unwrap();
                assert!(selected.contains('…'));
                if cols >= 73 {
                    let (heading, _) = lines.iter().find_map(|line| line.split_once("握手 RTT")).unwrap();
                    assert!(heading.trim_end().ends_with("成员"));
                    let (label, values) = selected.split_once(MISSING).unwrap();
                    assert!(label.ends_with(' '));
                    assert_eq!(Span::raw(heading).width(), Span::raw(label).width());
                    assert!(values.trim_start().starts_with("28ms"));
                } else if cols >= 35 {
                    assert!(selected.contains(" ■ SG"));
                } else {
                    assert!(lines.iter().any(|line| line.contains("出口 SG")));
                }
            }
            assert_eq!(
                model.handle_key(key_press(KeyCode::Enter)),
                CuiCommand::Confirm { group: "Main".into(), member: name }
            );
        }
    }
}

#[cfg(not(target_os = "ios"))]
pub(crate) use imp::edit_recipe;

#[cfg(not(target_os = "ios"))]
pub(crate) fn run(args: CuiArgs) -> Result<Option<Value>, String> {
    imp::run(args)
}
