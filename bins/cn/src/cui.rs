use crate::live_cli::ControllerArgs;
use serde_json::Value;

#[cfg_attr(target_os = "ios", allow(dead_code))]
pub(crate) const NON_TTY_CUI_HINT: &str =
    "non-interactive terminal; use 'cn groups --group <GROUP> --select <MEMBER>' or 'cn mode <rule|global|direct>'";

#[derive(clap::Args, Clone, Debug)]
pub(crate) struct CuiArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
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
    use crate::live_cli::{block_on_cli, write_stdout, LiveClient};
    use cn_client::{GroupSnapshotV2, RuntimeNodeSnapshotV2, RuntimeSnapshotV2};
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
        pub endpoint: String,
        pub focus: CuiFocus,
        pub group_query: String,
        pub candidate_query: String,
        pub filter_locked: bool,
        pub selected_group_name: String,
        pub group_cursor: usize,
        pub candidate_cursor: usize,
        pub status_note: String,
        rule_page: Option<RulePage>,
    }

    pub(crate) fn truncate_to_cols(text: &str, max_cols: usize) -> String {
        use ratatui::{style::Style, text::Span};
        let span = Span::raw(text);
        let mut out = String::new();
        let mut left = max_cols;
        for g in span.styled_graphemes(Style::default()) {
            if g.symbol.chars().any(char::is_control) {
                continue;
            }
            let width = Span::raw(g.symbol).width();
            if width > left || left == 0 {
                break;
            }
            left -= width;
            out.push_str(g.symbol);
        }
        out
    }

    fn field(s: &str, width: usize) -> String {
        let mut out = truncate_to_cols(s, width);
        let rest = width.saturating_sub(ratatui::text::Span::raw(out.as_str()).width());
        out.push_str(&" ".repeat(rest));
        out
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
        use crossterm::style::Color;
        type Rgb = [u8; 3];
        const INK: Rgb = [25, 25, 25];
        const LIGHT: Rgb = [232, 239, 246];

        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(super) enum Tone {
            Body,
            Bar,
            Current,
            Data(Rgb),
        }

        // Only the small sample marker is tinted. All data text stays high contrast.
        pub(super) fn region(cc: &str) -> Tone {
            Tone::Data(match cc {
                "TW" => [36, 147, 135],
                "US" => [91, 139, 179],
                "KR" => [184, 86, 150],
                "HK" => [213, 121, 61],
                "JP" => [140, 111, 197],
                "SG" => [94, 163, 123],
                _ => [115, 128, 144],
            })
        }

        fn xterm(i: u8) -> Rgb {
            if i >= 232 {
                return [8 + 10 * (i - 232); 3];
            }
            let j = usize::from(i - 16);
            let cube = [0, 95, 135, 175, 215, 255];
            [cube[j / 36], cube[j / 6 % 6], cube[j % 6]]
        }

        pub(super) fn color(rgb: Rgb, truecolor: bool) -> Color {
            let [r, g, b] = rgb;
            if truecolor {
                return Color::Rgb { r, g, b };
            }
            // Entries 0..15 are user-defined, not stable RGB values.
            let nearest = (16u8..=255).min_by_key(|&i| {
                let [x, y, z] = xterm(i);
                i32::from(x.abs_diff(r)).pow(2)
                    + i32::from(y.abs_diff(g)).pow(2)
                    + i32::from(z.abs_diff(b)).pow(2)
            });
            Color::AnsiValue(nearest.unwrap_or(16))
        }

        pub(super) struct Theme {
            pub(super) enabled: bool,
            truecolor: bool,
            light: bool,
        }

        impl Theme {
            pub(super) fn detect() -> Self {
                use std::env;
                let term = env::var("COLORTERM")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let bg = env::var("COLORFGBG")
                    .ok()
                    .and_then(|s| s.rsplit(';').next()?.trim().parse::<u8>().ok());
                let light = match bg {
                    Some(7 | 9..=15) => true,
                    Some(i @ 16..=255) => {
                        let [r, g, b] = xterm(i).map(u32::from);
                        299 * r + 587 * g + 114 * b >= 128_000
                    }
                    _ => false,
                };
                Self {
                    enabled: env::var_os("NO_COLOR").is_none(),
                    truecolor: term.contains("truecolor") || term.contains("24bit"),
                    light,
                }
            }

            pub(super) fn colors(&self, tone: Tone) -> (Color, Color) {
                let (fg, bg) = if self.light {
                    (INK, [246, 245, 240])
                } else {
                    (LIGHT, [21, 22, 28])
                };
                let (fg, bg) = match tone {
                    Tone::Body => (fg, bg),
                    Tone::Bar => (LIGHT, [38, 41, 49]),
                    Tone::Current => (INK, [229, 223, 25]),
                    Tone::Data(c) => (c, bg),
                };
                (color(fg, self.truecolor), color(bg, self.truecolor))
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
        cursor: usize,
    }

    impl RulePage {
        fn from_json(raw: &Value) -> Self {
            // Only a complete, ordered array can establish comparison order.
            let entries = raw["rules"]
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
            Self { entries, cursor: 0 }
        }

        fn up(&mut self) {
            self.cursor = self.cursor.saturating_sub(1);
        }

        fn down(&mut self) {
            self.cursor = self
                .cursor
                .saturating_add(1)
                .min(self.entries.len().saturating_sub(1));
        }
    }

    // RTT EWMA and lifetime success/failure counts are NOT EWMA success or drops.
    // Optional *_rate fields are fractions, *_pct fields are percentages.
    fn rate(v: &Value, key: &str) -> String {
        let pct_key = format!("{key}_pct");
        let pct = v[key]
            .as_f64()
            .filter(|r| (0.0..=1.0).contains(r))
            .map(|r| 100.0 * r)
            .or_else(|| v[pct_key.as_str()].as_f64());
        pct.filter(|r| (0.0..=100.0).contains(r))
            .map(|r| format!("{r:.1}%"))
            .unwrap_or_else(|| MISSING.into())
    }

    fn format_node_metrics(node: &RuntimeNodeSnapshotV2) -> (String, String) {
        let health = if node.healthy { "UP" } else { "DOWN" };
        let hs = format_opt_ms(node.handshake_rtt_ms);
        let probe = format_opt_ms(node.probe_rtt_ms);
        let ewma = format_opt_ms(node.ewma_rtt_ms);
        let stability = if node.success_count == 0 && node.failure_count == 0 {
            MISSING.to_owned()
        } else {
            format!("{}/{}", node.success_count, node.failure_count)
        };
        let err = node
            .last_error
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(MISSING);
        let exit = match &node.exit_observation {
            Some(obs) => {
                let mut s = if obs.exit_ip.trim().is_empty() {
                    MISSING.to_owned()
                } else {
                    obs.exit_ip.trim().to_owned()
                };
                if let Some(cc) = obs.country_code.as_deref() {
                    if !cc.is_empty() {
                        s.push_str(&format!(" [{cc}]"));
                    }
                }
                if let Some(asn) = obs.asn.as_deref() {
                    if !asn.is_empty() {
                        s.push_str(&format!(" {asn}"));
                    }
                }
                s
            }
            None => MISSING.to_owned(),
        };
        let metrics = format!(
            "[{}] {} hs={} probe={} ewma={} ok/fail={} err={}",
            node.protocol, health, hs, probe, ewma, stability, err
        );
        (metrics, format!("    exit={exit}"))
    }

    fn region_hint(name: &str) -> Option<&'static str> {
        let upper = name.to_ascii_uppercase();
        let mut found = None;
        for (cc, aliases) in [
            ("HK", "香港|🇭🇰|HONG KONG|HONGKONG"),
            ("TW", "台湾|台灣|臺灣|🇹🇼|TAIWAN"),
            ("SG", "新加坡|狮城|🇸🇬|SINGAPORE"),
            ("JP", "日本|东京|東京|🇯🇵|JAPAN|TOKYO"),
            ("US", "美国|美國|🇺🇸|UNITED STATES|USA"),
            ("KR", "韩国|韓國|🇰🇷|KOREA"),
            ("GB", "英国|英國|🇬🇧|UNITED KINGDOM|UK"),
            ("DE", "德国|德國|🇩🇪|GERMANY"),
            ("CA", "加拿大|🇨🇦|CANADA"),
            ("FR", "法国|法國|🇫🇷|FRANCE"),
            ("AU", "澳大利亚|澳洲|🇦🇺|AUSTRALIA"),
            ("CN", "中国大陆|中国内地|🇨🇳|CHINA"),
        ] {
            // Match standalone country tags (including SG01), never substrings like US in RUSSIA.
            let word = |tag: &str| {
                upper
                    .split(|ch: char| !ch.is_ascii_alphabetic())
                    .any(|s| s == tag)
            };
            if word(cc)
                || aliases.split('|').any(|s| {
                    if s.bytes().all(|b| b.is_ascii_alphabetic()) {
                        word(s)
                    } else {
                        upper.contains(s)
                    }
                })
            {
                if found.is_some() {
                    return None; // ambiguous multi-region label
                }
                found = Some(cc);
            }
        }
        found
    }

    fn viewport(len: usize, cursor: usize, n: usize) -> usize {
        cursor.saturating_sub(n / 2).min(len.saturating_sub(n))
    }

    fn row(tone: Tone, label: &str, width: usize) -> Row {
        vec![(tone, field(label, width))]
    }

    fn blank() -> String {
        MISSING.to_owned()
    }
    impl CuiModel {
        pub(crate) fn new(
            snapshot: RuntimeSnapshotV2,
            endpoint: String,
            requested_group: Option<&str>,
        ) -> Result<Self, String> {
            let initial_group = choose_initial_group(&snapshot, requested_group)?;
            let mut model = Self {
                snapshot,
                endpoint,
                focus: CuiFocus::Candidates,
                group_query: String::new(),
                candidate_query: String::new(),
                filter_locked: false,
                selected_group_name: initial_group,
                group_cursor: 0,
                candidate_cursor: 0,
                rule_page: None,
                status_note:
                    "Type to filter | Tab/←/→ switch pane | ↑/↓ move | t probe | Enter apply | Esc cancel"
                        .to_owned(),
            };
            model.sync_cursors_to_current();
            Ok(model)
        }

        pub(crate) fn update_snapshot(&mut self, snap: RuntimeSnapshotV2, note: Option<String>) {
            let current_candidate = self.highlighted_candidate();
            self.snapshot = snap;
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
            if self.candidate_query.trim().is_empty() {
                return group.all.clone();
            }
            let mut scored: Vec<(i64, usize, String)> = group
                .all
                .iter()
                .enumerate()
                .filter_map(|(idx, member)| {
                    let mut best = fuzzy_score(&self.candidate_query, member);
                    if best.is_none() {
                        if let Some(node) = self.snapshot.nodes.get(member) {
                            let meta = format!(
                                "{} {}",
                                node.protocol,
                                node.exit_observation
                                    .as_ref()
                                    .map(|o| format!(
                                        "{} {} {}",
                                        o.exit_ip,
                                        o.country_code.as_deref().unwrap_or(""),
                                        o.asn.as_deref().unwrap_or("")
                                    ))
                                    .unwrap_or_default()
                            );
                            best = fuzzy_score(&self.candidate_query, &meta).map(|s| s - 300);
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
                    let raw = serde_json::to_value(&self.snapshot).unwrap_or_default();
                    Some(RulePage::from_json(&raw))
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
                    KeyCode::End => page.cursor = page.entries.len().saturating_sub(1),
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
                    _ => {}
                }
            }

            match key.code {
                KeyCode::Esc => CuiCommand::Cancel,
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
                                "Group '{}' is automatic ({}); press Tab/← to pick a 'select' group",
                                group.name, group.kind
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
                    let cands = self.filtered_candidates();
                    if self.candidate_query.is_empty() {
                        self.align_candidate_cursor_to_now();
                    } else {
                        self.candidate_cursor = 0.min(cands.len().saturating_sub(1));
                    }
                }
            }
        }

        fn build_probe_command(&mut self) -> CuiCommand {
            let url_override = self.active_group().and_then(|g| g.url.clone());
            let target = match self.focus {
                CuiFocus::Groups => self.selected_group_name.clone(),
                CuiFocus::Candidates => self
                    .highlighted_candidate()
                    .filter(|m| !matches!(m.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
                    .unwrap_or_else(|| self.selected_group_name.clone()),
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
                rows.push(row(Tone::Bar, &title, w));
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
                    .unwrap_or_else(blank);
                let detail = self
                    .snapshot
                    .groups
                    .get(name)
                    .map(|g| format!("{} -> {}", g.kind, g.now))
                    .unwrap_or_else(blank);
                let label = format!("{mark}{number} {name} ({detail})");
                rows.push(row(
                    if selected { Tone::Current } else { Tone::Body },
                    &label,
                    w,
                ));
            }
            if groups.is_empty() && n > 0 {
                rows.push(row(Tone::Body, "(no matching groups)", w));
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
            let probe = format_opt_ms(node.and_then(|n| n.probe_rtt_ms));
            let raw = node
                .and_then(|n| serde_json::to_value(n).ok())
                .unwrap_or_default();
            let (success, drop_rate) = if raw["sample_count"].as_u64() == Some(0) {
                (blank(), blank())
            } else {
                (rate(&raw, "ewma_success_rate"), rate(&raw, "drop_rate"))
            };
            let obs = node.and_then(|n| n.exit_observation.as_ref());
            let cc = obs
                .and_then(|x| x.country_code.as_deref())
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| {
                    s.len() == 2
                        && s.bytes().all(|b| b.is_ascii_alphabetic())
                        && !matches!(s.as_str(), "XX" | "ZZ")
                });
            let exit = match cc.as_deref() {
                Some(c) if region_hint(member).is_some_and(|hint| hint != c) => {
                    format!("出口不符 {c}")
                }
                Some(c) => c.to_owned(),
                None if obs.is_some_and(|x| !x.exit_ip.trim().is_empty()) => "实测 IP".into(),
                None => blank(),
            };
            let (detail, address) = if let Some(n) = node {
                format_node_metrics(n)
            } else if let Some(g) = self.snapshot.groups.get(member) {
                (format!("[group:{} -> {}]", g.kind, g.now), String::new())
            } else {
                ("[builtin]".to_owned(), String::new())
            };
            let mut rows = Vec::new();
            let mut head = if w >= 72 {
                vec![
                    (tone, field(&label, w - 56)),
                    (tone, field(&hs, 10)),
                    (tone, field(&probe, 12)),
                    (tone, field(&success, 13)),
                    (tone, field(&drop_rate, 8)),
                ]
            } else if w >= 34 {
                row(tone, &label, w - 13)
            } else {
                row(tone, &label, w)
            };
            if w >= 34 {
                let chip = if cursor {
                    tone
                } else {
                    cc.as_deref().map(theme::region).unwrap_or(tone)
                };
                head.push((chip, field(if cc.is_some() { "■" } else { "" }, 2)));
                head.push((tone, field(&exit, 11)));
            }
            rows.push(head);
            if w < 34 {
                rows.push(row(Tone::Body, &format!("出口 {exit}"), w));
            }
            if w < 72 {
                let fields = [
                    format!("握手 RTT {hs}"),
                    format!("端到端 RTT {probe}"),
                    format!("EWMA 成功率 {success}"),
                    format!("掉线 {drop_rate}"),
                ];
                if w >= 38 {
                    for pair in fields.chunks_exact(2) {
                        let mid = w / 2 + 1;
                        rows.push(vec![
                            (Tone::Body, field(&pair[0], mid)),
                            (Tone::Body, field(&pair[1], w - mid)),
                        ]);
                    }
                } else {
                    rows.extend(fields.iter().map(|s| row(Tone::Body, s, w)));
                }
            }
            if !address.is_empty() {
                rows.push(row(Tone::Body, &address, w));
            }
            rows.push(row(Tone::Body, &detail, w));
            rows
        }

        fn member_rows(&self, w: usize, h: usize) -> Vec<Row> {
            let mut rows = Vec::new();
            let members = self.filtered_candidates();
            if w >= 72 && h > 1 {
                let mut title = Vec::new();
                for (s, len) in [
                    ("成员", w - 56),
                    ("握手 RTT", 10),
                    ("端到端 RTT", 12),
                    ("EWMA 成功率", 13),
                    ("掉线", 8),
                    ("出口", 13),
                ] {
                    title.push((Tone::Bar, field(s, len)));
                }
                rows.push(title);
            }
            if members.is_empty() && rows.len() < h {
                rows.push(row(Tone::Body, "  (no matching candidates)", w));
                return rows;
            }
            let stride = match w {
                72.. => 3,
                38.. => 5,
                34.. => 7,
                _ => 8,
            };
            let n = ((h - rows.len()) / stride).max(1);
            let start = viewport(members.len(), self.candidate_cursor, n);
            for (i, name) in members.iter().enumerate().skip(start) {
                if rows.len() >= h {
                    break;
                }
                let free = h - rows.len();
                rows.extend(self.member_block(i, name, w).into_iter().take(free));
            }
            rows
        }
        fn rule_rows(&self, page: &RulePage, w: usize, h: usize) -> Vec<Row> {
            let mut lines = Vec::new();
            if h >= 3 {
                let title = format!(
                    "// RULES 规则 {} │ 编号即比对顺序",
                    self.snapshot.rule_count
                );
                lines.push(row(Tone::Bar, &title, w));
            }
            let n = h.saturating_sub(lines.len() + 1).max(1);
            if page.entries.is_empty() {
                lines.push(row(Tone::Body, "规则明细：未采样", w));
            } else {
                let start = viewport(page.entries.len(), page.cursor, n);
                for (i, label) in page.entries.iter().enumerate().skip(start).take(n) {
                    let (mark, tone) = if i == page.cursor {
                        (">", Tone::Current)
                    } else {
                        (" ", Tone::Body)
                    };
                    lines.push(row(tone, &format!("{mark}{:04} │ {label}", i + 1), w));
                }
            }
            if lines.len() < h {
                lines.push(row(
                    Tone::Bar,
                    "F2 返回  ↑↓/jk 移动  Home/End 首尾  Esc 取消",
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
                let pane = if self.focus == CuiFocus::Groups {
                    "GROUPS"
                } else {
                    "NODES"
                };
                let title = format!(
                    " // CLASHNEXT  [{pane}]  │  {}  │  {}  │  {} ",
                    self.snapshot.mode.to_ascii_uppercase(),
                    self.snapshot.engine,
                    self.endpoint
                );
                lines.push(row(Tone::Bar, &title, w));
            }
            if h >= 6 {
                let lock = if self.filter_locked { " [LOCK]" } else { "" };
                let query = match self.focus {
                    CuiFocus::Groups => format!("Search Groups{lock}> {}_", self.group_query),
                    CuiFocus::Candidates => format!(
                        "Search '{}' Nodes{lock}> {}_",
                        truncate_to_cols(&self.selected_group_name, w / 3),
                        self.candidate_query
                    ),
                };
                lines.push(row(Tone::Body, &query, w));
            }
            let budget = h - lines.len() - usize::from(h >= 2) - usize::from(h >= 7);
            if cols >= 100 {
                let l = (w / 4).min(32);
                let r = w - l - 3;
                let left = self.group_rows(l, budget);
                let right = self.member_rows(r, budget);
                for i in 0..left.len().max(right.len()) {
                    let mut pair = left
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| row(Tone::Body, "", l));
                    pair.push((Tone::Body, " │ ".to_owned()));
                    pair.extend(
                        right
                            .get(i)
                            .cloned()
                            .unwrap_or_else(|| row(Tone::Body, "", r)),
                    );
                    lines.push(pair);
                }
            } else {
                let group_h = if budget == 1 {
                    usize::from(self.focus == CuiFocus::Groups)
                } else {
                    (budget / 3).max(1).min(self.snapshot.groups.len() + 1)
                };
                let groups = self.group_rows(w, group_h);
                let remaining = budget - groups.len();
                lines.extend(groups);
                lines.extend(self.member_rows(w, remaining));
            }
            if h >= 7 {
                let label = if w >= 56 { format!(" // STATUS │ {}", self.status_note) } else { self.status_note.clone() };
                lines.push(row(Tone::Bar, &label, w));
            }
            if h >= 2 {
                let help = match w {
                    80.. => "F2规则 F6临时模式 F7保存模式 F8保存选组 Tab换栏 ↑↓移动 /筛选 t探测 Enter Esc",
                    43.. => "F2规则 F6切 F7存模式 F8存组 Tab Enter Esc",
                    _ => "F2 F6切 F7存 F8组 Enter Esc",
                };
                let help = if cfg!(target_os = "linux") && w >= 78 {
                    "F2规则 F3/F4/F5端口/系统/TUN F6切 F7存模式 F8存组 Tab ↑↓ /筛 t测 Enter Esc"
                } else { help };
                lines.push(row(Tone::Bar, help, w));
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
        theme: Theme,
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
                theme: Theme::detect(),
            })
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
                    if self.theme.enabled && style != Some(*tone) {
                        let (fg, bg) = self.theme.colors(*tone);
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
            if self.theme.enabled {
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

    pub(crate) fn run(args: CuiArgs) -> Result<Option<Value>, String> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(NON_TTY_CUI_HINT.into());
        }
        let client = LiveClient::from_args(&args.controller)?;
        let initial_snap = block_on_cli(client.snapshot_typed())??;
        let mut model =
            CuiModel::new(initial_snap, client.endpoint_label(), args.group.as_deref())?;

        let mut guard = RawModeGuard::enter()?;
        let timeout_ms = args.timeout_ms.clamp(50, 30_000);
        let mut pending = None;
        let mut group_preview: Option<crate::live_cli::GroupPreview> = None;

        loop {
            let (cols, rows) = terminal::size().unwrap_or((100, 24));
            let lines = model.frame(cols, rows);
            guard.draw(&lines)?;

            if !event::poll(Duration::from_millis(200)).map_err(|e| e.to_string())? {
                continue;
            }
            let ev = event::read().map_err(|e| e.to_string())?;
            let Event::Key(key) = ev else {
                continue;
            };

            if model.rule_page.is_none() {
                if key.kind == KeyEventKind::Press {
                    if let Some(preview) = group_preview.take() {
                        if let Some(raw) = preview.finish(key, &client, &mut model.status_note) {
                            match serde_json::from_value(raw) {
                                Ok(snap) => model.update_snapshot(snap, None),
                                Err(_) => model.status_note = "Invalid runtime snapshot".into(),
                            }
                        }
                        continue;
                    }
                    if pending.is_none() && key.code == KeyCode::F(8) {
                        if model.focus == CuiFocus::Candidates && model.active_group().is_some_and(|g| g.kind == "select") {
                            if let Some(member) = model.highlighted_candidate() {
                                group_preview = crate::live_cli::GroupPreview::review(&client,
                                    model.selected_group_name.clone(), member, &mut model.status_note);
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
                        match serde_json::from_value(raw) {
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
                    let (cols, rows) = terminal::size().unwrap_or((100, 24));
                    guard.draw(&model.frame(cols, rows))?;
                    let probe_url = url_override.as_deref().unwrap_or(&args.probe_url);
                    let probe_res = block_on_cli(async {
                        let res = client
                            .probe(
                                Some(&target),
                                probe_url,
                                args.exit_url.as_deref(),
                                timeout_ms,
                            )
                            .await;
                        let snap = client.snapshot_typed().await;
                        (res, snap)
                    })?;
                    match probe_res {
                        (Ok(_), Ok(snap)) => {
                            model.update_snapshot(
                                snap,
                                Some(format!("Probe completed for '{target}'")),
                            );
                        }
                        (Err(e), Ok(snap)) => {
                            model.update_snapshot(snap, Some(format!("Probe failed: {e}")));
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
                        client.snapshot_typed().await
                    })?;
                    match outcome {
                        Ok(updated) => {
                            let verified_now = updated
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
                    sniff_enabled: true,
                    fake_ip_pool: None,
                    kill_switch: false,
                    kill_switch_tripped: false,
                },
                traffic: TrafficSnapshotV2 {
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
            assert!(rendered.contains("hs=14ms probe=28ms ewma=25ms ok/fail=12/0"));
            assert!(rendered.contains("198.51.100.10 [SG] AS13335"));
            assert!(rendered.contains("err=tls_handshake"));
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
                assert!(line.chars().count() <= 47);
            }

            // Esc cancels cleanly
            assert_eq!(
                model.handle_key(key_press(KeyCode::Esc)),
                CuiCommand::Cancel
            );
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
                assert!(!s.contains("ok/fail=0/0"));
            }
            assert!(m
                .frame(120, 24)
                .iter()
                .flatten()
                .any(|(tone, s)| { *tone == Tone::Current && s.contains("02 Main") }));
            m.handle_key(key_press(KeyCode::Up));
            assert!(m.render_lines(48, 12).join("\n").contains("> DIRECT"));
            assert_eq!(region_hint("US → SG"), None);
            assert_eq!(rate(&json!({"drop_rate": 0.0}), "drop_rate"), "0.0%");
            assert_eq!(rate(&json!({"drop_rate": 1.5}), "drop_rate"), MISSING);
            assert_eq!(
                theme::color([229, 223, 25], false),
                crossterm::style::Color::AnsiValue(184)
            );
            assert_eq!(truncate_to_cols("\x1b中\t文", 4), "中文");
        }
    }
}

#[cfg(not(target_os = "ios"))]
pub(crate) fn run(args: CuiArgs) -> Result<Option<Value>, String> {
    imp::run(args)
}
