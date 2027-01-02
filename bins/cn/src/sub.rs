use super::{profile_dir, read_profile, Format};
use clap::{Subcommand, ValueEnum};
use ring::digest::{Context, SHA256};
use cn_client::providers::{redacted_source, update, Metadata, RefreshFailure};
use cn_dataplane::runtime::ProxyRuntime;
use cn_ir::model::ProxyProviderSpec;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Subcommand)]
pub(crate) enum Action {
    /// Build an offline rule set, module or subscription from a versioned JSON template.
    Artifact {
        #[arg(long)]
        template: PathBuf,
        #[arg(long, required_unless_present = "output", conflicts_with = "output")]
        preview: bool,
        #[arg(long, requires = "expect_revision")]
        output: Option<PathBuf>,
        #[arg(long, requires = "output", conflicts_with = "preview")]
        expect_revision: Option<String>,
    },
    /// Convert local lists offline by default. DNS and local scripts require independent grants.
    Convert {
        #[command(flatten)]
        list: ListJob,
        /// Append one private HTTPS subscription after local inputs. File contains only the URL.
        #[arg(long, value_name = "FILE", conflicts_with = "target_report")]
        append_url_file: Option<PathBuf>,
        /// Permit one direct HTTPS request for this exact address digest.
        #[arg(long, value_name = "SHA256", requires = "append_url_file")]
        allow_download: Option<String>,
        /// Local JavaScript producing a bounded recipe. Preview first for its exact SHA-256.
        #[arg(long, value_name = "FILE", conflicts_with_all = ["recipe", "sort"])]
        processor: Option<PathBuf>,
        /// Authorize that exact local script for this invocation. No network or storage access.
        #[arg(long, value_name = "SHA256", requires = "processor")]
        allow_processor: Option<String>,
        /// Prepare a separate grant for direct DNS queries to one numeric resolver (no system fallback).
        #[arg(long, value_name = "IP:PORT")]
        resolve_via: Option<std::net::SocketAddr>,
        /// Resolve AAAA instead of A records.
        #[arg(long, requires = "resolve_via")]
        resolve_ipv6: bool,
        /// Permit sending only the prepared server names to this resolver for this invocation.
        #[arg(long, requires = "resolve_via", value_name = "PLAN")]
        allow_resolve: Option<String>,
        /// Compare all target formats offline. Returns only counts and redacted loss locations.
        #[arg(long, conflicts_with_all = ["to", "preview", "output", "processor", "resolve_via"])]
        target_report: bool,
        #[arg(long, conflicts_with = "output", required_unless_present_any = ["output", "target_report"])]
        preview: bool,
        /// Contains node credentials. Never replaces an existing file.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Require the same ordered inputs, conversion options and result as --preview.
        #[arg(long, requires = "output", conflicts_with = "preview")]
        expect_revision: Option<String>,
    },
    /// Create, edit and reorder a local processing chain interactively (F9 → Ctrl+R).
    #[cfg(not(target_os = "ios"))]
    Recipe {
        /// Open an existing local recipe. Save to a new private file with S.
        #[arg(long, value_name = "FILE")]
        recipe: Option<PathBuf>,
    },
    /// Private host protocol. Read an offline request from stdin. Confirmed output may contain credentials.
    Render {
        #[arg(long, value_enum, default_value = "nodes")]
        kind: RenderKind,
        #[arg(long)]
        expect_revision: Option<String>,
    },
    /// Review or privately export one fresh cached provider. Never downloads or publishes a URL.
    Export {
        #[arg(long)] profile: PathBuf,
        #[arg(long)] state_dir: PathBuf,
        #[arg(long)] provider: String,
        #[arg(long, value_enum)] to: ListTarget,
        #[arg(long, required_unless_present = "output", conflicts_with = "output")] preview: bool,
        #[arg(long, requires_all = ["expect_revision", "allow_credentials"])] output: Option<PathBuf>,
        #[arg(long, requires = "output")] expect_revision: Option<String>,
        /// Authorize writing the reviewed cleartext credentials to this new file only.
        #[arg(long, requires = "output")] allow_credentials: bool,
    },
    /// Follow changes to one scheduled provider cache in the foreground. No downloads or public links.
    Schedule {
        #[arg(long)] profile: PathBuf,
        #[arg(long)] state_dir: PathBuf,
        #[arg(long)] provider: String,
        #[arg(long, value_enum)] to: ListTarget,
        /// Existing private directory. Each changed result is a separate new file.
        #[arg(long)] output_dir: PathBuf,
        /// Bound this foreground grant; Ctrl+C also ends it. Includes the initial reviewed snapshot.
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=32))] generations: u8,
        #[arg(long, required_unless_present = "expect_revision", conflicts_with = "expect_revision")] preview: bool,
        #[arg(long, requires_all = ["allow_updates", "allow_credentials"])] expect_revision: Option<String>,
        #[arg(long, requires = "expect_revision")] allow_updates: bool,
        #[arg(long, requires = "expect_revision")] allow_credentials: bool,
    },
    /// Fetch subscriptions directly and atomically replace validated caches.
    Update {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, value_enum, default_value = "clash")]
        format: Format,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Report subscription health, cached counts, age and usage offline.
    List {
        #[arg(long)]
        state_dir: PathBuf,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum RenderKind { Nodes, Artifact, Profile }

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum ListSource { UriList, Clash, SurgeList, Singbox, Auto, Qx, Loon }

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum ListTarget {
    Clash, Singbox, UriList, SurgeList, SurgeMac, Loon, Qx, Surfboard, Egern,
    Shadowrocket, Stash, Mihomo, Json, V2ray,
}

#[derive(clap::Args)]
pub(crate) struct ListJob {
    #[arg(long, value_enum)]
    pub from: ListSource,
    #[arg(long, value_enum, required_unless_present = "target_report")]
    pub to: Option<ListTarget>,
    /// Repeat in merge order. Use - once for private piped text, --from auto for mixed formats.
    #[arg(long, required_unless_present = "append_url_file")]
    pub input: Vec<PathBuf>,
    /// Keep names matching this regular expression.
    #[arg(long)]
    pub filter: Option<String>,
    /// Exclude matching names after inclusion.
    #[arg(long)]
    pub exclude: Option<String>,
    /// Remove identical nodes across sources. Conflicting names always fail.
    #[arg(long)]
    pub deduplicate: bool,
    /// Replay a local version 1 recipe after merging. Create one with `cn sub recipe`.
    #[arg(long, value_name = "FILE", conflicts_with = "sort")]
    pub recipe: Option<PathBuf>,
    /// Sort retained nodes by name instead of source order.
    #[arg(long)]
    pub sort: bool,
}

impl ListTarget {
    fn target(self) -> cn_ir::node_list::Target {
        use cn_ir::node_list::Target;
        match self {
            Self::Clash => Target::Clash,
            Self::Singbox => Target::SingBox,
            Self::UriList => Target::UriList,
            Self::SurgeList => Target::SurgeList,
            Self::SurgeMac => Target::SurgeMac,
            Self::Loon => Target::Loon,
            Self::Qx => Target::Qx,
            Self::Surfboard => Target::Surfboard,
            Self::Egern => Target::Egern,
            Self::Shadowrocket => Target::Shadowrocket,
            Self::Stash => Target::Stash,
            Self::Mihomo => Target::Mihomo,
            Self::Json => Target::Json,
            Self::V2ray => Target::V2ray,
        }
    }
}

impl ListJob {
    pub fn render(&self, inline: Option<&cn_ir::node_list::recipe::Recipe>) -> Result<cn_ir::node_list::Converted, String> {
        self.prepare(None, inline, None, None)?.finish(self.to.ok_or("choose an output target")?.target(), self.sort).map_err(|e| e.to_string())
    }

    fn prepare(&self, mut review: Option<&mut Context>, inline: Option<&cn_ir::node_list::recipe::Recipe>,
               processor: Option<&[u8]>, remote: Option<(&cn_client::providers::DownloadPlan, &str)>) -> Result<cn_ir::node_list::Conversion, String> {
        if let Some(ctx) = review.as_deref_mut() {
            ctx.update(b"cn-node-list-review-v1");
            field(ctx, self.from.to_possible_value().unwrap().get_name().as_bytes());
            field(ctx, self.to.ok_or("choose an output target")?.to_possible_value().unwrap().get_name().as_bytes());
            for pattern in [&self.filter, &self.exclude] {
                ctx.update(&[pattern.is_some() as u8]);
                if let Some(pattern) = pattern { field(ctx, pattern.as_bytes()); }
            }
            ctx.update(&[self.deduplicate as u8, self.sort as u8]);
            ctx.update(&(self.input.len() as u64).to_be_bytes());
        }
        use cn_ir::{model::ProxyProviderFormat as Format, node_list::{Conversion, Source}};
        let from = match self.from {
            ListSource::UriList => Source::Fixed(Format::UriList),
            ListSource::Clash => Source::Fixed(Format::Clash),
            ListSource::SurgeList => Source::Fixed(Format::SurgeList),
            ListSource::Singbox => Source::Fixed(Format::SingBox),
            ListSource::Auto => Source::Auto,
            ListSource::Qx => Source::Qx,
            ListSource::Loon => Source::Loon,
        };
        let mut conversion = Conversion::new(self.filter.as_deref(), self.exclude.as_deref(), self.deduplicate)
            .map_err(|e| e.to_string())?;
        let mut piped = false;
        for path in &self.input {
            let bytes = if path == Path::new("-") {
                if piped || std::io::IsTerminal::is_terminal(&std::io::stdin()) { return Err("expected one private input pipe".into()); }
                piped = true;
                let mut data = zeroize::Zeroizing::new(Vec::new());
                std::io::stdin().lock().take(conversion.remaining_bytes() as u64 + 1).read_to_end(&mut data)
                    .map_err(|_| "cannot read private input")?;
                data
            } else { crate::sync_cli::read_document(path, conversion.remaining_bytes() as u64)? };
            let text = std::str::from_utf8(&bytes).map_err(|_| "node list is not UTF-8")?;
            if let Some(ctx) = review.as_deref_mut() { field(ctx, &bytes); }
            conversion = conversion.add_source(from, text).map_err(|e| e.to_string())?;
        }
        if let Some((plan, approval)) = remote {
            let text = zeroize::Zeroizing::new(crate::live_cli::block_on_cli(plan.fetch(approval))??);
            if let Some(ctx) = review.as_deref_mut() {
                field(ctx, b"cn-explicit-subscription-v1");
                field(ctx, plan.revision().as_bytes());
                field(ctx, text.as_bytes());
            }
            conversion = conversion.add_source(from, &text).map_err(|e| e.to_string())?;
        }
        let recipe = if let Some(script) = processor {
            let source = std::str::from_utf8(script).map_err(|_| "invalid local processor")?;
            let input = conversion.processor_input().map_err(|_| "local processors accept at most 256 nodes")?;
            let output = cn_script::execute(source, &input).map_err(|_| "local processor failed")?;
            if !output["writes"].as_object().is_some_and(|v| v.is_empty()) || !output["notifications"].as_array().is_some_and(|v| v.is_empty()) {
                return Err("processor store writes and notifications are not allowed".into());
            }
            let bytes = serde_json::to_vec(&output["result"]).map_err(|_| "invalid processor result")?;
            if let Some(ctx) = review.as_deref_mut() {
                field(ctx, b"cn-local-processor-v1");
                field(ctx, script);
                field(ctx, &bytes);
            }
            Some(cn_ir::node_list::recipe::Recipe::parse(&bytes).map_err(|_| "processor must return a local recipe")?)
        } else if let Some(path) = &self.recipe {
            let bytes = crate::sync_cli::read_document(path, 65536)?;
            if let Some(ctx) = review.as_deref_mut() {
                field(ctx, b"cn-recipe-v1");
                field(ctx, &bytes);
            }
            Some(cn_ir::node_list::recipe::Recipe::parse(&bytes).map_err(|e| e.to_string())?)
        } else { None };
        conversion.process(self.sort, recipe.as_ref().or(inline)).map_err(|e| match e {
            cn_ir::node_list::Error::Recipe(step) if inline.is_some() =>
                format!("第 {step} 步失败：检查重名、名称长度或节点依赖。"),
            _ => e.to_string(),
        })
    }
}

// Bind the exact input buffers, including filtered-out entries and file boundaries.
fn field(ctx: &mut Context, bytes: &[u8]) {
    ctx.update(&(bytes.len() as u64).to_be_bytes());
    ctx.update(bytes);
}

async fn resolve_selected(names: std::collections::BTreeSet<&str>, addr: std::net::SocketAddr, ipv6: bool)
    -> Result<BTreeMap<String, std::net::IpAddr>, &'static str> {
    use cn_dns::resolver::{fixed_address, RecordType};
    use ring::rand::{SecureRandom, SystemRandom};
    let random = SystemRandom::new();
    let ty = if ipv6 { RecordType::AAAA } else { RecordType::A };
    let mut answers = BTreeMap::new();
    for name in names {
        let mut id = [0; 2];
        random.fill(&mut id).map_err(|_| "DNS request unavailable")?;
        let ip = fixed_address(addr, name, ty, u16::from_be_bytes(id)).await.map_err(|_| "no unique direct DNS answer")?;
        answers.insert(name.to_owned(), ip);
    }
    Ok(answers)
}

fn report(name: &str, meta: Option<&Metadata>, failure: Option<&RefreshFailure>) -> Value {
    let meta = meta.filter(|m| failure.is_none_or(|f| f.matches(m)));
    json!({
        "name": name,
        "health": match (meta, failure) {
            (_, None) => "ok",
            (Some(_), Some(_)) => "stale",
            (None, Some(_)) => "failed",
        },
        "last_success_at": meta.map(|m| m.fetched_at),
        "last_error": failure.map(|f| f.kind),
        "last_error_at": failure.map(|f| f.at),
        "node_count": meta.map(|m| m.node_count),
        "age_secs": meta.map(Metadata::age),
        "fetched_at": meta.map(|m| m.fetched_at),
        "sha256": meta.map(|m| &m.sha256),
        "subscription_userinfo": meta.map(|m| &m.subscription_userinfo),
    })
}

fn list(state: &Path) -> Result<Value, String> {
    let dir = state.join("providers");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(json!({"providers":[]})),
        Err(_) => return Err("cannot list provider cache".into()),
    };
    let mut rows = BTreeMap::<String, (Option<Metadata>, Option<RefreshFailure>)>::new();
    for entry in entries {
        let entry = entry.map_err(|_| "cannot list provider cache")?;
        let path = entry.path();
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let failed = match path.extension().and_then(|s| s.to_str()) {
            Some("json") if path.with_extension("yaml").is_file() => false,
            Some("error") => true,
            _ => continue,
        };
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid provider name")?;
        let file = fs::File::open(&path).map_err(|_| "cannot read provider metadata")?;
        let row = rows.entry(name.to_owned()).or_default();
        if failed {
            row.1 = Some(
                serde_json::from_reader(file.take(1024)).map_err(|_| "invalid provider health")?,
            );
        } else {
            row.0 = Some(
                serde_json::from_reader(file.take(65536))
                    .map_err(|_| "invalid provider metadata")?,
            );
        }
    }
    let providers: Vec<_> = rows
        .into_iter()
        .map(|(name, (meta, failure))| report(&name, meta.as_ref(), failure.as_ref()))
        .collect();
    Ok(json!({"providers":providers}))
}

struct CachedOutput {
    // Hold the shared provider lock through publication, never through a timer.
    _lock: fs::File,
    revision: String,
    source_revision: ring::digest::Digest,
    spec: ProxyProviderSpec,
    meta: Metadata,
    converted: cn_ir::node_list::Converted,
}

impl CachedOutput {
    fn summary(&self) -> Value {
        json!({"status":"preview", "nodes":self.converted.nodes, "filtered":self.converted.filtered,
            "bytes":self.converted.document.len(), "interval_secs":self.spec.interval_secs,
            "age_secs":self.meta.age(), "contains_credentials":true})
    }

    fn save(&self, path: &Path, directory: [u64; 2]) -> Result<(), String> {
        if !self.meta.current_for(&self.spec) { return Err("provider expired; preview again".into()); }
        crate::sync_cli::publish_document(path, self.converted.document.as_bytes(), directory)
    }
}

fn cached_output(profile: &Path, state: &Path, provider: &str, to: ListTarget) -> Result<CachedOutput, String> {
    use crate::sync_cli::read_document;
    use cn_ir::providers::{Cache, LIMIT};
    let source = read_document(profile, LIMIT as u64)?;
    let mut profile = cn_ir::clash::import_clash_yaml(std::str::from_utf8(&source).map_err(|_| "invalid profile")?)
        .map_err(|_| "cannot read provider configuration")?;
    let spec = profile.proxy_providers.remove(provider).ok_or("unknown provider")?;
    cn_ir::providers::validate(provider, &spec).map_err(|_| "invalid provider")?;
    let dir = state.join("providers");
    let lock = fs::File::open(dir.join(format!("{provider}.lock"))).map_err(|_| "refresh provider before export")?;
    fs2::FileExt::try_lock_shared(&lock).map_err(|_| "provider refresh in progress")?;
    if dir.join(format!("{provider}.error")).try_exists().map_err(|_| "cannot verify provider health")? {
        return Err("provider requires a successful refresh before export".into());
    }
    let metadata = read_document(&dir.join(format!("{provider}.json")), 65536)?;
    let meta: Metadata = serde_json::from_slice(&metadata).map_err(|_| "invalid provider metadata")?;
    if !meta.current_for(&spec) { return Err("provider refresh due; no export authorized".into()); }
    let raw = read_document(&dir.join(format!("{provider}.yaml")), (LIMIT * 6 + 1024) as u64)?;
    let cache = Cache::reviewed(&raw, &spec, &meta.sha256).map_err(|_| "provider payload or source changed")?;
    let result = cn_ir::node_list::Conversion::new(spec.filter.as_deref(), spec.exclude_filter.as_deref(), false)
        .and_then(|c| c.add(spec.format, &cache.payload)).and_then(|c| c.finish(to.target(), false))
        .map_err(|e| e.to_string())?;
    let mut review = Context::new(&SHA256);
    for input in [b"cn-provider-export-v1".as_slice(), source.as_slice(), provider.as_bytes(), metadata.as_slice(),
                  to.to_possible_value().unwrap().get_name().as_bytes(), result.document.as_bytes()] {
        review.update(&(input.len() as u64).to_be_bytes());
        review.update(input);
    }
    Ok(CachedOutput { _lock:lock, revision:hex::encode(review.finish()),
        source_revision:ring::digest::digest(&SHA256, &source), spec, meta, converted:result })
}

// A terminal review keeps no rendered credentials and holds no lock while the
// user decides. Publication reopens the cache under the same lock as the CLI.
#[cfg(not(target_os = "ios"))]
pub(crate) struct ProviderReview {
    revision: String,
    directory: [u64; 2],
    created: Instant,
    pub(crate) nodes: usize,
    pub(crate) bytes: usize,
}

#[cfg(not(target_os = "ios"))]
impl ProviderReview {
    pub(crate) fn prepare(state: &Path, provider: &str, to: ListTarget, output: &str) -> Result<Self, &'static str> {
        let directory = crate::conversion_ui::new_file_directory(output)?;
        let item = cached_output(&state.join("profile.yaml"), state, provider, to)
            .map_err(|_| "无法无损导出，请核对格式和缓存状态")?;
        Ok(Self { directory, created: Instant::now(), revision: item.revision,
            nodes: item.converted.nodes, bytes: item.converted.document.len() })
    }

    pub(crate) fn publish(self, state: &Path, provider: &str, to: ListTarget, output: &str) -> Result<(), &'static str> {
        let stale = "审阅已失效，请重新核对";
        let item = cached_output(&state.join("profile.yaml"), state, provider, to).map_err(|_| stale)?;
        if self.revision != item.revision || self.created.elapsed() >= Duration::from_secs(60) { return Err(stale); }
        item.save(Path::new(output), self.directory).map_err(|_| "未确认导出，请检查目录和文件名")
    }
}

fn export_cached(profile: &Path, state: &Path, provider: &str, to: ListTarget,
                 expected: Option<&str>, output: Option<&Path>) -> Result<Value, String> {
    let item = cached_output(profile, state, provider, to)?;
    let mut reply = item.summary();
    match (expected, output) {
        (None, None) => reply["revision"] = json!(item.revision),
        (Some(previous), Some(path)) if previous == item.revision => {
            let parent = crate::parent_id(path).map_err(|_| "cannot identify output directory")?;
            item.save(path, parent)?;
            reply["status"] = json!("saved");
        }
        _ => return Err("provider review changed; preview again".into()),
    }
    Ok(reply)
}

fn schedule(profile: &Path, state: &Path, provider: &str, to: ListTarget, output: &Path,
            generations: u8, expected: Option<&str>, mut wait: impl FnMut(Duration)) -> Result<Value, String> {
    let identity = |dir: &Path| {
        if !dir.is_absolute() || !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) { return Err("choose an absolute local directory"); }
        crate::parent_id(&dir.join("entry")).map_err(|_| "cannot identify directory")
    };
    let providers = state.join("providers");
    let source_id = identity(&providers)?;
    let profile_id = identity(profile_dir(profile))?;
    let output_id = identity(output)?;
    if source_id == output_id { return Err("keep generated files outside the provider cache".into()); }
    let mut item = cached_output(profile, state, provider, to)?;
    let period = item.spec.interval_secs;
    if period == 0 { return Err("manual provider has no schedule".into()); }
    let mut plan = Context::new(&SHA256);
    plan.update(b"cn-cache-schedule-v1");
    plan.update(item.revision.as_bytes());
    plan.update(&[generations]);
    for id in [source_id, profile_id, output_id] { for part in id { plan.update(&part.to_be_bytes()); } }
    let revision = hex::encode(plan.finish());
    let Some(expected) = expected else {
        let mut reply = item.summary();
        reply["revision"] = json!(revision);
        reply["generations"] = json!(generations);
        reply["max_seconds"] = json!(86400);
        return Ok(reply);
    };
    if revision != expected { return Err("schedule or destination changed; preview again".into()); }
    let source = item.source_revision;
    let deadline = Instant::now() + Duration::from_secs(86400);
    let mut previous: Option<ring::digest::Digest> = None;
    let mut written = 0;
    let extension = match to {
        ListTarget::Singbox | ListTarget::Json => "json",
        ListTarget::Clash | ListTarget::Mihomo | ListTarget::Stash | ListTarget::Shadowrocket | ListTarget::Egern => "yaml",
        _ => "txt",
    };
    loop {
        if identity(&providers)? != source_id || identity(output)? != output_id || identity(profile_dir(profile))? != profile_id
            || item.source_revision.as_ref() != source.as_ref() {
            return Err("schedule inputs changed; authorization ended".into());
        }
        if Instant::now() >= deadline { break; }
        let digest = ring::digest::digest(&SHA256, item.converted.document.as_bytes());
        if previous.as_ref().is_none_or(|old| old.as_ref() != digest.as_ref()) {
            let name = format!("nodes-{}-{}.{extension}", item.meta.fetched_at, written + 1);
            item.save(&output.join(name), output_id)?;
            written += 1;
            if written == generations { break; }
            previous = Some(digest);
        }
        // The refresh loop owns network access. Release its lock, then wait for a
        // fresh committed metadata record. An overdue cache is never exported.
        let delay = Duration::from_secs(period.saturating_sub(item.meta.age()).max(1));
        let policy = item.spec;
        let last = item.meta.fetched_at;
        drop(item._lock);
        drop(item.converted);
        wait(delay.min(deadline.saturating_duration_since(Instant::now())));
        let cutoff = deadline.min(Instant::now() + Duration::from_secs(60));
        while Instant::now() < cutoff {
            if identity(&providers)? != source_id || identity(output)? != output_id || identity(profile_dir(profile))? != profile_id {
                return Err("schedule directory changed".into());
            }
            if providers.join(format!("{provider}.error")).try_exists().map_err(|_| "cannot verify provider health")? {
                return Err("provider refresh failed; authorization ended".into());
            }
            if Metadata::load(state, provider, &policy).is_some_and(|m| m.fetched_at > last && m.current_for(&policy)) { break; }
            wait(Duration::from_secs(1));
        }
        if Instant::now() >= deadline { break; }
        if Instant::now() >= cutoff { return Err("no fresh provider snapshot; authorization ended".into()); }
        item = cached_output(profile, state, provider, to)?;
    }
    Ok(json!({"status":"stopped", "written":written}))
}

pub(crate) fn run(action: Action) -> Result<Value, String> {
    match action {
        Action::Schedule { profile, state_dir, provider, to, output_dir, generations, preview, expect_revision, allow_updates, allow_credentials } => {
            if !preview && !(allow_updates && allow_credentials) { return Err("authorize updates and credential files separately".into()); }
            schedule(&profile, &state_dir, &provider, to, &output_dir, generations, expect_revision.as_deref(), std::thread::sleep)
        }
        Action::Export { profile, state_dir, provider, to, preview, output, expect_revision, allow_credentials } => {
            if !preview && !allow_credentials { return Err("explicit credential export required".into()); }
            export_cached(&profile, &state_dir, &provider, to, expect_revision.as_deref(), output.as_deref())
        }
        Action::Artifact { template, preview, output, expect_revision } => {
            let raw = crate::sync_cli::read_document(&template, cn_client::node_list::REQUEST_LIMIT as u64)?;
            let mut result = cn_client::sub_artifact::request(&raw, expect_revision.as_deref());
            if preview && result["status"] == "preview" { return Ok(result); }
            if result["status"] == "conflict" { return Err("template changed; preview again".into()); }
            if result["status"] != "rendered" { return Err("invalid or unsupported local artifact".into()); }
            let path = output.ok_or("choose a new private file")?;
            let Value::String(text) = result["document"].take() else { return Err("missing artifact".into()) };
            let text = zeroize::Zeroizing::new(text);
            let parent = crate::parent_id(&path).map_err(|_| "cannot identify output directory")?;
            crate::sync_cli::publish_document(&path, text.as_bytes(), parent)?;
            Ok(json!({"status":"saved", "kind":result["kind"], "rules":result["rules"], "nodes":result["nodes"], "bytes":text.len()}))
        }
        #[cfg(not(target_os = "ios"))]
        Action::Recipe { recipe } => crate::cui::edit_recipe(recipe.as_deref()),
        Action::Convert { list, output, preview, target_report, expect_revision, processor, allow_processor, resolve_via, resolve_ipv6, allow_resolve, append_url_file, allow_download } => {
            if target_report {
                return list.prepare(None, None, None, None)?.target_report(list.sort).map_err(|e| e.to_string());
            }
            let remote = if let Some(path) = append_url_file {
                if !preview && expect_revision.is_none() { return Err("review subscription before export".into()); }
                let bytes = crate::sync_cli::read_document(&path, 8194)?;
                let plan = cn_client::providers::DownloadPlan::review(&bytes)?;
                if preview && allow_download.is_none() {
                    return Ok(json!({"status":"download_permission_required", "address_sha256":plan.revision()}));
                }
                if allow_download.as_deref() != Some(plan.revision()) { return Err("subscription address changed or not approved".into()); }
                Some(plan)
            } else { None };
            let script = if let Some(path) = processor {
                if !preview && expect_revision.is_none() { return Err("preview the processor result before export".into()); }
                let name = path.to_string_lossy();
                if name.contains("://") || name.starts_with("//") || name.starts_with(r"\\") {
                    return Err("choose a local processor file".into());
                }
                let bytes = crate::sync_cli::read_document(&path, 256 * 1024)?;
                let sha = hex::encode(ring::digest::digest(&SHA256, &bytes));
                if preview && allow_processor.is_none() {
                    return Ok(json!({"status":"permission_required","processor_sha256":sha,"bytes":bytes.len()}));
                }
                if allow_processor.as_deref() != Some(sha.as_str()) { return Err("processor not approved or changed".into()); }
                Some(bytes)
            } else { None };
            let mut review = (preview || expect_revision.is_some()).then(|| Context::new(&SHA256));
            let mut prepared = list.prepare(review.as_mut(), None, script.as_ref().map(|s| s.as_slice()),
                remote.as_ref().zip(allow_download.as_deref()))?;
            let mut resolved = 0;
            if let Some(addr) = resolve_via {
                if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() || addr.ip() == std::net::Ipv4Addr::BROADCAST {
                    return Err("choose a numeric unicast DNS endpoint".into());
                }
                let ctx = review.as_mut().ok_or("review the DNS plan before export")?;
                let names = prepared.resolution_hosts().map_err(|e| e.to_string())?;
                if names.is_empty() { return Err("no domain endpoints selected".into()); }
                field(ctx, b"cn-explicit-dns-v1");
                field(ctx, addr.to_string().as_bytes());
                ctx.update(&[resolve_ipv6 as u8]);
                for name in &names { field(ctx, name.as_bytes()); }
                let grant = hex::encode(ctx.clone().finish());
                if allow_resolve.is_none() && preview {
                    return Ok(json!({"status":"dns_permission_required", "plan":grant, "domains":names.len(),
                        "record_type":if resolve_ipv6 {"AAAA"} else {"A"}}));
                }
                if allow_resolve.as_deref() != Some(grant.as_str()) { return Err("DNS plan changed or not approved".into()); }
                let answers = crate::live_cli::block_on_cli(async {
                    tokio::time::timeout(Duration::from_secs(15), resolve_selected(names, addr, resolve_ipv6)).await
                })?.map_err(|_| "DNS plan timed out")??;
                resolved = answers.len();
                prepared = prepared.pin_addresses(&answers).map_err(|e| e.to_string())?;
            }
            let result = prepared.finish(list.to.ok_or("choose an output target")?.target(), list.sort).map_err(|e| e.to_string())?;
            if let Some(ctx) = review.as_mut() { field(ctx, result.document.as_bytes()); }
            let revision = review.map(|ctx| hex::encode(ctx.finish()));
            if expect_revision.is_some() && expect_revision != revision {
                return Err("node list review changed; preview again".into());
            }
            if let Some(path) = &output {
                crate::sync_cli::publish_document(path, result.document.as_bytes(), crate::parent_id(path)
                    .map_err(|_| "cannot identify output directory")?)?;
            }
            let mut report = json!({"status":if preview {"preview"} else {"saved"},
                "sources":list.input.len() + usize::from(remote.is_some()), "nodes":result.nodes, "filtered":result.filtered,
                "duplicates":result.duplicates, "bytes":result.document.len()});
            if !result.steps.is_empty() { report["steps"] = json!(result.steps); }
            if resolved != 0 { report["resolved_domains"] = json!(resolved); }
            if preview { report["revision"] = json!(revision); }
            Ok(report)
        }
        Action::Render { kind, expect_revision } => {
            use cn_client::node_list::REQUEST_LIMIT;
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            std::io::stdin().lock().take(REQUEST_LIMIT as u64 + 1).read_to_end(&mut bytes)
                .map_err(|_| "cannot read private request")?;
            if bytes.len() > REQUEST_LIMIT { return Err("private request too large".into()); }
            let request = match kind {
                RenderKind::Nodes => cn_client::node_list::request,
                RenderKind::Artifact => cn_client::sub_artifact::request,
                RenderKind::Profile => cn_client::profile_conversion::request,
            };
            let reply = request(&bytes, expect_revision.as_deref());
            if reply["status"] == "rendered" && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                return Err("confirmed output requires a private pipe".into());
            }
            Ok(reply)
        }
        Action::List { state_dir } => list(&state_dir),
        Action::Update {
            profile,
            format,
            provider,
            state_dir,
        } => {
            let text = read_profile(&profile)?;
            let base = profile_dir(&profile);
            let ir = match format {
                Format::Clash => cn_ir::clash::import_clash_yaml(&text),
                Format::Surge => super::import_surge_with_base(&text, Some(base)).map(|p| p.0),
                Format::Singbox => {
                    return Err("subscription providers require Clash or Surge".into())
                }
            }
            .map_err(|e| e.to_string())?;
            if provider
                .as_ref()
                .is_some_and(|name| !ir.proxy_providers.contains_key(name))
            {
                return Err("unknown proxy provider".into());
            }
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let mut rows = Vec::new();
            let mut errors = Vec::new();
            for (name, spec) in &ir.proxy_providers {
                if provider.as_ref().is_some_and(|s| s != name) {
                    continue;
                }
                let meta = match rt.block_on(update(&state_dir, base, name, spec)) {
                    Ok(meta) => meta,
                    Err(e) => {
                        errors.push(format!("{name}: {e}"));
                        continue;
                    }
                };
                let mut row = report(name, Some(&meta), None);
                row["source"] = json!(redacted_source(spec));
                rows.push(row);
            }
            if !errors.is_empty() {
                return Err(errors.join("; "));
            }
            Ok(json!({"providers":rows}))
        }
    }
}

struct ScheduledProvider {
    name: String,
    spec: ProxyProviderSpec,
    failed_at: Option<Instant>,
}

impl ScheduledProvider {
    fn refresh_due(
        &mut self,
        state: &Path,
        base: &Path,
        handle: &tokio::runtime::Handle,
        clock: impl Fn() -> Instant,
    ) -> bool {
        let interval = self.spec.interval_secs;
        if self.failed_at.is_some_and(|at| clock().duration_since(at).as_secs() < interval.min(60))
            || Metadata::load(state, &self.name, &self.spec).is_some_and(|m| m.age() < interval)
        {
            return false;
        }
        match handle.block_on(update(state, base, &self.name, &self.spec)) {
            Ok(_) => {
                self.failed_at = None;
                true
            }
            Err(e) => {
                // Start the cooldown after the attempt, including a slow timeout.
                self.failed_at = Some(clock());
                eprintln!("cn: {}: {e}", self.name);
                false
            }
        }
    }
}

pub(crate) async fn follow(
    profile: PathBuf,
    format: Format,
    state: PathBuf,
    runtime: Arc<ProxyRuntime>,
    providers: BTreeMap<String, ProxyProviderSpec>,
    settings: cn_client::runtime_config::SettingsFiles,
) {
    // Parsing and syncing caches must not stall the proxy's single-threaded reactor.
    let handle = tokio::runtime::Handle::current();
    let mut schedule: Vec<_> = providers
        .into_iter()
        .filter(|(_, spec)| spec.interval_secs > 0)
        .map(|(name, spec)| ScheduledProvider { name, spec, failed_at: None })
        .collect();
    while !schedule.is_empty() {
        let settings = settings.clone();
        let (profile, state, runtime, handle) = (
            profile.clone(), state.clone(), runtime.clone(), handle.clone(),
        );
        let result = tokio::task::spawn_blocking(move || {
            let mut changed = false;
            for provider in &mut schedule {
                changed |= provider.refresh_due(&state, profile_dir(&profile), &handle, Instant::now);
            }
            if changed {
                let result = super::settings::load(format, &profile, &state, &settings)
                    .and_then(|ir| runtime.reload_profile(&ir).map_err(|e| e.to_string()));
                if result.is_err() {
                    eprintln!("cn: subscription reload failed; keeping previous profile");
                }
            }
            schedule
        })
        .await;
        let Ok(next) = result else {
            eprintln!("cn: subscription worker stopped; keeping previous profile");
            return;
        };
        schedule = next;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduled_private_generation_rechecks_directory_source_and_each_committed_payload() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path();
        let profile = base.join("config.yaml");
        let output = base.join("private");
        let feed = base.join("feed");
        fs::create_dir(&output).unwrap();
        let config = "proxy-providers:\n  example: {type: file, path: feed, format: uri-list, interval: 3600}\nproxy-groups: [{name: g, type: select, use: [example]}]\nrules: ['MATCH,g']\n";
        fs::write(&profile, config).unwrap();
        let ir = cn_ir::clash::import_clash_yaml(config).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let refresh = |value: &str| {
            fs::write(&feed, value).unwrap();
            rt.block_on(update(base, base, "example", &ir.proxy_providers["example"])).unwrap();
        };
        refresh("http://first.test#A");
        // Separate generations even when both local updates finish in one second.
        let meta = base.join("providers/example.json");
        let mut data: Value = serde_json::from_slice(&fs::read(&meta).unwrap()).unwrap();
        data["fetched_at"] = json!(data["fetched_at"].as_u64().unwrap() - 10);
        fs::write(&meta, data.to_string()).unwrap();
        let preview = schedule(&profile, base, "example", ListTarget::UriList, &output, 2, None, |_| panic!()).unwrap();
        let approved = preview["revision"].as_str();
        assert!(schedule(&profile, base, "example", ListTarget::UriList, &output, 1, approved, |_| panic!()).is_err());
        assert!(schedule(&profile, base, "example", ListTarget::UriList, base, 2, approved, |_| panic!()).is_err());
        assert!(fs::read_dir(&output).unwrap().next().is_none());
        let mut ticks = 0;
        let receipt = schedule(&profile, base, "example", ListTarget::UriList, &output, 2, approved, |delay| {
            assert!(delay.as_secs() > 0 && ticks == 0);
            ticks += 1;
            refresh("http://second.test#B");
        }).unwrap();
        assert_eq!(receipt, json!({"status":"stopped","written":2}));
        let files: Vec<_> = fs::read_dir(&output).unwrap().map(|row| fs::read_to_string(row.unwrap().path()).unwrap()).collect();
        assert!(files.len() == 2 && files.iter().any(|s| s.contains("first.test")) && files.iter().any(|s| s.contains("second.test")));
        assert!(schedule(&profile, base, "example", ListTarget::UriList, &output, 2, approved, |_| panic!()).is_err());
    }

    #[test]
    fn scheduled_failure_waits_only_for_its_own_retry_window() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        for (interval, retry) in [(5, 5), (3600, 60)] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path();
            let source = base.join("nodes.yaml");
            let mut feed = ScheduledProvider {
                name: "feed".to_owned(),
                spec: serde_json::from_value(json!({
                    "type": "file", "path": "nodes.yaml", "interval": interval
                })).unwrap(),
                failed_at: None,
            };
            let start = Instant::now();
            let tick = |feed: &mut ScheduledProvider, secs| {
                feed.refresh_due(base, base, rt.handle(), || start + Duration::from_secs(secs))
            };
            assert!(!tick(&mut feed, 0));
            let failure = base.join("providers/feed.error");
            assert!(failure.is_file());
            fs::write(source, "proxies: [{name: recovered, type: http, server: 127.0.0.1, port: 8080}]").unwrap();
            let mut other = ScheduledProvider {
                name: "other".to_owned(), spec: feed.spec.clone(), failed_at: None,
            };
            assert!(tick(&mut other, 1));
            assert!(!tick(&mut feed, retry - 1));
            assert!(failure.is_file());
            assert!(tick(&mut feed, retry));
            assert!(!failure.exists());
            let nodes = cn_ir::providers::Cache::load(base, "feed", &feed.spec).unwrap();
            assert_eq!(nodes[0].name, "recovered");
        }
    }
}
