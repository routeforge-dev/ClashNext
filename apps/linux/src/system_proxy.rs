//! Desktop system-proxy lease for GNOME (gsettings) and KDE Plasma (kioslaverc).
//!
//! Same contract as the Windows `ProxyLease`: record the user's settings in a
//! journal before writing, install `127.0.0.1:<port>`, and on release restore
//! the recorded values only when the current values are still the ones this
//! lease installed. A journal left by a crash is restored on next start.

use cn_client::runtime_config::{lock_settings, SettingsLock};
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
};

pub trait CommandRunner {
    fn run(&self, prog: &str, args: &[&str]) -> io::Result<String>;
}

/// Runs real desktop tools. Command lines and proxy values are never logged.
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, prog: &str, args: &[&str]) -> io::Result<String> {
        let out = Command::new(prog).args(args).output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "{prog} exited with {}",
                out.status
            )));
        }
        let text = String::from_utf8(out.stdout)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 output"))?;
        Ok(text.trim_end_matches('\n').to_owned())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Gnome,
    Kde6,
    Kde5,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    /// No journal: nothing was installed by this client.
    Clean,
    /// The recorded settings were written back.
    Restored,
    /// Someone changed the settings during the lease; they were left alone.
    Skipped,
}

const GNOME_KEYS: [(&str, &str); 7] = [
    ("org.gnome.system.proxy.http", "host"),
    ("org.gnome.system.proxy.http", "port"),
    ("org.gnome.system.proxy.https", "host"),
    ("org.gnome.system.proxy.https", "port"),
    ("org.gnome.system.proxy.socks", "host"),
    ("org.gnome.system.proxy.socks", "port"),
    // Mode last: the proxy only takes effect after its endpoints are set.
    ("org.gnome.system.proxy", "mode"),
];
const KDE_KEYS: [&str; 4] = ["httpProxy", "httpsProxy", "socksProxy", "ProxyType"];
const KDE_GROUP: &str = "Proxy Settings";
const MISSING: &str = "\u{1}cn-missing";

/// One value per key; `None` means the key was absent (KDE only).
type Values = Vec<Option<String>>;

impl Backend {
    pub fn detect(runner: &impl CommandRunner) -> Self {
        Self::probe(runner, &env::var("XDG_CURRENT_DESKTOP").unwrap_or_default())
    }

    fn probe(runner: &impl CommandRunner, desktop: &str) -> Self {
        let desktop = desktop.to_ascii_lowercase();
        if ["gnome", "unity", "budgie", "cinnamon"]
            .iter()
            .any(|d| desktop.contains(d))
        {
            if runner
                .run("gsettings", &["get", "org.gnome.system.proxy", "mode"])
                .is_ok()
            {
                return Self::Gnome;
            }
        } else if desktop.contains("kde") {
            for backend in [Self::Kde6, Self::Kde5] {
                let (read, write) = backend.kde_tools();
                if runner.run(read, &["--help"]).is_ok() && runner.run(write, &["--help"]).is_ok() {
                    return backend;
                }
            }
        }
        Self::Unsupported
    }

    pub fn is_supported(self) -> bool {
        self != Self::Unsupported
    }

    fn name(self) -> &'static str {
        match self {
            Self::Gnome => "gnome",
            Self::Kde6 => "kde6",
            Self::Kde5 => "kde5",
            Self::Unsupported => "unsupported",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "gnome" => Self::Gnome,
            "kde6" => Self::Kde6,
            "kde5" => Self::Kde5,
            _ => return None,
        })
    }

    fn kde_tools(self) -> (&'static str, &'static str) {
        match self {
            Self::Kde5 => ("kreadconfig5", "kwriteconfig5"),
            _ => ("kreadconfig6", "kwriteconfig6"),
        }
    }

    fn len(self) -> usize {
        if self == Self::Gnome {
            GNOME_KEYS.len()
        } else {
            KDE_KEYS.len()
        }
    }

    /// Values this lease installs, in the backend's own serialization.
    fn installed(self, port: u16) -> Values {
        let values = if self == Self::Gnome {
            let host = "'127.0.0.1'".to_owned();
            let port = port.to_string();
            vec![
                host.clone(),
                port.clone(),
                host.clone(),
                port.clone(),
                host,
                port,
                "'manual'".to_owned(),
            ]
        } else {
            let http = format!("http://127.0.0.1 {port}");
            vec![
                http.clone(),
                http,
                format!("socks://127.0.0.1 {port}"),
                "1".to_owned(),
            ]
        };
        values.into_iter().map(Some).collect()
    }

    // One edited protocol does not release the others. Never restore over
    // external edits or discard the journal while a live endpoint remains.
    fn still_redirects(self, current: &Values, installed: &Values) -> bool {
        if current.last() != installed.last() { return false; }
        let width = if self == Self::Gnome { 2 } else { 1 };
        current[..self.len() - 1].chunks_exact(width)
            .zip(installed.chunks_exact(width))
            .any(|(endpoint, ours)| endpoint == ours)
    }

    pub(super) fn snapshot(self, runner: &impl CommandRunner) -> io::Result<DesktopSnapshot> {
        self.read(runner).map(DesktopSnapshot)
    }

    fn read(self, runner: &impl CommandRunner) -> io::Result<Values> {
        match self {
            Self::Gnome => GNOME_KEYS
                .iter()
                .map(|(schema, key)| runner.run("gsettings", &["get", schema, key]).map(Some))
                .collect(),
            Self::Kde6 | Self::Kde5 => KDE_KEYS
                .iter()
                .map(|key| {
                    let value = runner.run(
                        self.kde_tools().0,
                        &[
                            "--file",
                            "kioslaverc",
                            "--group",
                            KDE_GROUP,
                            "--key",
                            key,
                            "--default",
                            MISSING,
                        ],
                    )?;
                    Ok((value != MISSING).then_some(value))
                })
                .collect(),
            Self::Unsupported => Err(unsupported()),
        }
    }

    fn verify(self, runner: &impl CommandRunner, expected: &Values) -> io::Result<()> {
        if self.read(runner)? != *expected {
            return Err(io::Error::other("桌面代理设置回读不一致"));
        }
        Ok(())
    }

    pub(super) fn verify_listener(self, runner: &impl CommandRunner, port: u16) -> io::Result<()> {
        self.verify(runner, &self.installed(port))
    }

    fn write(self, runner: &impl CommandRunner, values: &Values) -> io::Result<()> {
        for (i, value) in values.iter().enumerate() {
            match self {
                Self::Gnome => {
                    let (schema, key) = GNOME_KEYS[i];
                    let value = value.as_deref().ok_or_else(invalid)?;
                    runner.run("gsettings", &["set", schema, key, value])?;
                }
                Self::Kde6 | Self::Kde5 => {
                    let mut args = vec![
                        "--file",
                        "kioslaverc",
                        "--group",
                        KDE_GROUP,
                        "--key",
                        KDE_KEYS[i],
                    ];
                    match value {
                        // `--` keeps a stored value such as "--delete" from parsing as an option.
                        Some(v) => args.extend(["--", v]),
                        None => args.push("--delete"),
                    }
                    runner.run(self.kde_tools().1, &args)?;
                }
                Self::Unsupported => return Err(unsupported()),
            }
        }
        if self != Self::Gnome {
            // Ask running KIO workers to reload; failure only delays pickup.
            let _ = runner.run(
                "dbus-send",
                &[
                    "--session",
                    "--type=signal",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ],
            );
        }
        Ok(())
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid system proxy journal")
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "no supported desktop proxy backend",
    )
}

/// `$XDG_STATE_HOME/clashnext/system-proxy.json`, falling back to `~/.local/state`.
pub fn default_journal() -> io::Result<PathBuf> {
    let absolute = |key| {
        env::var_os(key)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let base = absolute("XDG_STATE_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/state")))
        .ok_or_else(|| io::Error::other("neither XDG_STATE_HOME nor HOME is set"))?;
    Ok(base.join("clashnext/system-proxy.json"))
}

struct Journal {
    backend: Backend,
    before: Values,
    installed: Values,
    /// False until every key has been written; recovery then undoes a prefix.
    active: bool,
    // A failed restore may itself leave a mixture of old and installed values.
    restoring: bool,
}

impl Journal {
    fn load(path: &Path) -> io::Result<Option<Self>> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let doc: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if !matches!(doc["version"].as_u64(), Some(1 | 2)) {
            return Err(invalid());
        }
        let backend = doc["backend"]
            .as_str()
            .and_then(Backend::from_name)
            .ok_or_else(invalid)?;
        let values = |key: &str| -> io::Result<Values> {
            let values: Values = serde_json::from_value(doc[key].clone()).map_err(|_| invalid())?;
            if values.len() != backend.len() {
                return Err(invalid());
            }
            Ok(values)
        };
        // Version 1 journals were only written once the install had succeeded.
        let active = match doc["version"].as_u64() {
            Some(1) => true,
            _ => doc["active"].as_bool().ok_or_else(invalid)?,
        };
        Ok(Some(Self {
            backend,
            before: values("before")?,
            installed: values("installed")?,
            active,
            restoring: match doc.get("restoring") {
                Some(value) => value.as_bool().ok_or_else(invalid)?,
                None => false,
            },
        }))
    }

    /// Write to a sibling temp file, fsync, then rename into place.
    fn store(&self, path: &Path) -> io::Result<()> {
        let dir = path.parent().ok_or_else(invalid)?;
        fs::create_dir_all(dir)?;
        let doc = json!({
            "version": 2,
            "active": self.active,
            "restoring": self.restoring,
            "backend": self.backend.name(),
            "before": self.before,
            "installed": self.installed,
        });
        // Unique sibling name so concurrent writers never share a temp file.
        let tmp = path.with_extension(format!(
            "json.{}.{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let result = (|| {
            let mut file = private_file(&tmp)?;
            file.write_all(doc.to_string().as_bytes())?;
            file.sync_all()?;
            fs::rename(&tmp, path)?;
            fs::File::open(dir)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// True when `current` is some prefix of `installed` over the rest of `before`,
    /// i.e. exactly what an interrupted `write(installed)` can leave behind.
    fn partially_installed(&self, current: &Values) -> bool {
        (0..=self.installed.len())
            .any(|n| current[..n] == self.installed[..n] && current[n..] == self.before[n..])
    }
}

#[cfg(unix)]
fn private_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn private_file(path: &Path) -> io::Result<fs::File> {
    fs::File::create(path)
}

// Never log the proxy settings captured at confirmation.
pub(super) struct DesktopSnapshot(Values);

// Journal updates use rename. Lock the stable sibling instead, from approval
// through the final restore or worker receipt, not just around each write.
fn lock_journal(path: &Path) -> io::Result<SettingsLock> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path.parent().ok_or_else(invalid)?)?;
    lock_settings(path, None).map_err(|_| io::Error::other("无法锁定接管记录，请检查其他窗口或目录权限"))
}

pub(super) struct Reservation {
    journal: PathBuf,
    lease: Option<(Backend, u16)>,
    _lock: SettingsLock,
}

impl Reservation {
    pub(super) fn claim(journal: PathBuf) -> io::Result<Self> {
        let lock = lock_journal(&journal)?;
        if journal.try_exists()? {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "请先恢复上次的系统代理设置"));
        }
        Ok(Self { journal, lease: None, _lock: lock })
    }

    pub(super) fn install(&mut self, runner: &impl CommandRunner, backend: Backend, port: u16,
                          confirmed: Option<&DesktopSnapshot>) -> io::Result<()> {
        acquire_checked(runner, backend, port, &self.journal, confirmed)?;
        self.lease = Some((backend, port));
        Ok(())
    }

    pub(super) fn pending(&self) -> bool {
        self.journal.try_exists().unwrap_or(true)
    }

    pub(super) fn restore(&mut self, runner: &impl CommandRunner) -> io::Result<Release> {
        let result = release_current(runner, &self.journal, self.lease)?;
        self.lease = None;
        Ok(result)
    }
}

fn acquire_checked(
    runner: &impl CommandRunner,
    backend: Backend,
    port: u16,
    journal: &Path,
    confirmed: Option<&DesktopSnapshot>,
) -> io::Result<()> {
    if !backend.is_supported() {
        return Err(unsupported());
    }
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "listener port is 0",
        ));
    }
    if journal.try_exists()? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "a system proxy lease is already recorded",
        ));
    }
    let before = backend.read(runner)?;
    if confirmed.is_some_and(|snapshot| snapshot.0 != before) {
        return Err(io::Error::other("等待增强模式退出期间桌面代理已更改，请重新确认"));
    }
    let mut state = Journal {
        backend,
        before,
        installed: backend.installed(port),
        active: false,
        restoring: false,
    };
    // Journal first: a crash after this point is recoverable on next start.
    state.store(journal)?;
    let result = (|| {
        backend.write(runner, &state.installed)?;
        if let Err(error) = backend.verify(runner, &state.installed) {
            // Every write was attempted. A silently ignored middle key leaves
            // a non-prefix mixture, unlike a crash partway through installation.
            state.restoring = true;
            state.store(journal)?;
            return Err(error);
        }
        state.active = true;
        state.store(journal)
    })();
    if result.is_err() {
        // Use the same ownership checks as crash recovery, including after a
        // successful command whose settings were not actually applied.
        let _ = release_current(runner, journal, None);
    }
    result
}

/// Recover an abandoned journal only. A live window restores via its reservation.
pub fn release(runner: &impl CommandRunner, journal: &Path) -> io::Result<Release> {
    if !journal.try_exists()? { return Ok(Release::Clean); }
    let _lock = lock_journal(journal)?;
    release_current(runner, journal, None)
}

fn release_current(
    runner: &impl CommandRunner,
    journal: &Path,
    lease: Option<(Backend, u16)>,
) -> io::Result<Release> {
    let Some(mut state) = Journal::load(journal)? else {
        let Some((backend, port)) = lease else { return Ok(Release::Clean); };
        if backend.still_redirects(&backend.read(runner)?, &backend.installed(port)) {
            return Err(io::Error::other("恢复记录丢失，桌面代理仍指向本地端口"));
        }
        return Ok(Release::Skipped);
    };
    if lease.is_some_and(|(backend, port)| backend != state.backend || backend.installed(port) != state.installed) {
        return Err(io::Error::other("系统代理恢复记录已更改，请检查桌面设置"));
    }
    let current = state.backend.read(runner)?;
    if state.restoring {
        if current.iter().enumerate().any(|(i, value)| {
            value != &state.before[i] && value != &state.installed[i]
        }) {
            return Err(io::Error::other("恢复期间桌面代理已更改，请检查系统设置"));
        }
    } else if state.active {
        if current != state.installed {
            // Changed by the user or another app during the lease: leave it.
            if state.backend.still_redirects(&current, &state.installed) {
                return Err(io::Error::other("桌面代理已更改，部分协议仍指向本地端口"));
            }
            fs::remove_file(journal)?;
            return Ok(Release::Skipped);
        }
    } else if !state.partially_installed(&current) {
        return Err(io::Error::other("启用期间桌面代理已更改，请检查系统设置"));
    }
    if current != state.before {
        if !state.restoring {
            state.restoring = true;
            state.store(journal)?;
        }
        state.backend.write(runner, &state.before)?;
        state.backend.verify(runner, &state.before)?;
    }
    fs::remove_file(journal)?;
    Ok(Release::Restored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::BTreeMap};

    /// In-memory gsettings / kreadconfig / kwriteconfig.
    #[derive(Default)]
    struct Fake {
        store: RefCell<BTreeMap<String, String>>,
        log: RefCell<Vec<String>>,
        fail_writes_after: RefCell<Option<usize>>,
        missing: Vec<&'static str>,
    }

    impl Fake {
        fn gnome() -> Self {
            let fake = Self::default();
            for (schema, key) in GNOME_KEYS {
                let value = match key {
                    "mode" => "'none'",
                    "port" => "0",
                    _ => "''",
                };
                fake.set(&format!("{schema}.{key}"), value);
            }
            fake
        }
        fn kde() -> Self {
            let fake = Self {
                missing: vec!["kreadconfig6", "kwriteconfig6"],
                ..Self::default()
            };
            fake.set("ProxyType", "0");
            fake
        }
        fn set(&self, key: &str, value: &str) {
            self.store.borrow_mut().insert(key.into(), value.into());
        }
        fn get(&self, key: &str) -> Option<String> {
            self.store.borrow().get(key).cloned()
        }
        fn writes(&self) -> usize {
            self.log
                .borrow()
                .iter()
                .filter(|l| l.starts_with("gsettings set") || l.starts_with("kwriteconfig"))
                .count()
        }
    }

    impl CommandRunner for Fake {
        fn run(&self, prog: &str, args: &[&str]) -> io::Result<String> {
            if self.missing.contains(&prog) {
                return Err(io::Error::new(io::ErrorKind::NotFound, prog.to_owned()));
            }
            let is_write =
                prog == "gsettings" && args[0] == "set" || prog.starts_with("kwriteconfig");
            if is_write {
                if let Some(limit) = *self.fail_writes_after.borrow() {
                    if self.writes() >= limit {
                        return Err(io::Error::other("write refused"));
                    }
                }
            }
            self.log
                .borrow_mut()
                .push(format!("{prog} {}", args.join(" ")));
            match (prog, args) {
                ("gsettings", ["get", schema, key]) => self
                    .get(&format!("{schema}.{key}"))
                    .ok_or_else(|| io::Error::other("no such key")),
                ("gsettings", ["set", schema, key, value]) => {
                    self.set(&format!("{schema}.{key}"), value);
                    Ok(String::new())
                }
                (p, [.., "--key", key, "--default", default]) if p.starts_with("kreadconfig") => {
                    Ok(self.get(key).unwrap_or_else(|| (*default).to_owned()))
                }
                (p, [.., "--key", key, "--delete"]) if p.starts_with("kwriteconfig") => {
                    self.store.borrow_mut().remove(*key);
                    Ok(String::new())
                }
                (p, [.., "--key", key, "--", value]) if p.starts_with("kwriteconfig") => {
                    self.set(key, value);
                    Ok(String::new())
                }
                (_, ["--help"]) | ("dbus-send", _) => Ok(String::new()),
                _ => Err(io::Error::other(format!("unexpected {prog} {args:?}"))),
            }
        }
    }

    fn journal() -> (PathBuf, impl Drop) {
        struct Dir(PathBuf);
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = env::temp_dir().join(format!(
            "cn-system-proxy-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        (dir.join("state/system-proxy.json"), Dir(dir))
    }

    // Most cases below exercise recovery after the installing process has exited.
    fn acquire(runner: &impl CommandRunner, backend: Backend, port: u16, path: &Path) -> io::Result<()> {
        Reservation::claim(path.to_owned())?.install(runner, backend, port, None)
    }

    #[test]
    fn live_window_excludes_recovery_and_other_takeovers_until_exit() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        let mut owner = Reservation::claim(path.clone()).unwrap();
        // Enhanced mode has no proxy journal but still reserves the handoff.
        assert!(Reservation::claim(path.clone()).is_err());
        owner.install(&fake, Backend::Gnome, 7890, None).unwrap();
        let installed = fs::read(&path).unwrap();
        let writes = fake.writes();
        assert!(release(&fake, &path).is_err());
        assert!(acquire(&fake, Backend::Gnome, 7891, &path).is_err());
        assert_eq!(fake.writes(), writes);
        assert_eq!(fs::read(&path).unwrap(), installed);
        assert!(Backend::Gnome.verify_listener(&fake, 7890).is_ok());
        drop(owner);
        assert_eq!(release(&fake, &path).unwrap(), Release::Restored);
        assert_eq!(fake.get("org.gnome.system.proxy.mode").as_deref(), Some("'none'"));
        let mut next = Reservation::claim(path.clone()).unwrap();
        next.install(&fake, Backend::Gnome, 7891, None).unwrap();
        assert_eq!(next.restore(&fake).unwrap(), Release::Restored);
        assert!(!path.exists());
        assert!(Reservation::claim(path).is_err());
    }

    #[test]
    fn detects_backends() {
        assert_eq!(
            Backend::probe(&Fake::gnome(), "ubuntu:GNOME"),
            Backend::Gnome
        );
        assert_eq!(Backend::probe(&Fake::kde(), "KDE"), Backend::Kde5);
        assert_eq!(Backend::probe(&Fake::default(), "KDE"), Backend::Kde6);
        assert_eq!(Backend::probe(&Fake::gnome(), "LXQt"), Backend::Unsupported);
    }

    #[test]
    fn gnome_acquire_writes_mode_last_and_release_restores() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        fake.set("org.gnome.system.proxy.mode", "'auto'");
        acquire(&fake, Backend::Gnome, 7890, &path).unwrap();
        assert_eq!(fake.get("org.gnome.system.proxy.mode").unwrap(), "'manual'");
        assert_eq!(
            fake.get("org.gnome.system.proxy.socks.port").unwrap(),
            "7890"
        );
        let last_set = fake
            .log
            .borrow()
            .iter()
            .rev()
            .find(|l| l.starts_with("gsettings set"))
            .cloned();
        assert_eq!(
            last_set.unwrap(),
            "gsettings set org.gnome.system.proxy mode 'manual'"
        );
        assert!(path.exists());

        assert_eq!(release(&fake, &path).unwrap(), Release::Restored);
        assert_eq!(fake.get("org.gnome.system.proxy.mode").unwrap(), "'auto'");
        assert_eq!(fake.get("org.gnome.system.proxy.socks.port").unwrap(), "0");
        assert!(!path.exists());
        assert_eq!(release(&fake, &path).unwrap(), Release::Clean);
    }

    #[test]
    fn kde_restores_absent_keys_by_deleting_them() {
        let (path, _guard) = journal();
        let fake = Fake::kde();
        acquire(&fake, Backend::Kde5, 7891, &path).unwrap();
        assert_eq!(fake.get("httpProxy").unwrap(), "http://127.0.0.1 7891");
        assert_eq!(fake.get("socksProxy").unwrap(), "socks://127.0.0.1 7891");
        assert_eq!(fake.get("ProxyType").unwrap(), "1");
        assert!(fake.log.borrow().iter().any(|l| l.starts_with("dbus-send")));

        assert_eq!(release(&fake, &path).unwrap(), Release::Restored);
        assert_eq!(fake.get("httpProxy"), None);
        assert_eq!(fake.get("ProxyType").unwrap(), "0");
    }

    #[test]
    fn user_change_during_lease_is_preserved() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        acquire(&fake, Backend::Gnome, 7890, &path).unwrap();
        fake.set("org.gnome.system.proxy.http.host", "'corp.proxy.example'");
        let writes = fake.writes();
        assert!(release(&fake, &path).is_err());
        assert!(path.exists());
        assert_eq!(fake.writes(), writes);
        assert_eq!(fake.get("org.gnome.system.proxy.https.port").as_deref(), Some("7890"));
        fake.set("org.gnome.system.proxy.https.host", "'corp.proxy.example'");
        fake.set("org.gnome.system.proxy.socks.port", "1080");
        assert_eq!(release(&fake, &path).unwrap(), Release::Skipped);
        assert_eq!(fake.writes(), writes);
        assert_eq!(
            fake.get("org.gnome.system.proxy.http.host").unwrap(),
            "'corp.proxy.example'"
        );
        assert_eq!(fake.get("org.gnome.system.proxy.mode").unwrap(), "'manual'");
        assert!(!path.exists());
    }

    #[test]
    fn lost_journal_is_not_a_release_while_any_protocol_targets_the_listener() {
        let (path, _guard) = journal();
        let fake = Fake::kde();
        let lease = Some((Backend::Kde5, 7891));
        acquire(&fake, Backend::Kde5, 7891, &path).unwrap();
        assert!(release_current(&fake, &path, Some((Backend::Kde5, 7892))).is_err());
        assert!(path.exists());
        fs::remove_file(&path).unwrap();
        let writes = fake.writes();
        fake.set("httpProxy", "http://corp.proxy.example 443");
        assert!(release_current(&fake, &path, lease).is_err());
        fake.set("ProxyType", "0");
        assert_eq!(release_current(&fake, &path, lease).unwrap(), Release::Skipped);
        assert_eq!(fake.writes(), writes);
    }

    #[test]
    fn delayed_handoff_never_installs_over_a_new_desktop_proxy() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        let confirmed = Backend::Gnome.snapshot(&fake).unwrap();
        fake.set("org.gnome.system.proxy.mode", "'auto'");
        assert!(acquire_checked(&fake, Backend::Gnome, 7890, &path, Some(&confirmed)).is_err());
        assert!(!path.exists());
        assert_eq!(fake.writes(), 0);
        assert_eq!(fake.get("org.gnome.system.proxy.mode").as_deref(), Some("'auto'"));
    }

    #[test]
    fn crash_journal_is_recovered_on_next_start() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        acquire(&fake, Backend::Gnome, 7890, &path).unwrap();
        // Process dies here. A new process only has the journal and a runner.
        let restarted = SystemLike(&fake);
        assert_eq!(release(&restarted, &path).unwrap(), Release::Restored);
        assert_eq!(fake.get("org.gnome.system.proxy.mode").unwrap(), "'none'");
    }

    struct SystemLike<'a>(&'a Fake);
    impl CommandRunner for SystemLike<'_> {
        fn run(&self, prog: &str, args: &[&str]) -> io::Result<String> {
            self.0.run(prog, args)
        }
    }

    #[test]
    fn existing_journal_blocks_a_second_lease() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        acquire(&fake, Backend::Gnome, 7890, &path).unwrap();
        let err = acquire(&fake, Backend::Gnome, 7891, &path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fake.get("org.gnome.system.proxy.http.port").unwrap(),
            "7890"
        );
    }

    #[test]
    fn failed_write_rolls_back_and_drops_journal() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        *fake.fail_writes_after.borrow_mut() = Some(3);
        assert!(acquire(&fake, Backend::Gnome, 7890, &path).is_err());
        // Rollback writes were refused too, so the journal stays for recovery.
        assert!(path.exists());
        *fake.fail_writes_after.borrow_mut() = None;
        // The first three keys still point at us: an interrupted install is ours to undo.
        assert_eq!(release(&fake, &path).unwrap(), Release::Restored);
        assert_eq!(fake.get("org.gnome.system.proxy.http.host").unwrap(), "''");
        assert_eq!(fake.get("org.gnome.system.proxy.http.port").unwrap(), "0");
        assert!(!path.exists());

        let fake = Fake::gnome();
        *fake.fail_writes_after.borrow_mut() = Some(3);
        let _ = fs::remove_file(&path);
        // Allow the rollback by lifting the limit once the first error fires.
        struct Once<'a>(&'a Fake, RefCell<bool>);
        impl CommandRunner for Once<'_> {
            fn run(&self, prog: &str, args: &[&str]) -> io::Result<String> {
                let r = self.0.run(prog, args);
                if r.is_err() && !*self.1.borrow() {
                    *self.1.borrow_mut() = true;
                    *self.0.fail_writes_after.borrow_mut() = None;
                }
                r
            }
        }
        let once = Once(&fake, RefCell::new(false));
        assert!(acquire(&once, Backend::Gnome, 7890, &path).is_err());
        assert!(!path.exists());
        assert_eq!(fake.get("org.gnome.system.proxy.http.host").unwrap(), "''");
    }

    #[test]
    fn successful_command_without_readback_neither_activates_nor_loses_recovery() {
        struct IgnoreHttpsPort<'a>(&'a Fake);
        impl CommandRunner for IgnoreHttpsPort<'_> {
            fn run(&self, prog: &str, args: &[&str]) -> io::Result<String> {
                if prog == "gsettings" && matches!(args, ["set", "org.gnome.system.proxy.https", "port", _]) {
                    return Ok(String::new());
                }
                self.0.run(prog, args)
            }
        }
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        let original = fake.store.borrow().clone();
        assert!(acquire(&IgnoreHttpsPort(&fake), Backend::Gnome, 7890, &path).is_err());
        assert_eq!(*fake.store.borrow(), original);
        assert!(!path.exists());

        acquire(&fake, Backend::Gnome, 7890, &path).unwrap();
        assert!(release(&IgnoreHttpsPort(&fake), &path).is_err());
        assert!(path.exists());
        assert_eq!(fake.get("org.gnome.system.proxy.https.port").as_deref(), Some("7890"));
        assert_eq!(release(&fake, &path).unwrap(), Release::Restored);
        assert_eq!(*fake.store.borrow(), original);
        assert!(!path.exists());
    }

    #[test]
    fn interrupted_kde_restore_never_overwrites_a_new_desktop_proxy() {
        let (path, _guard) = journal();
        let fake = Fake::kde();
        acquire(&fake, Backend::Kde5, 7891, &path).unwrap();
        *fake.fail_writes_after.borrow_mut() = Some(fake.writes() + 1);
        assert!(release(&fake, &path).is_err());
        *fake.fail_writes_after.borrow_mut() = None;
        fake.set("httpsProxy", "http://corp.proxy.example 443");
        assert!(Backend::Kde5.verify_listener(&fake, 7891).is_err());
        let before = fake.store.borrow().clone();
        assert!(release(&fake, &path).is_err());
        assert_eq!(*fake.store.borrow(), before);
        assert!(path.exists());
    }

    #[test]
    fn partial_install_mixed_with_user_change_keeps_journal() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        *fake.fail_writes_after.borrow_mut() = Some(3);
        assert!(acquire(&fake, Backend::Gnome, 7890, &path).is_err());
        *fake.fail_writes_after.borrow_mut() = None;
        // Someone edits a key we had not reached yet.
        fake.set("org.gnome.system.proxy.socks.host", "'socks.example'");
        assert!(release(&fake, &path).is_err());
        assert!(path.exists());
    }

    #[test]
    fn kde_literal_values_survive_a_round_trip() {
        let (path, _guard) = journal();
        let fake = Fake::kde();
        fake.set("httpProxy", "--delete");
        fake.set("socksProxy", "");
        let before = fake.store.borrow().clone();
        acquire(&fake, Backend::Kde5, 7890, &path).unwrap();
        assert_eq!(release(&fake, &path).unwrap(), Release::Restored);
        assert_eq!(*fake.store.borrow(), before);
    }

    #[test]
    fn version_one_journal_is_treated_as_active() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        acquire(&fake, Backend::Gnome, 7890, &path).unwrap();
        let mut doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        doc["version"] = json!(1);
        doc.as_object_mut().unwrap().remove("active");
        fs::write(&path, doc.to_string()).unwrap();
        assert_eq!(release(&fake, &path).unwrap(), Release::Restored);
    }

    #[test]
    fn unsupported_and_bad_input_are_rejected() {
        let (path, _guard) = journal();
        let fake = Fake::gnome();
        assert_eq!(
            acquire(&fake, Backend::Unsupported, 7890, &path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            acquire(&fake, Backend::Gnome, 0, &path).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{\"version\":2}").unwrap();
        assert_eq!(
            release(&fake, &path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
