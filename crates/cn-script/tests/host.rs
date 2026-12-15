use chrono::DateTime;
use cn_script::{run_hosted, CronJob, Error, Event, FileHost, Host, Schedule, Store};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Default)]
struct Fixture {
    stores: BTreeMap<String, Store>,
    notices: Vec<Value>,
    fail: bool,
}

impl Host for Fixture {
    fn load(&mut self, namespace: &str) -> Result<Store, Error> {
        Ok(self.stores.get(namespace).cloned().unwrap_or_default())
    }

    fn replace(&mut self, namespace: &str, store: &Store) -> Result<(), Error> {
        if self.fail {
            return Err(Error::Storage);
        }
        self.stores.insert(namespace.into(), store.clone());
        Ok(())
    }

    fn notify(&mut self, namespace: &str, notice: &Value) {
        assert_eq!(self.stores[namespace]["key"], "new");
        self.notices.push(notice.clone());
    }
}

const WRITE: &str = "$persistentStore.write('new','key'); $notification.post('ok'); $done()";
const READ: &str = "$done($persistentStore.read('key'))";

#[test]
fn file_host_reopens_isolated_namespaces() {
    let root = tempfile::tempdir().unwrap();
    let id = "../profile/script";
    let mut delivered = Vec::new();
    {
        let mut host = FileHost::new(root.path().into(), |name, notice| {
            assert_eq!(name, id);
            delivered.push(notice.clone());
        })
        .unwrap();
        run_hosted(&mut host, id, Event::Generic, WRITE, "{}", None).unwrap();
    }
    assert_eq!(delivered[0]["title"], "ok");
    let mut host = FileHost::new(root.path().into(), |_, _| {}).unwrap();
    assert!(host.load("profile/script").unwrap().is_empty());
    let mut store = host.load(id).unwrap();
    assert_eq!(store["key"], "new");
    store.insert("key".into(), "updated".into());
    host.replace(id, &store).unwrap();
    store.insert("key".into(), "x".repeat(131072));
    assert_eq!(host.replace(id, &store), Err(Error::Size));
    assert_eq!(host.load(id).unwrap()["key"], "updated");
    assert_eq!(root.path().read_dir().unwrap().count(), 1);
}

#[test]
fn malformed_storage_is_not_reset_by_an_invocation() {
    let root = tempfile::tempdir().unwrap();
    let mut host = FileHost::new(root.path().into(), |_, _| panic!()).unwrap();
    host.replace("a", &Store::new()).unwrap();
    let file = root.path().read_dir().unwrap().next().unwrap().unwrap();
    let path = file.path();
    std::fs::write(&path, "{").unwrap();
    let result = run_hosted(&mut host, "a", Event::Generic, WRITE, "{}", None);
    assert_eq!(result, Err(Error::Storage));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{");
    std::fs::write(&path, vec![0; 131073]).unwrap();
    assert_eq!(host.load("a"), Err(Error::Size));
    #[cfg(unix)]
    {
        let target = root.path().join("other");
        std::fs::rename(&path, &target).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
        assert_eq!(host.load("a"), Err(Error::Storage));
    }
}

#[test]
fn cron_claim_survives_restarts_and_failed_execution() {
    let root = tempfile::tempdir().unwrap();
    let tick = |id: &str, time: &str, source: &str| {
        let mut host = FileHost::new(root.path().into(), |_, _| {}).unwrap();
        let mut job = CronJob::new(id.into(), Schedule::parse("* * * * *").unwrap());
        let now = DateTime::parse_from_rfc3339(time).unwrap();
        job.tick(&mut host, now, source, "{}", None)
    };
    let first = "2026-12-15T12:00:00Z";
    let failed = tick("a", first, "throw Error()");
    assert_eq!(failed, Err(Error::Execution));
    assert_eq!(tick("a", first, WRITE), Ok(None));
    assert_eq!(tick("a", "2026-12-15T11:59:00Z", WRITE), Ok(None));
    assert!(tick("b", first, WRITE).unwrap().is_some());
    assert!(tick("a", "2026-12-15T12:01:00Z", WRITE).unwrap().is_some());
}

#[test]
fn malformed_cron_claim_does_not_replay_the_slot() {
    let root = tempfile::tempdir().unwrap();
    let mut host = FileHost::new(root.path().into(), |_, _| {}).unwrap();
    assert!(host.claim_minute("a", 10).unwrap());
    let path = root
        .path()
        .read_dir()
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().unwrap() == "minute")
        .unwrap();
    std::fs::write(&path, [1, 2]).unwrap();
    assert_eq!(host.claim_minute("a", 11), Err(Error::Storage));
    assert_eq!(std::fs::read(path).unwrap(), [1, 2]);
}

#[test]
fn local_cron_claims_each_absolute_minute_once() {
    let mut host = Fixture::default();
    let schedule = Schedule::parse("30 1 * * 0").unwrap();
    let mut job = CronJob::new("a".into(), schedule);
    let mut tick = |time: &str, source: &str| {
        let now = DateTime::parse_from_rfc3339(time).unwrap();
        job.tick(&mut host, now, source, "{}", None)
    };
    let first = "2026-11-01T01:30:00-04:00";
    let second = "2026-11-01T01:30:00-05:00";
    assert_eq!(tick("2026-11-01T01:29:59-04:00", WRITE), Ok(None));
    assert_eq!(tick(first, "throw Error()"), Err(Error::Execution));
    assert_eq!(tick("2026-11-01T01:30:59-04:00", WRITE), Ok(None));
    assert!(tick(second, WRITE).unwrap().is_some());
    assert_eq!(tick(first, WRITE), Ok(None));
    assert_eq!(tick(second, WRITE), Ok(None));
    assert_eq!(host.notices.len(), 1);
}

#[test]
fn scoped_commit_before_delivery() {
    let mut host = Fixture::default();
    let mut run = |id, src, data| run_hosted(&mut host, id, Event::Cron, src, data, None);
    assert_eq!(run("a", READ, r#"{"store":{}}"#), Err(Error::InvalidInput));
    run("a", WRITE, "{}").unwrap();
    assert_eq!(run("a", READ, "{}").unwrap(), "new");
    assert!(run("b", READ, "{}").unwrap().is_null());
    assert_eq!(host.notices.len(), 1);
    assert_eq!(host.notices[0]["title"], "ok");
}

#[test]
fn failed_invocations_do_not_publish() {
    let mut host = Fixture::default();
    let mut run = |src: &str| run_hosted(&mut host, "a", Event::Generic, src, "{}", None);
    assert_eq!(
        run(&format!("{WRITE}; throw Error()")),
        Err(Error::Execution)
    );
    assert!(host.stores.is_empty());
    host.fail = true;
    let result = run_hosted(&mut host, "a", Event::Cron, WRITE, "{}", None);
    assert_eq!(result, Err(Error::Storage));
    assert!(host.stores.is_empty());
    host.fail = false;
    let full = (0..1024).map(|i| (i.to_string(), String::new())).collect();
    host.stores.insert("a".into(), full);
    let result = run_hosted(&mut host, "a", Event::Cron, WRITE, "{}", None);
    assert_eq!(result, Err(Error::Size));
    assert!(!host.stores["a"].contains_key("key"));
    assert!(host.notices.is_empty());
}
