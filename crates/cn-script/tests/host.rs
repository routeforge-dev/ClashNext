use chrono::DateTime;
use cn_script::{run_hosted, CronJob, Error, Event, Host, Schedule, Store};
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
