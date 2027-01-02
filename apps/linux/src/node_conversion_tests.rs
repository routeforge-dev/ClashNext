use super::*;
use super::super::private_file::EXISTS;
use std::{fs, os::unix::fs::{symlink, PermissionsExt}, path::Path};

const PRIVATE: &str = "http://guest:fixture-secret@edge.example:8080#Zulu";

fn source(dir: &Path, id: usize, text: &str) -> Arc<Source> {
    let path = dir.join(format!("input-{id}"));
    fs::write(&path, text).unwrap();
    Arc::new(load(id, path, LIMIT).unwrap())
}

fn review(form: &mut Form, target: &Path) -> Weak<()> {
    let candidate = preview(&form.options, &form.sources).unwrap();
    form.finish(Ok(Outcome::Preview(Arc::new(candidate))));
    let _ = form.update(Event::Destination(target.to_str().unwrap().into()));
    Arc::downgrade(&form.generation)
}

#[test]
fn private_preview_and_confirmed_snapshot_round_trip_through_both_targets() {
    let root = tempfile::tempdir().unwrap();
    let first = source(root.path(), 1, &format!("{PRIVATE}\r\nhttp://skip.example:8081#Outside\r\n"));
    let second = source(root.path(), 2, &format!("{PRIVATE}\nhttp://a.example:8082#Alpha\nhttp://b.example:8083#Avoid"));
    let options = Options { to: "singbox", filter: "^[AZ]".into(), exclude: "Avoid".into(),
        sort: true, deduplicate: true, ..Options::default() };
    let candidate = Arc::new(preview(&options, &[first.clone(), second]).unwrap());
    assert!(candidate.summary.starts_with("来源 2  /  节点 2  /  已过滤 2  /  去重 1  /  "));
    let active = Arc::new(());
    let ticket = Arc::downgrade(&active);
    let message = Message::Convert(Event::Finished(ticket.clone(), Reply(Ok(Outcome::Preview(candidate.clone())))));
    let debug = format!("{message:?}");
    for secret in ["guest", "fixture-secret", "edge.example", "Zulu", candidate.revision.as_str()] {
        assert!(!candidate.summary.contains(secret) && !debug.contains(secret));
    }
    let target = root.path().join("nodes.json");
    // Reopening this path on confirmation would silently change the selected nodes.
    fs::write(&first.path, "http://changed.example:8888#Altered").unwrap();
    let staged = Export::prepare(&candidate, target.clone(), &ticket).unwrap();
    assert!(!target.exists());
    staged.publish().unwrap();
    assert_eq!(target.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let bytes = fs::read(&target).unwrap();
    assert!(candidate.summary.ends_with(&format!("{} 字节", bytes.len())));
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    let nodes = json["outbounds"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert!(nodes[0]["tag"] == "Alpha" && nodes[1]["tag"] == "Zulu");
    assert!(nodes[1]["server"] == "edge.example" && nodes[1]["password"] == "fixture-secret");
    let back = preview(&Options { from: "singbox", ..Options::default() },
        &[Arc::new(load(3, target, LIMIT).unwrap())]).unwrap();
    let yaml = root.path().join("nodes.yaml");
    Export::prepare(&back, yaml.clone(), &ticket).unwrap().publish().unwrap();
    let clash: serde_yaml::Value = serde_yaml::from_slice(&fs::read(yaml).unwrap()).unwrap();
    assert!(clash["proxies"][1]["name"].as_str() == Some("Zulu"));
    assert!(clash["proxies"][1]["password"].as_str() == Some("fixture-secret"));
}

#[test]
fn base64_surge_and_clash_are_lists_and_diagnostics_hide_source_text() {
    let root = tempfile::tempdir().unwrap();
    for (from, text) in [
        ("uri-list", "aHR0cDovL2EuZXhhbXBsZTo4MDgwI0E="),
        ("surge-list", "A=http,a.example,8080"),
        ("clash", "proxies: [{name: A, type: http, server: a.example, port: 8080}]"),
    ] {
        let review = preview(&Options { from, ..Options::default() }, &[source(root.path(), 1, text)]).unwrap();
        assert!(review.summary.contains("节点 1"));
    }
    let mixed = [source(root.path(), 3, PRIVATE), source(root.path(), 4, "New=http,new.example,80")];
    let options = Options { from: "auto", ..Options::default() };
    assert!(preview(&options, &mixed).unwrap().summary.contains("节点 2"));
    assert!(preview(&Options::default(), &mixed).is_err());
    let sources = [source(root.path(), 1, PRIVATE),
        source(root.path(), 2, "\nhttp://guest:fixture-secret@broken.example/path#Private")];
    let error = preview(&Options::default(), &sources).err().unwrap();
    assert!(error.contains("第 2 份") && error.contains("第 2 行"));
    assert!(!error.contains("fixture-secret") && !error.contains("broken.example") && !error.contains("Private"));
    let malformed = Options { filter: "(fixture-secret".into(), ..Options::default() };
    let error = preview(&malformed, &sources).err().unwrap();
    assert!(error.contains("正则") && !error.contains("fixture-secret"));
    let bytes = root.path().join("invalid");
    fs::write(&bytes, [0xff]).unwrap();
    assert!(load(3, bytes, LIMIT).is_err());
    assert!(load(3, sources[0].path.clone(), PRIVATE.len() - 1).is_err());
}

#[test]
fn node_filters_linux_manual_qx_loon_strict_and_per_file_auto() {
    let root = tempfile::tempdir().unwrap();
    let qx = "shadowsocks=one.test:8443,method=aes-128-gcm,password=fixture-a,tag=HK01";
    let loon = "JP02=shadowsocks,two.test,443,chacha20-ietf-poly1305,\"fixture-b\"";
    let mut form = Form::default();
    for (from, line, other, name, password) in [
        ("qx", qx, loon, "HK01", "fixture-a"), ("loon", loon, qx, "JP02", "fixture-b"),
    ] {
        let _ = form.update(Event::From(from));
        let inputs = [source(root.path(), 1, line)];
        let candidate = preview(&form.options, &inputs).unwrap();
        assert!(candidate.summary.starts_with("来源 1  /  节点 1  /  已过滤 0  /  去重 0"));
        let target = root.path().join(format!("{from}.yaml"));
        Export::prepare(&candidate, target.clone(), &Arc::downgrade(&form.generation)).unwrap().publish().unwrap();
        let yaml: serde_yaml::Value = serde_yaml::from_slice(&fs::read(target).unwrap()).unwrap();
        assert!(yaml["proxies"][0]["name"].as_str() == Some(name));
        assert!(yaml["proxies"][0]["password"].as_str() == Some(password));
        // An explicit format cannot silently fall back to the other dialect.
        let bad = source(root.path(), 2, &format!("{line}\n\n{other}"));
        let error = preview(&form.options, &[bad]).err().unwrap();
        assert!(error.contains("第 1 份") && error.contains("第 3 行"));
        for private in [".test", "fixture-", "HK01", "JP02", candidate.revision.as_str()] {
            assert!(!candidate.summary.contains(private) && !error.contains(private));
        }
    }
    let _ = form.update(Event::From("auto"));
    let mixed = [source(root.path(), 1, qx), source(root.path(), 2, loon)];
    assert!(preview(&form.options, &mixed).unwrap().summary.starts_with("来源 2  /  节点 2"));
}

#[test]
fn edits_and_cancel_revoke_approval_and_ignore_late_worker_results() {
    let root = tempfile::tempdir().unwrap();
    let inputs = vec![source(root.path(), 1, PRIVATE), source(root.path(), 2, "http://a.example:8080#A")];
    let target = root.path().join("output.yaml");
    for edit in [Event::Source("another".into()), Event::From("clash"), Event::From("qx"), Event::From("loon"),
        Event::To("singbox"),
        Event::Filter("A".into()), Event::Exclude("Z".into()), Event::Sort(true), Event::Deduplicate(true),
        Event::Earlier(1), Event::Remove(0), Event::Clear, Event::Cancel] {
        let mut form = Form { sources: inputs.clone(), ..Form::default() };
        let old = review(&mut form, &target);
        let _ = form.update(edit);
        let _ = form.update(Event::Confirm(old));
        assert!(form.review.is_none() && !form.pending && form.destination.is_empty());
    }
    let mut form = Form { sources: inputs, ..Form::default() };
    let first = review(&mut form, &target);
    let _ = form.update(Event::Destination(root.path().join("other.yaml").to_str().unwrap().into()));
    let _ = form.update(Event::Confirm(first));
    assert!(!form.pending && form.review.is_some());
    let candidate = form.review.clone().unwrap();
    let _ = form.update(Event::Destination(target.to_str().unwrap().into()));
    let confirm = Arc::downgrade(&form.generation);
    let _ = form.update(Event::Confirm(confirm));
    assert!(form.pending && form.review.is_none());
    let ticket = Arc::downgrade(&form.generation);
    let staged = Export::prepare(&candidate, target.clone(), &ticket).unwrap();
    let _ = form.update(Event::Cancel);
    let _ = form.update(Event::Preview);
    let _ = form.update(Event::Finished(ticket, Reply(Ok(Outcome::Prepared(Arc::new(staged))))));
    assert!(form.pending && !target.exists());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
    let late = Arc::downgrade(&form.generation);
    drop(form);
    assert!(Export::prepare(&candidate, target.clone(), &late).is_err());
    assert!(!target.exists());
}

#[test]
fn changed_request_source_and_racing_destination_cannot_be_published() {
    let root = tempfile::tempdir().unwrap();
    let input = source(root.path(), 1, PRIVATE);
    let mut form = Form { sources: vec![input.clone()], ..Form::default() };
    let same = review(&mut form, &input.path);
    let _ = form.update(Event::Confirm(same));
    assert!(!form.pending && form.review.is_none() && form.note.contains("来源"));
    let target = root.path().join("output.yaml");
    let mut candidate = preview(&form.options, &form.sources).unwrap();
    let ticket = Arc::downgrade(&form.generation);
    candidate.raw.push(b' ');
    assert!(matches!(Export::prepare(&candidate, target.clone(), &ticket), Err(reason) if reason == STALE));
    candidate.raw.pop();
    let staged = Export::prepare(&candidate, target.clone(), &ticket).unwrap();
    fs::write(&target, "keep").unwrap();
    assert_eq!(staged.publish(), Err(EXISTS));
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    fs::remove_file(&target).unwrap();
    symlink(&input.path, &target).unwrap();
    assert_eq!(staged.publish(), Err(EXISTS));
    assert!(fs::read_to_string(&input.path).unwrap() == PRIVATE);
    assert!(load(2, target, LIMIT).is_err());
}
