use super::*;
use super::super::super::private_file::EXISTS;
use std::{fs, os::unix::fs::{symlink, PermissionsExt}};

const PROFILE: Document = Document::Profile { from: "clash", to: "clash" };
const CLASH: &str = "proxies: [{name: node, type: socks5, server: private.test, port: 1080, username: account, password: fixture}]\nproxy-groups: [{name: Example, type: select, proxies: [node]}]\nrules: ['MATCH,Example']\n";
const RULES: &str = r#"{"version":1,"artifact":{"kind":"rule-set","behavior":"classical","format":"text","rules":["DOMAIN,private.test"]}}"#;

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn reviewed_documents_render_real_artifacts_and_preserve_complete_profiles() {
    let dir = private_dir();
    let source = dir.path().join("confidential-input");
    let live = Arc::new(());
    let ticket = Arc::downgrade(&live);
    for (document, text, label) in [
        (Document::Template, RULES, "规则集"),
        (Document::Template, r#"{"version":1,"artifact":{"kind":"module","name":"Private","rules":["DOMAIN,private.test,REJECT"],"hosts":{"private.test":"192.0.2.53"}}}"#, "模块"),
        (Document::Template, r#"{"version":1,"artifact":{"kind":"subscription","selector":"Example","nodes":{"from":"uri-list","to":"clash","inputs":["socks5://account:fixture@private.test:1080#One"]},"rules":["DOMAIN,private.test,Example","MATCH,REJECT"]}}"#, "订阅配置"),
        (PROFILE, CLASH, "Clash"),
    ] {
        fs::write(&source, text).unwrap();
        let review = Arc::new(document.preview(&source).unwrap());
        assert!(review.summary.starts_with(label));
        let message = Message::Convert(Event::Finished(ticket.clone(), Reply(Ok(Outcome::Preview(review.clone())))));
        let exposed = format!("{message:?} {}", review.summary);
        for secret in ["private.test", "account", "fixture", "Example", "confidential-input", review.revision.as_str()] {
            assert!(!exposed.contains(secret));
        }
        let target = dir.path().join(label);
        let stage = document.prepare(&review, &source, target.clone(), &ticket).unwrap();
        assert!(!target.exists());
        stage.publish().unwrap();
        assert_eq!(target.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let output = fs::read_to_string(&target).unwrap();
        assert!(review.summary.ends_with(&format!("{} 字节", output.len())));
        match label {
            "规则集" => assert!(output == "DOMAIN,private.test\n"),
            "模块" => assert!(output.contains("[Host]") && output.contains("[Rule]") && output.contains("private.test")),
            "订阅配置" => {
                let parsed = cn_ir::clash::import_clash_yaml(&output).unwrap();
                assert!(parsed.groups[0].proxies == ["One"] && parsed.rules[0].target == "Example");
                assert!(review.summary.contains("节点 1  /  规则 2"));
            }
            _ => {
                assert!(review.summary.contains("策略组 1") && review.summary.contains("规则 1"));
                assert!(cn_ir::clash::import_clash_yaml(&output).unwrap() == cn_ir::clash::import_clash_yaml(CLASH).unwrap());
            }
        }
        assert!(fs::read_to_string(&source).unwrap() == text);
    }
}

#[test]
fn surge_and_sing_box_use_the_full_profile_codec_and_keep_routing() {
    let dir = private_dir();
    let source = dir.path().join("source");
    let live = Arc::new(());
    let ticket = Arc::downgrade(&live);
    let mut current = source;
    fs::write(&current, "[Rule]\nDOMAIN,private.test,REJECT\nFINAL,DIRECT\n").unwrap();
    for (from, to) in [("surge", "clash"), ("clash", "singbox"), ("singbox", "clash")] {
        let document = Document::Profile { from, to };
        let review = document.preview(&current).unwrap();
        assert!(review.summary.contains("规则 2"));
        let next = dir.path().join(format!("{from}-{to}"));
        document.prepare(&review, &current, next.clone(), &ticket).unwrap().publish().unwrap();
        current = next;
    }
    let output = fs::read_to_string(current).unwrap();
    let expected = cn_ir::clash::import_clash_yaml("rules: ['DOMAIN,private.test,REJECT', 'MATCH,DIRECT']\n").unwrap();
    assert!(cn_ir::clash::import_clash_yaml(&output).unwrap() == expected);
}

#[test]
fn unsupported_categories_are_localized_without_parser_text_or_credentials() {
    let dir = private_dir();
    let source = dir.path().join("source");
    for (document, text, category) in [
        (Document::Template, r#"{"version":2,"artifact":{"kind":"rule-set","behavior":"domain","format":"text","rules":["private.test"]}}"#, INVALID),
        (Document::Profile { from: "surge", to: "clash" }, "[General]\ndns-server = system\n[Rule]\nDOMAIN,private.test,REJECT\nFINAL,DIRECT\n", "来源选项"),
        (Document::Profile { from: "clash", to: "singbox" }, "mode: global\nrules: ['DOMAIN,private.test,REJECT', 'MATCH,DIRECT']\n", "目标格式编码"),
        (PROFILE, "rule-providers:\n  ads: {type: inline, behavior: domain, payload: ['private.test']}\nrules: ['RULE-SET,ads,REJECT', 'MATCH,DIRECT']\n", "提供者"),
    ] {
        fs::write(&source, text).unwrap();
        let reason = document.preview(&source).err().unwrap();
        assert!(reason.contains(category) && !reason.contains("private.test"));
    }
}

#[test]
fn changed_bytes_stale_revisions_and_racing_destinations_cannot_replace_files() {
    let dir = private_dir();
    let source = dir.path().join("source");
    let live = Arc::new(());
    let ticket = Arc::downgrade(&live);
    for (document, input) in [(Document::Template, RULES), (PROFILE, CLASH)] {
        fs::write(&source, input).unwrap();
        let target = dir.path().join("result");
        let mut review = document.preview(&source).unwrap();
        let prepare = |review: &Review| document.prepare(review, &source, target.clone(), &ticket);
        fs::write(&source, format!("{input}\n")).unwrap();
        assert!(matches!(prepare(&review), Err(reason) if reason == STALE));
        fs::write(&source, input).unwrap();
        review.revision.push('0');
        assert!(matches!(prepare(&review), Err(reason) if reason == STALE));
        review.revision.pop();
        assert!(!target.exists());
        let stage = prepare(&review).unwrap();
        fs::write(&target, "keep").unwrap();
        assert_eq!(stage.publish(), Err(EXISTS));
        assert!(fs::read(&target).unwrap() == b"keep");
        fs::remove_file(&target).unwrap();
        symlink(&source, &target).unwrap();
        assert_eq!(stage.publish(), Err(EXISTS));
        assert!(document.preview(&target).is_err());
        assert!(fs::read_to_string(&source).unwrap() == input);
        fs::remove_file(&target).unwrap();
    }
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(PROFILE.prepare(&PROFILE.preview(&source).unwrap(), &source, dir.path().join("result"), &ticket).is_err());
}

#[test]
fn cancelled_or_edited_forms_cannot_publish_late_results_or_reuse_a_picker() {
    let dir = private_dir();
    let source = dir.path().join("source");
    let target = dir.path().join("result");
    fs::write(&source, CLASH).unwrap();
    let review = Arc::new(PROFILE.preview(&source).unwrap());
    let form = || Form { document: Some(PROFILE), source_path: source.to_str().unwrap().into(),
        review: Some(review.clone()), ..Form::default() };
    for edit in [Event::Cancel, Event::From("surge"), Event::To("singbox"), Event::Source("changed".into()),
        Event::Destination("changed".into())] {
        let mut active = form();
        let _ = active.update(Event::Destination(target.to_str().unwrap().into()));
        let old = Arc::downgrade(&active.generation);
        let _ = active.update(Event::Destination(dir.path().join("another").to_str().unwrap().into()));
        let _ = active.update(Event::Confirm(old));
        assert!(!active.pending && active.review.is_some());
        let _ = active.update(Event::Destination(target.to_str().unwrap().into()));
        let confirm = Arc::downgrade(&active.generation);
        let _ = active.update(Event::Confirm(confirm));
        assert!(active.pending && active.review.is_none());
        let ticket = Arc::downgrade(&active.generation);
        let staged = PROFILE.prepare(&review, &source, target.clone(), &ticket).unwrap();
        let _ = active.update(edit);
        let _ = active.update(Event::Preview);
        let _ = active.update(Event::Finished(ticket, Reply(Ok(Outcome::Prepared(Arc::new(staged))))));
        assert!(active.pending && !target.exists());
    }
    let mut active = form();
    let _ = active.update(Event::Pick);
    let late = Arc::downgrade(&active.generation);
    let _ = active.update(Event::Cancel);
    let _ = active.update(Event::Preview);
    let _ = active.update(Event::Finished(late, Reply(Ok(Outcome::Selected("private".into(), Some(review.clone()))))));
    assert!(active.pending && active.review.is_none() && active.destination.is_empty());
    let closed = Arc::downgrade(&active.generation);
    drop(active);
    assert!(PROFILE.prepare(&review, &source, target.clone(), &closed).is_err());
    assert!(!target.exists());
}
