//! Linux CI marker: linux_sync_review_. Exercise the real CNS1 and profile
//! engines with separate native stores and a local conditional ciphertext file.
use super::*;
use crate::{pins::Kind, profile};
use cn_sync::backend::LocalVaultStore;
use std::{fs, os::unix::fs::{symlink, MetadataExt}, path::Path};

const A: &[u8] = b"mixed-port: 8101\nrules: ['MATCH,REJECT']\n";
const B: &[u8] = b"mixed-port: 8102\nrules: ['MATCH,REJECT']\n";
const C: &[u8] = b"mixed-port: 8103\nrules: ['MATCH,REJECT']\n";
const PASS: &str = "test-only-vault-phrase";

struct Object(LocalVaultStore);

fn tag(sha: String) -> Etag { Etag::from_bytes(format!("\"{sha}\"").as_bytes()).unwrap() }

impl RemoteVault for Object {
    fn get(&self) -> Result<Option<(Vec<u8>, Etag)>, SyncError> {
        match self.0.get_vault() {
            Ok((data, sha)) => Ok(Some((data, tag(sha)))),
            Err(SyncError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }
    fn put(&self, bytes: &[u8], expected: Option<Etag>) -> Result<Etag, SyncError> {
        let value = expected.as_ref().map(|t| std::str::from_utf8(t.as_bytes()).unwrap()).unwrap_or("");
        self.0.put_vault(bytes, Some(value)).map(tag)
    }
}

fn fields(s3: bool) -> Fields {
    let mut f = Fields::default();
    f.provider = if s3 { Provider::S3 } else { Provider::WebDav };
    f.values = [if s3 { "https://store.example.org" } else { "https://dav.example.org/a/test.cns" },
        "test-only-account", "us-east-1", "cn-backups", "profile.cns", "test-only-id", "test-only-secret", PASS].map(str::to_owned);
    f
}

fn session(root: &Path, yaml: &[u8]) -> Session {
    let ir = profile::parse("clash", yaml).unwrap();
    let runtime = dns::local_runtime(&ir).unwrap();
    Session { source: ("clash", Arc::new(yaml.to_vec())), builtin: yaml == profile::DEFAULT,
        pins: Pins::load(Arc::new(Scope::session()), &ir).unwrap(), generation: runtime.policy_generation(), runtime,
        settings_path: root.join("dns-overrides.json"), settings: dns::Settings::default(), cancelled: Arc::default() }
}

fn transaction(root: &Path, bytes: &[u8], op: Operation) -> Transaction {
    Transaction::open(session(root, bytes), fields(false).target().unwrap(), op).unwrap()
}

fn push(tx: Transaction, object: &Object) -> Snapshot {
    let Outcome::StagedPush(candidate, stage) = tx.transfer(object, PASS.as_bytes()).unwrap() else { panic!("push refused") };
    let tx = &candidate.tx;
    assert!(tx.store.snapshot().unwrap() == tx.before);
    tx.store.publish(&tx.before, &candidate.next, &stage, || tx.session.check()).unwrap();
    tx.store.snapshot().unwrap()
}

fn review(result: Outcome) -> (Arc<Candidate>, Review) {
    let Outcome::Preview(candidate, review, diff) = result else { panic!("missing review") };
    assert!(diff.effective.starts_with("本机预览：规则 / 端口 ") && diff.current.rules.contains("规则："));
    assert!(diff.details.contains("CNRB") && diff.details.contains("SHA256") && !diff.details.contains(PASS));
    assert!(diff.details.contains(&format!("候选 SHA256 {:x}", Sha256::digest(&*review.source.1))));
    assert!(candidate.tx.store.snapshot().unwrap() == candidate.tx.before);
    (candidate, review)
}

fn adopt(candidate: &Candidate, review: &Review, remote: Option<&dyn RemoteVault>) -> Snapshot {
    let prepared = candidate.prepare(review, remote).unwrap();
    assert!(!prepared.replacement.runtime.snapshot_v2_typed(false).takeover.proxy_listening);
    assert!(!Arc::ptr_eq(&candidate.tx.session.runtime, &prepared.replacement.runtime));
    candidate.commit(review, &prepared).unwrap();
    candidate.tx.store.snapshot().unwrap()
}

#[tokio::test]
async fn linux_sync_review_two_devices_cancel_stale_ticket_undo_is_local_edit_and_conflict_is_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let (left, right) = (&dir.path().join("left"), &dir.path().join("right"));
    let remote = Object(LocalVaultStore::new(dir.path().join("vault.cns")));
    let uploaded = push(transaction(left, A, Operation::Push), &remote);
    let pull = || transaction(right, profile::DEFAULT, Operation::Pull).transfer(&remote, PASS.as_bytes()).unwrap();
    let Outcome::Preview(cancelled, first, report) = pull() else { panic!("missing initial review") };
    let old = Arc::new(());
    let mut form = Form::new(true);
    form.review = Some(Inspection { nonce: old.clone(), candidate: cancelled.clone(), report, expanded: true });
    form.cancel_review();
    assert!(form.reviewed(&old, &first).is_err());
    assert!(cancelled.tx.store.snapshot().unwrap() == Snapshot::default());
    let Outcome::Preview(candidate, current, report) = pull() else { panic!("missing replacement review") };
    let nonce = Arc::new(());
    form.review = Some(Inspection { nonce: nonce.clone(), candidate, report, expanded: false });
    assert!(form.reviewed(&old, &current).is_err());
    assert!(form.reviewed(&nonce, &first).is_err());
    let candidate = form.reviewed(&nonce, &current).unwrap();
    let accepted = adopt(&candidate, &current, Some(&remote));
    assert!(accepted.current == uploaded.current && accepted.baseline == uploaded.baseline);
    assert!(accepted.previous.as_ref().unwrap().as_slice() == profile::DEFAULT);
    push(transaction(left, B, Operation::Push), &remote);
    assert!(candidate.tx.store.snapshot().unwrap() == accepted);
    let (next, review_b) = review(transaction(right, A, Operation::Pull).transfer(&remote, PASS.as_bytes()).unwrap());
    let synced = adopt(&next, &review_b, Some(&remote));
    assert!(synced.current.as_ref().unwrap().as_slice() == B && synced.previous == accepted.current);
    let ciphertext = remote.0.get_vault().unwrap();
    let (undo, review_a) = review(transaction(right, B, Operation::Undo).offline().unwrap());
    let restored = adopt(&undo, &review_a, None);
    assert!(restored.baseline == synced.baseline && restored.current == accepted.current && restored.previous == synced.current);
    assert!(remote.0.get_vault().unwrap() == ciphertext);
    let inspect = || transaction(right, A, Operation::Inspect).transfer(&remote, PASS.as_bytes()).unwrap();
    assert!(matches!(inspect(), Outcome::Note(note) if note.contains("本地有更改")));
    push(transaction(left, C, Operation::Push), &remote);
    let winner = remote.0.get_vault().unwrap();
    for op in [Operation::Inspect, Operation::Push, Operation::Pull] {
        let result = transaction(right, A, op).transfer(&remote, PASS.as_bytes()).unwrap();
        assert!(matches!(result, Outcome::Note(CONFLICT)));
    }
    let (comparison, remote_c) = review(transaction(right, A, Operation::Compare).transfer(&remote, PASS.as_bytes()).unwrap());
    assert!(remote_c.source.1.as_slice() == C && comparison.prepare(&remote_c, None).is_err());
    assert!(comparison.tx.store.snapshot().unwrap() == restored && remote.0.get_vault().unwrap() == winner);
    assert!(transaction(right, A, Operation::Compare).transfer(&remote, b"wrong").is_err());
}

#[tokio::test]
async fn linux_sync_review_rechecks_source_session_settings_sidecar_and_staged_bytes_at_publication() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let object = Object(LocalVaultStore::new(root.join("store.cns")));
    let initial = push(transaction(root, A, Operation::Push), &object);
    object.0.push_plaintext(B, PASS.as_bytes(), None).unwrap();
    let source = root.join("selected.yaml");
    fs::write(&source, A).unwrap();
    let mut active = session(root, A);
    let ir = profile::parse("clash", A).unwrap();
    active.pins = Pins::load(Arc::new(Scope::open(Kind::File, Some(&source)).unwrap()), &ir).unwrap();
    let tx = Transaction::open(active.clone(), fields(false).target().unwrap(), Operation::Pull).unwrap();
    let (candidate, chosen) = review(tx.transfer(&object, PASS.as_bytes()).unwrap());
    let prepared = candidate.prepare(&chosen, Some(&object)).unwrap();
    let other = session(root, A);
    assert!(!active.matches(&other.source, &active.runtime, &active.pins, &active.settings));
    assert!(!active.matches(&active.source, &other.runtime, &active.pins, &active.settings));
    fs::write(&source, C).unwrap();
    assert!(candidate.commit(&chosen, &prepared).is_err());
    fs::write(&source, A).unwrap();
    fs::write(&active.settings_path, b"{}").unwrap();
    assert!(candidate.commit(&chosen, &prepared).is_err());
    fs::remove_file(&active.settings_path).unwrap();
    let slot = root.join("sync").join(&candidate.tx.target.id).join("active");
    let state = slot.join(store::STATE);
    fs::write(&state, b"external edit").unwrap();
    assert!(candidate.commit(&chosen, &prepared).is_err());
    assert!(fs::read(&state).unwrap() == b"external edit");
    fs::write(&state, initial.baseline.as_ref().unwrap().as_slice()).unwrap();
    fs::write(slot.join(PROFILE), C).unwrap();
    assert!(candidate.commit(&chosen, &prepared).is_err());
    assert!(fs::read(slot.join(PROFILE)).unwrap() == C);
    fs::write(slot.join(PROFILE), A).unwrap();
    fs::write(prepared.stage.as_ref().unwrap().path().join(PROFILE), C).unwrap();
    assert!(candidate.commit(&chosen, &prepared).is_err());
    assert!(candidate.tx.store.snapshot().unwrap() == initial && active.runtime.policy_generation() == active.generation);
    assert!(fs::read(&source).unwrap() == A);
    // A parsed but unsupported LAN candidate cannot displace a working runtime.
    object.0.push_plaintext(b"allow-lan: true\nrules: ['MATCH,REJECT']\n", PASS.as_bytes(), None).unwrap();
    let (bad, bad_review) = review(transaction(root, A, Operation::Pull).transfer(&object, PASS.as_bytes()).unwrap());
    assert!(bad.prepare(&bad_review, Some(&object)).is_err() && bad.tx.store.snapshot().unwrap() == initial);
    object.0.push_plaintext(b"mode: rule\n", PASS.as_bytes(), None).unwrap();
    assert!(transaction(root, A, Operation::Pull).transfer(&object, PASS.as_bytes()).is_err());
    assert!(bad.tx.store.snapshot().unwrap() == initial);
}

#[tokio::test]
async fn linux_sync_review_https_rechecks_etag_and_bytes_before_adoption_on_both_backends() {
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener, time::{timeout, Duration}};
    for s3 in [false, true] {
        let chain = cn_dns::test_pki::issue_localhost_chain("vault.test", [31; 32], [32; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let acceptor = tokio_rustls::TlsAcceptor::from(chain.server_config());
        let server = tokio::spawn(async move {
            let reviewed = cn_sync::encrypt(C, PASS.as_bytes()).unwrap();
            let replacement = cn_sync::encrypt(A, PASS.as_bytes()).unwrap();
            // Each confirmation follows a new review. Every request, including
            // retries, is a TLS GET; the user has not authorized a remote write.
            for (status, tag, bytes) in [
                (200, "v2", &reviewed), (200, "v1", &replacement), (404, "", &reviewed),
                (503, "", &reviewed), (401, "", &reviewed), (403, "", &reviewed), (200, "v1", &reviewed),
            ] {
                for (code, revision, data) in [(200, "v1", &reviewed), (status, tag, bytes)] {
                    let mut stream = acceptor.accept(listener.accept().await.unwrap().0).await.unwrap();
                    let mut header = Vec::new();
                    while !header.ends_with(b"\r\n\r\n") {
                        assert!(header.len() < 16 * 1024);
                        header.push(stream.read_u8().await.unwrap());
                    }
                    let request = std::str::from_utf8(&header).unwrap();
                    assert!(request.starts_with("GET /cn-backups/profile.cns HTTP/1.1\r\n"));
                    assert!(request.contains(if s3 { "Authorization: AWS4-HMAC-SHA256 " } else { "Authorization: Basic " }));
                    let mut reply = format!("HTTP/1.1 {code} Storage\r\nConnection: close\r\n");
                    if code == 200 { reply.push_str(&format!("ETag: \"{revision}\"\r\n")); }
                    let body = if code == 200 { data.as_slice() } else { &[] };
                    reply.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
                    stream.write_all(reply.as_bytes()).await.unwrap();
                    stream.write_all(body).await.unwrap();
                    let _ = stream.shutdown().await;
                }
            }
        });
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let mut form = fields(s3);
        form.path_style = s3;
        form.values[0] = if s3 { origin.clone() } else { format!("{origin}/cn-backups/profile.cns") };
        let saved = Object(LocalVaultStore::new(root.join("saved.cns")));
        let local = |data| Transaction::open(session(root, data), form.target().unwrap(), Operation::Push).unwrap();
        push(local(A), &saved);
        let before = push(local(B), &saved);
        assert!(before.previous.as_deref().unwrap().as_slice() == A);
        let active = session(root, B);
        worker(move || {
            let client: Box<dyn RemoteVault> = if s3 {
                Box::new(S3Client::with_roots(&origin, &form.values[2], &form.values[3], &form.values[4], true,
                    form.values[5].clone(), form.values[6].clone(), chain.root_store()).unwrap())
            } else {
                let auth = WebDavAuth::basic(&form.values[1], &form.values[6]).unwrap();
                Box::new(WebDavClient::with_roots(&form.values[0], Some(auth), chain.root_store()).unwrap())
            };
            let pull = || {
                let tx = Transaction::open(active.clone(), form.target().unwrap(), Operation::Pull).unwrap();
                review(tx.transfer(&*client, PASS.as_bytes()).unwrap())
            };
            for expected in [REMOTE_CHANGED, REMOTE_CHANGED, REMOTE_CHANGED, RECHECK_NETWORK, DENIED, DENIED] {
                let (candidate, chosen) = pull();
                assert!(chosen.source.1.as_slice() == C);
                let reason = candidate.prepare(&chosen, Some(&*client)).err().unwrap();
                assert_eq!(reason, expected);
                let mut screen = Form::new(false);
                screen.fields = form.clone();
                screen.failed(reason, Operation::Pull);
                if expected == DENIED {
                    assert!(screen.retry.is_none());
                    assert!([1, 5, 6, 7].iter().all(|i| screen.fields.values[*i].is_empty()));
                    assert_eq!(screen.fields.values[0], form.values[0]);
                } else if expected == RECHECK_NETWORK {
                    assert!(screen.retry == Some(Operation::Pull));
                    assert_eq!(screen.fields.values[7], PASS);
                }
                assert!(candidate.tx.store.snapshot().unwrap() == before);
                assert_eq!(active.runtime.policy_generation(), active.generation);
            }
            let (candidate, chosen) = pull();
            let accepted = adopt(&candidate, &chosen, Some(&*client));
            assert!(accepted.previous == before.current && accepted.baseline != before.baseline);
            assert!(accepted.current.as_deref().unwrap().as_slice() == C);
            Ok(())
        }).await.unwrap();
        timeout(Duration::from_secs(5), server).await.expect("missing confirmation GET").unwrap();
    }
}

#[test]
fn linux_sync_denial_revokes_only_the_matching_request_and_preserves_the_target() {
    for s3 in [false, true] {
        let mut screen = Form::new(false);
        screen.fields = fields(s3);
        let target = screen.fields.values[0].clone();
        let token = Arc::new(());
        screen.pending = Some((token.clone(), Operation::Push));
        screen.finish(&Arc::new(()), Err(DENIED));
        assert_eq!(screen.fields.values[7], PASS);
        screen.finish(&token, Err(failure(SyncError::Unauthorized)));
        assert_eq!(screen.note, DENIED);
        assert!(screen.pending.is_none() && screen.retry.is_none());
        assert_eq!(screen.fields.values[0], target);
        assert!([1, 5, 6, 7].iter().all(|i| screen.fields.values[*i].is_empty()));
        assert_ne!(failure(SyncError::Vault(cn_sync::VaultError)), DENIED);
    }
}

#[tokio::test]
async fn linux_sync_review_distinguishes_rule_replacement_reordering_and_local_mode() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let original = b"mode: global\nrules: ['DOMAIN,first.test,DIRECT','DOMAIN,second.test,REJECT','MATCH,REJECT']\n";
    let remote = Object(LocalVaultStore::new(root.join("object.cns")));
    for (first, second, label) in [("DOMAIN,private.test,DIRECT", "DOMAIN,second.test,REJECT", "内容有变"),
        ("DOMAIN,second.test,REJECT", "DOMAIN,first.test,DIRECT", "顺序有变")] {
        let changed = format!("mode: rule\nmixed-port: 9071\nrules: ['{first}','{second}','MATCH,REJECT']\n");
        remote.0.push_plaintext(changed.as_bytes(), PASS.as_bytes(), None).unwrap();
        let mut local = session(root, original);
        fs::write(&local.settings_path, br#"{"mode":"direct"}"#).unwrap();
        local.settings = dns::Settings::read(&local.settings_path).unwrap();
        let tx = Transaction::open(local, fields(false).target().unwrap(), Operation::Compare).unwrap();
        let Outcome::Preview(_, _, report) = tx.transfer(&remote, PASS.as_bytes()).unwrap() else { panic!("missing comparison") };
        assert_eq!(report.current.routing, "原文模式：全局 → 规则");
        assert!(report.current.settings.contains("混合端口：") && report.effective.contains("本机预览：直连 / 端口 9071"));
        assert!(report.effective.contains("\nDNS ") && report.effective.contains("\n节点 IPv6 "));
        assert_eq!(report.current.rules, format!("规则：3 → 3 条 / {label}"));
        assert!(!report.current.rules.contains(".test") && !report.destination.contains("test.cns"));
        assert!(report.details.contains("原文模式：全局 → 规则") && report.details.contains("原文对照：2 → 3 行 / 第 1 行起，范围 2 → 3 行"));
        assert!(!report.details.contains(".test") && !report.details.contains("test.cns") && !report.details.contains("dav.example.org"));
        fs::remove_file(root.join("dns-overrides.json")).unwrap();
    }
}

#[tokio::test]
async fn linux_sync_review_distinguishes_duplicate_replacements_from_moves_without_exposing_domains() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = root.join("private-name.cns");
    let name = path.to_str().unwrap();
    let a = "DOMAIN,first.test,DIRECT";
    let b = "DOMAIN,second.test,REJECT";
    let yaml = |rules: [&str; 3]| format!("rules: ['{}', 'MATCH,DIRECT']\n", rules.join("', '"));
    let before = yaml([a, a, b]);
    let local = session(root, before.as_bytes());
    let input = file::Backup::open(name, false).unwrap();
    for (rules, status) in [([a, b, b], "内容有变"), ([b, a, a], "顺序有变"), ([b, a, b], "内容与顺序有变")] {
        fs::write(&path, cn_sync::encrypt(yaml(rules).as_bytes(), PASS.as_bytes()).unwrap()).unwrap();
        let tx = Transaction::open(local.clone(), file::target(name).unwrap(), Operation::Pull).unwrap();
        let Outcome::Preview(pending, shown, report) = tx.transfer(&input, PASS.as_bytes()).unwrap() else { panic!("missing review") };
        assert_eq!(report.current.rules, format!("规则：4 → 4 条 / {status}"));
        assert!(shown.pins.scope.label.starts_with("加密文件 / ") && !shown.pins.scope.label.contains("private-name"));
        assert!(!report.destination.contains("private-name") && !report.current.rules.contains(".test"));
        assert!(!report.details.contains("private-name") && !report.details.contains(".test"));
        assert!(pending.tx.store.snapshot().unwrap() == Snapshot::default());
    }
    let remote = transaction(root, before.as_bytes(), Operation::Pull);
    assert!(remote.store.scope.label.starts_with("同步副本 / "));
}

#[test]
fn linux_sync_review_keeps_same_count_replacements_and_comment_only_edits_distinct() {
    let old = "proxies: [{name: private-node, type: socks5, server: 127.0.0.1, port: 1080}]\nproxy-groups: [{name: private-group, type: select, proxies: [private-node]}]\nrules: ['MATCH,REJECT']\n";
    let source = ("clash", Arc::new(old.as_bytes().to_vec()));
    let describe = |text: String| {
        let (_, diff) = compare_source(&source, "clash", text.into_bytes(), String::new()).unwrap();
        diff
    };
    let replacement = describe(old.replace("private-", "replacement-"));
    assert_eq!(replacement.inventory, "节点：新增 1 / 移除 1 / 修改 0\n策略组：新增 1 / 移除 1 / 修改 0");
    let comment = describe(format!("{old}# private comment\n"));
    assert_eq!(comment.range, "原文对照：3 → 4 行 / 第 4 行起，范围 0 → 1 行");
    assert!(comment.settings.contains("注释和换行") && !comment.to_string().contains("private"));
    assert!(comment.rules.ends_with("未变") && !comment.inventory.contains("新增 1"));
    assert_eq!(describe(old.into()).range, "原文对照：共 3 行，原文一致。");
}

#[tokio::test]
async fn linux_sync_review_source_ranges_distinguish_session_saved_copy_and_offline_undo() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let remote = Object(LocalVaultStore::new(root.join("vault.cns")));
    let first = push(transaction(root, A, Operation::Push), &remote);
    let edited = b"mixed-port: 8101\n# hidden-comment\nrules: ['MATCH,REJECT']\n";
    let second = push(transaction(root, edited, Operation::Push), &remote);
    let encrypted = remote.0.get_vault().unwrap();
    let Outcome::Preview(undo, review, report) = transaction(root, profile::DEFAULT, Operation::Undo).offline().unwrap()
        else { panic!("missing offline review") };
    assert_eq!(report.saved.as_ref().unwrap().range, "原文对照：3 → 2 行 / 第 2 行起，范围 1 → 0 行");
    assert_ne!(report.current.range, report.saved.as_ref().unwrap().range);
    assert!(report.details.contains("原文有变") && !report.details.contains("hidden-comment"));
    assert!(undo.tx.store.snapshot().unwrap() == second);
    let restored = adopt(&undo, &review, None);
    assert!(restored.current == first.current && restored.baseline == second.baseline);
    assert_eq!(remote.0.get_vault().unwrap(), encrypted);
}

#[test]
fn linux_sync_review_account_edits_require_new_secrets() {
    for (s3, index) in [(false, 1), (true, 5)] {
        let mut form = fields(s3);
        let original = form.values[index].clone();
        form.change(index, original.clone());
        assert_eq!(form.values[7], PASS);
        form.change(index, "another".into());
        assert_eq!(form.values[index], "another");
        assert!(form.values[6].is_empty() && form.values[7].is_empty());
        form.change(index, original);
        assert!(form.connect(Operation::Pull).is_err());
    }
}

#[test]
fn linux_preferences_identity_separates_accounts_without_exposing_them() {
    for s3 in [false, true] {
        let mut form = fields(s3);
        let (id, label) = preferences::object_id(&form).unwrap();
        assert!(!label.contains("test-only") && !label.contains(".cns"));
        form.change(if s3 { 5 } else { 1 }, "different".into());
        assert_ne!(preferences::object_id(&form).unwrap().0, id);
    }
}

#[tokio::test]
async fn linux_preferences_preserve_manual_pins_recheck_ciphertext_and_undo_offline() {
    use preferences::{Plan, Reply};
    use cn_ir::model::RoutingMode;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let vault = root.join("selected.cns");
    let settings = root.join("dns-overrides.json");
    let source = b"mode: rule\nproxy-groups: [{name: Main, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,Main']\n";
    let current = || {
        let mut s = session(root, source);
        s.settings = dns::Settings::read(&settings).unwrap();
        s.runtime.select_group("Main", "REJECT").unwrap();
        s.runtime.set_routing_mode(RoutingMode::Direct);
        s.generation = s.runtime.policy_generation();
        s
    };
    let mut form = Fields::default();
    form.provider = Provider::File;
    form.change(0, vault.to_str().unwrap().into());
    form.change(7, PASS.into());
    let keys = || vec!["mode".to_owned(), "dns.ipv6".to_owned()];
    assert!(Plan::review(current(), keys(), &form, Operation::Push, None).is_err());
    fs::write(&settings, br#"{"mode":"global","dns.ipv6":false,"mixed-port":9172}"#).unwrap();
    let upload = Plan::review(current(), keys(), &form, Operation::Push, None).unwrap();
    assert!(!vault.exists());
    assert!(matches!(upload.prepare(&form), Ok(Reply::Uploaded)));
    assert!(upload.prepare(&form).is_err());
    let original = br#"{"mode":"rule","mixed-port":8213,"allow-lan":false}"#;
    fs::write(&settings, original).unwrap();
    let bytes = fs::read(&vault).unwrap();
    let pull = || Plan::review(current(), vec!["dns.ipv6".into()], &form, Operation::Pull, None).unwrap();
    let stale = pull();
    let clear = cn_sync::decrypt(&bytes, PASS.as_bytes()).unwrap();
    fs::write(&vault, cn_sync::encrypt(&clear, PASS.as_bytes()).unwrap()).unwrap();
    assert!(stale.prepare(&form).is_err());
    assert_eq!(fs::read(&settings).unwrap(), original);
    let late = current();
    let cancelled = late.cancelled.clone();
    let review = Plan::review(late, keys(), &form, Operation::Pull, None).unwrap();
    let Reply::Prepared(stage) = review.prepare(&form).unwrap() else { panic!() };
    cancelled.store(true, Ordering::Release);
    assert!(review.commit(&stage).is_err());
    assert_eq!(fs::read(&settings).unwrap(), original);
    let race = pull();
    let Reply::Prepared(stage) = race.prepare(&form).unwrap() else { panic!() };
    fs::write(&settings, b"{}").unwrap();
    assert!(race.commit(&stage).is_err());
    assert_eq!(fs::read(&settings).unwrap(), b"{}");
    fs::write(&settings, original).unwrap();
    let adopting = pull();
    let Reply::Prepared(stage) = adopting.prepare(&form).unwrap() else { panic!() };
    let (adopted, history) = adopting.commit(&stage).unwrap();
    assert!(adopting.commit(&stage).is_err());
    assert_eq!(adopted.runtime.manual_selections()["Main"], "REJECT");
    assert_eq!(adopted.runtime.routing_mode(), RoutingMode::Direct);
    assert!(!adopted.runtime.snapshot_v2_typed(false).takeover.proxy_listening);
    assert_eq!(adopted.config.port, 8213);
    assert_eq!(adopted.settings.mode, Some(RoutingMode::Rule));
    assert_eq!(adopted.settings.local("dns.ipv6").and_then(serde_json::Value::as_bool), Some(false));
    let saved = fs::read(&settings).unwrap();
    let history = history.unwrap();
    fs::remove_file(vault).unwrap();
    fs::write(&settings, b"{}").unwrap();
    assert!(Plan::review(current(), vec![], &Fields::default(), Operation::Undo, Some(&history)).is_err());
    fs::write(&settings, saved).unwrap();
    let undo = Plan::review(current(), vec![], &Fields::default(), Operation::Undo, Some(&history)).unwrap();
    let Reply::Prepared(stage) = undo.prepare(&Fields::default()).unwrap() else { panic!() };
    let (restored, consumed) = undo.commit(&stage).unwrap();
    assert!(consumed.is_none());
    assert!(restored.settings.local("dns.ipv6").is_none());
    assert_eq!(restored.config.port, 8213);
    assert_eq!(restored.runtime.manual_selections()["Main"], "REJECT");
    assert_eq!(restored.runtime.routing_mode(), RoutingMode::Direct);
    assert!(!root.join("sync").exists());
}

#[tokio::test]
async fn linux_preferences_require_a_fresh_review_after_replacing_the_storage_directory() {
    use preferences::{Plan, Reply};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let media = root.join("media");
    let first = root.join("first");
    let second = root.join("second");
    fs::create_dir(&media).unwrap();
    let path = media.join("prefs.cns");
    let mut form = Fields::default();
    form.provider = Provider::File;
    form.change(0, path.to_str().unwrap().into());
    form.change(7, PASS.into());
    let settings = root.join("dns-overrides.json");
    let review = |op| {
        let mut local = session(root, B);
        local.settings = dns::Settings::read(&settings).unwrap();
        Plan::review(local, vec!["mode".into()], &form, op, None).unwrap()
    };
    fs::write(&settings, br#"{"mode":"global"}"#).unwrap();
    let push = review(Operation::Push);
    let old_output = form.connect(Operation::Push).unwrap().vault;
    fs::rename(&media, &first).unwrap();
    fs::create_dir(&media).unwrap();
    assert!(push.prepare(&form).is_err());
    let bytes = cn_sync::encrypt(A, PASS.as_bytes()).unwrap();
    assert!(old_output.put(&bytes, None).is_err());
    assert!(!path.exists() && !first.join("prefs.cns").exists());
    assert!(matches!(review(Operation::Push).prepare(&form), Ok(Reply::Uploaded)));

    let original = br#"{"mode":"rule","mixed-port":7201}"#;
    fs::write(&settings, original).unwrap();
    let pull = review(Operation::Pull);
    let old_input = form.connect(Operation::Pull).unwrap().vault;
    fs::rename(&media, &second).unwrap();
    fs::create_dir(&media).unwrap();
    fs::copy(second.join("prefs.cns"), &path).unwrap();
    assert!(old_input.get().is_err());
    assert!(pull.prepare(&form).is_err());
    assert_eq!(fs::read(&settings).unwrap(), original);
    let fresh = review(Operation::Pull);
    let Reply::Prepared(stage) = fresh.prepare(&form).unwrap() else { panic!("missing import") };
    let (adopted, _) = fresh.commit(&stage).unwrap();
    assert_eq!(adopted.settings.mode, Some(cn_ir::model::RoutingMode::Global));
    assert_eq!(adopted.config.port, 7201);
}

#[tokio::test]
async fn linux_preferences_bind_the_settings_folder_even_with_identical_files() {
    use preferences::{Plan, Reply};
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("client");
    let path = home.join("dns-overrides.json");
    let vault = dir.path().join("outside.cns");
    let mut form = Fields::default();
    form.provider = Provider::File;
    form.change(0, vault.to_str().unwrap().into());
    form.change(7, PASS.into());
    let current = || {
        let mut s = session(&home, B);
        s.settings = dns::Settings::read(&path).unwrap();
        s
    };
    let review = |op| Plan::review(current(), vec!["mode".into()], &form, op, None).unwrap();
    let replace_home = |name: &str| {
        let old = dir.path().join(name);
        fs::rename(&home, &old).unwrap();
        fs::create_dir(&home).unwrap();
        for file in fs::read_dir(&old).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), home.join(file.file_name())).unwrap();
        }
        old
    };
    fs::create_dir(&home).unwrap();
    fs::write(&path, br#"{"mode":"global"}"#).unwrap();
    let export = review(Operation::Push);
    replace_home("old-export");
    assert!(export.prepare(&form).is_err());
    assert!(!vault.exists());
    assert!(matches!(review(Operation::Push).prepare(&form), Ok(Reply::Uploaded)));
    fs::rename(&home, dir.path().join("sender")).unwrap();
    let first = review(Operation::Pull);
    assert!(!home.exists());
    fs::create_dir(&home).unwrap();
    assert!(first.prepare(&form).is_err());
    assert!(!path.exists());
    let original = br#"{"mode":"rule","mixed-port":7201}"#;
    fs::write(&path, original).unwrap();
    let stale = review(Operation::Pull);
    replace_home("old-receiver");
    assert!(stale.prepare(&form).is_err());
    let staged = review(Operation::Pull);
    let Reply::Prepared(stage) = staged.prepare(&form).unwrap() else { panic!() };
    let previous = replace_home("before-publish");
    assert!(staged.commit(&stage).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read(previous.join("dns-overrides.json")).unwrap(), original);
    assert_eq!(fs::read_dir(&previous).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&home).unwrap().count(), 2);
    fs::rename(&home, dir.path().join("copied")).unwrap();
    let fresh = review(Operation::Pull);
    let Reply::Prepared(stage) = fresh.prepare(&form).unwrap() else { panic!() };
    let (saved, undo) = fresh.commit(&stage).unwrap();
    assert_eq!(saved.settings.mode, Some(cn_ir::model::RoutingMode::Global));
    fs::remove_file(vault).unwrap();
    let prior = replace_home("imported");
    assert!(Plan::review(current(), vec![], &Fields::default(), Operation::Undo, undo.as_deref()).is_err());
    assert_eq!(fs::read(&path).unwrap(), fs::read(prior.join("dns-overrides.json")).unwrap());
    fs::rename(&home, dir.path().join("other")).unwrap();
    fs::rename(prior, &home).unwrap();
    let restored = Plan::review(current(), vec![], &Fields::default(), Operation::Undo, undo.as_deref()).unwrap();
    let Reply::Prepared(stage) = restored.prepare(&Fields::default()).unwrap() else { panic!() };
    let (local, history) = restored.commit(&stage).unwrap();
    assert!(local.settings.mode.is_none() && history.is_none());
}

#[tokio::test]
async fn linux_preferences_desktop_files_reject_swaps_and_undo_only_aaaa_without_media() {
    use preferences::{Plan, Reply};
    let mut fixture: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/client-contract/backup/preferences.json")).unwrap();
    let windows: Vec<u8> = serde_json::from_value(fixture["samples"]["Windows"]["vault"].take()).unwrap();
    let linux: Vec<u8> = serde_json::from_value(fixture["samples"]["Linux"]["vault"].take()).unwrap();
    for (host, bytes, peer) in [("Windows", &windows, &linux), ("Linux", &linux, &windows)] {
        let sample = &fixture["samples"][host];
        let aaaa = sample["selected"]["dns.ipv6"].as_bool().unwrap();
        assert_eq!(sample["selected"]["ipv6"], !aaaa);
        assert_eq!(sample["vault_sha256"], cn_sync::backend::verify_vault_envelope(bytes).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let baseline = push(transaction(root, B, Operation::Push), &Object(LocalVaultStore::new(root.join("remote.cns"))));
        let file = root.join("desktop.cns");
        let settings = root.join("dns-overrides.json");
        let original = serde_json::json!({"mode":"direct", "mixed-port": 8234, "ipv6": aaaa});
        fs::write(&settings, original.to_string()).unwrap();
        let current = || {
            let mut s = session(root, B);
            s.settings = dns::Settings::read(&settings).unwrap();
            s
        };
        let check_baseline = || {
            let inspector = Transaction::open(current(), fields(false).target().unwrap(), Operation::Inspect).unwrap();
            assert!(inspector.before == baseline);
        };
        let mut form = Fields::default();
        form.provider = Provider::File;
        form.change(0, file.to_str().unwrap().into());
        form.change(7, fixture["test_password"].as_str().unwrap().into());
        let review = || Plan::review(current(), vec!["dns.ipv6".into()], &form, Operation::Pull, None).unwrap();
        fs::write(&file, bytes).unwrap();
        let stale = review();
        fs::write(&file, peer).unwrap();
        assert!(stale.prepare(&form).is_err());
        assert_eq!(fs::read_to_string(&settings).unwrap(), original.to_string());
        check_baseline();
        fs::write(&file, bytes).unwrap();
        let fresh = review();
        let Reply::Prepared(stage) = fresh.prepare(&form).unwrap() else { panic!() };
        let (applied, history) = fresh.commit(&stage).unwrap();
        let mut expected = original.clone();
        expected["dns.ipv6"] = aaaa.into();
        let read = || serde_json::from_slice::<serde_json::Value>(&fs::read(&settings).unwrap()).unwrap();
        assert_eq!(read(), expected);
        assert_eq!(applied.config.port, 8234);
        assert_eq!(&fs::read(&file).unwrap(), bytes);
        check_baseline();
        let history = history.unwrap();
        fs::remove_file(&file).unwrap();
        let outgoing = Plan::review(current(), vec!["mode".into(), "dns.ipv6".into()], &form, Operation::Push, None).unwrap();
        assert!(matches!(outgoing.prepare(&form), Ok(Reply::Uploaded)));
        let raw = fs::read(&file).unwrap();
        let digest = cn_sync::backend::verify_vault_envelope(&raw).unwrap();
        assert_ne!(digest, sample["vault_sha256"].as_str().unwrap());
        assert_eq!(read(), expected);
        if let Some(directory) = std::env::var_os("CN_PREFERENCE_RETURNS") {
            let target = Path::new(&directory).join(format!("return-{host}-{digest}.cns"));
            fs::write(target, raw).unwrap();
        }
        fs::remove_file(file).unwrap();
        let undo = Plan::review(current(), vec![], &Fields::default(), Operation::Undo, Some(&history)).unwrap();
        let Reply::Prepared(stage) = undo.prepare(&Fields::default()).unwrap() else { panic!() };
        let (restored, consumed) = undo.commit(&stage).unwrap();
        assert!(consumed.is_none());
        assert_eq!(read(), original);
        assert!(restored.settings.local("dns.ipv6").is_none());
        check_baseline();
    }
}

#[tokio::test]
async fn linux_preferences_https_rechecks_writes_and_undo_never_contacts_storage() {
    use cn_client::runtime_config::portable::Preferences;
    use cn_ir::model::RoutingMode;
    use preferences::{Plan, Reply, UNCONFIRMED, WRITTEN_STALE};
    use tokio::{io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader}, net::TcpListener, time::{timeout, Duration}};
    for s3 in [false, true] {
        let chain = cn_dns::test_pki::issue_localhost_chain("prefs.test", [51; 32], [52; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let mut form = fields(s3);
        form.path_style = s3;
        form.roots = Some(chain.root_store());
        form.values[0] = if s3 { origin } else { format!("{origin}/cn-backups/prefs.cns") };
        form.values[4] = "prefs.cns".into();
        let left = tempfile::tempdir().unwrap();
        let settings = left.path().join("dns-overrides.json");
        const NEWER: &[u8] = br#"{"mode":"direct","ipv6":false,"mixed-port":7999}"#;
        let acceptor = tokio_rustls::TlsAcceptor::from(chain.server_config());
        let server = tokio::spawn(async move {
            let mut requests = vec![("GET", 404, 0), ("GET", 404, 0)];
            if !s3 { requests.push(("PROPFIND", 207, 0)); }
            requests.extend([
                ("PUT", 201, 1), ("GET", 403, 1), ("GET", 200, 1), // accepted, read denied, fresh preview
                ("GET", 200, 1), ("GET", 200, 1), ("PUT", 200, 2), ("GET", 200, 3), // different tag
                ("GET", 200, 3), ("GET", 200, 3), ("PUT", 200, 4), ("reseal", 200, 4), // different bytes
                ("GET", 200, 4), ("GET", 200, 4), ("PUT", 200, 5), ("GET", 200, 5), // verified
                ("GET", 200, 5), ("GET", 200, 5), // second window imports only the mode
                ("GET", 200, 5), ("GET", 200, 5), ("PUT", 200, 6), ("local-edit", 200, 6),
            ]);
            let mut stored = Vec::new();
            for (step, status, version) in requests {
                let method = match step {
                    "reseal" => {
                        let clear = cn_sync::decrypt(&stored, PASS.as_bytes()).unwrap();
                        stored = cn_sync::encrypt(&clear, PASS.as_bytes()).unwrap();
                        "GET"
                    }
                    "local-edit" => "GET",
                    method => method,
                };
                let tls = acceptor.accept(listener.accept().await.unwrap().0).await.unwrap();
                let mut stream = BufReader::new(tls);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert!(head.len() < 16384 && stream.read_line(&mut head).await.unwrap() > 0);
                }
                let path = if method == "PROPFIND" { "/cn-backups/" } else { "/cn-backups/prefs.cns" };
                assert!(head.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
                if step == "local-edit" { fs::write(&settings, NEWER).unwrap(); }
                assert!(head.contains(if s3 { "Authorization: AWS4-HMAC-SHA256 " } else { "Authorization: Basic " }));
                if method == "PUT" {
                    let condition = if version == 1 { "If-None-Match: *".to_owned() }
                        else { format!("If-Match: \"v{}\"", version - 1) };
                    assert!(head.lines().any(|line| line == condition));
                    let n: usize = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
                    assert!((62..=512).contains(&n));
                    stored.resize(n, 0);
                    stream.read_exact(&mut stored).await.unwrap();
                    let clear = cn_sync::decrypt(&stored, PASS.as_bytes()).unwrap();
                    let mode = if matches!(version, 1 | 4 | 6) { "rule" } else { "global" };
                    assert_eq!(Preferences::decode(&clear).unwrap().values(), &serde_json::json!({"mode":mode, "ipv6":false}));
                }
                let body = if method == "GET" && status == 200 { stored.as_slice() } else { &[] };
                let mut response = format!("HTTP/1.1 {status} Storage\r\nConnection: close\r\nETag: \"v{version}\"\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
                response.extend_from_slice(body);
                stream.write_all(&response).await.unwrap();
                let _ = stream.shutdown().await;
            }
        });
        let right = tempfile::tempdir().unwrap();
        let sender = session(left.path(), A);
        let receiver = session(right.path(), B);
        worker(move || {
            let push = |mode: &str| {
                let mut current = sender.clone();
                fs::write(&current.settings_path, serde_json::json!({"mode":mode,"ipv6":false,"mixed-port":7911}).to_string()).unwrap();
                current.settings = dns::Settings::read(&current.settings_path).unwrap();
                Plan::review(current, vec!["mode".into(), "ipv6".into()], &form, Operation::Push, None)
            };
            assert_eq!(push("rule").unwrap().prepare(&form).err(), Some(DENIED));
            assert!(push("rule").err().unwrap().contains("一致"));
            for mode in ["global", "rule"] {
                assert_eq!(push(mode).unwrap().prepare(&form).err(), Some(UNCONFIRMED));
            }
            let upload = push("global").unwrap();
            let mut switched = form.clone();
            switched.values[if s3 { 5 } else { 1 }] = "another".into();
            assert!(upload.prepare(&switched).is_err());
            assert!(matches!(upload.prepare(&form), Ok(Reply::Uploaded)));
            let mut local = receiver;
            fs::write(&local.settings_path, br#"{"mode":"rule","ipv6":true,"mixed-port":7201}"#).unwrap();
            local.settings = dns::Settings::read(&local.settings_path).unwrap();
            let reviewed = Plan::review(local.clone(), vec!["mode".into()], &form, Operation::Pull, None).unwrap();
            let Reply::Prepared(stage) = reviewed.prepare(&form).unwrap() else { panic!("no local candidate") };
            let (adopted, undo) = reviewed.commit(&stage).unwrap();
            assert_eq!(adopted.settings.mode, Some(RoutingMode::Global));
            assert_eq!(adopted.settings.local("ipv6"), Some(&serde_json::Value::Bool(true)));
            assert_eq!(adopted.config.port, 7201);
            let undo = undo.unwrap();
            local.settings = dns::Settings::read(&local.settings_path).unwrap();
            local.runtime = adopted.runtime;
            local.generation = local.runtime.policy_generation();
            let rollback = Plan::review(local, vec![], &Fields::default(), Operation::Undo, Some(&undo)).unwrap();
            let Reply::Prepared(stage) = rollback.prepare(&Fields::default()).unwrap() else { panic!("no undo") };
            let (restored, consumed) = rollback.commit(&stage).unwrap();
            assert!(consumed.is_none());
            assert_eq!(restored.settings.mode, Some(RoutingMode::Rule));
            assert_eq!(restored.config.port, 7201);
            assert_eq!(push("rule").unwrap().prepare(&form).err(), Some(WRITTEN_STALE));
            assert_eq!(fs::read(&sender.settings_path).unwrap(), NEWER);
            Ok(())
        }).await.unwrap();
        timeout(Duration::from_secs(5), server).await.expect("missing preference request").unwrap();
        assert!(!left.path().join("sync").exists() && !right.path().join("sync").exists());
    }
}

#[tokio::test]
async fn linux_sync_file_creation_restore_recheck_and_detached_undo() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let media = root.join("user storage");
    fs::create_dir(&media).unwrap();
    let path = media.join("profile.cns");
    let mut form = Fields::default();
    form.provider = Provider::File;
    form.change(0, path.to_str().unwrap().to_owned());
    form.change(7, PASS.into());
    let tx = |profile, op| Transaction::open(session(root, profile), form.target().unwrap(), op).unwrap();
    let export = form.connect(Operation::Push).unwrap().vault;
    let restore = form.connect(Operation::Pull).unwrap().vault;
    let initial = tx(A, Operation::Push);
    let store = initial.store.clone();
    assert!(matches!(initial.transfer(&*export, PASS.as_bytes()), Ok(Outcome::Note(file::SAVED))));
    assert!(store.snapshot().unwrap() == Snapshot::default());
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    let encoded = fs::read(&path).unwrap();
    assert!(encoded.starts_with(b"CNS1") && cn_sync::decrypt(&encoded, PASS.as_bytes()).unwrap() == A);
    assert!(matches!(tx(B, Operation::Push).transfer(&*export, PASS.as_bytes()), Err(file::EXISTS)));
    assert!(matches!(export.put(&encoded, None), Err(SyncError::Conflict)));
    assert_eq!(fs::read_dir(&media).unwrap().count(), 1);
    assert!(tx(B, Operation::Pull).transfer(&*restore, b"wrong").is_err());
    let pull = || review(tx(B, Operation::Pull).transfer(&*restore, PASS.as_bytes()).unwrap());
    let (old, shown) = pull();
    fs::write(&path, cn_sync::encrypt(C, PASS.as_bytes()).unwrap()).unwrap();
    assert!(matches!(old.prepare(&shown, Some(&*restore)), Err(file::CHANGED)));
    assert!(store.snapshot().unwrap() == Snapshot::default());
    let (new, reviewed) = pull();
    let adopted = adopt(&new, &reviewed, Some(&*restore));
    assert!(adopted.current.as_deref().unwrap().as_slice() == C && adopted.previous.as_deref().unwrap().as_slice() == B);
    let checkpoint = std::str::from_utf8(adopted.baseline.as_ref().unwrap()).unwrap();
    assert!(!checkpoint.contains(PASS) && !checkpoint.contains("user storage"));
    fs::rename(&media, root.join("unmounted")).unwrap();
    let (undo, previous) = review(tx(C, Operation::Undo).offline().unwrap());
    let reverted = adopt(&undo, &previous, None);
    assert!(reverted.current == adopted.previous && reverted.baseline == adopted.baseline);
}

#[tokio::test]
async fn linux_sync_file_reviews_desktop_backups_and_undo_preserves_remote_checkpoint() {
    let mut fixture: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/client-contract/backup/desktop.json")).unwrap();
    for host in ["Windows", "Linux"] {
        let mut sample = fixture["samples"][host].take();
        let vault: Vec<u8> = serde_json::from_value(sample["vault"].take()).unwrap();
        let key = fixture["test_password"].as_str().unwrap().as_bytes();
        let yaml = sample["profile_utf8"].as_str().unwrap().as_bytes();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let remote = Object(LocalVaultStore::new(root.join("server.cns")));
        let baseline = push(transaction(root, B, Operation::Push), &remote);
        let path = root.join("import.CNS");
        let name = path.to_str().unwrap();
        let tx = |source, op| Transaction::open(session(root, source), file::target(name).unwrap(), op).unwrap();
        fs::write(&path, &vault).unwrap();
        let input = file::Backup::open(name, false).unwrap();
        let open = || tx(B, Operation::Pull);
        assert!(open().transfer(&input, b"wrong").is_err());
        let (pending, shown) = review(open().transfer(&input, key).unwrap());
        assert_eq!(shown.source.1.as_slice(), yaml);
        assert!(pending.tx.store.snapshot().unwrap() == Snapshot::default());
        let accepted = adopt(&pending, &shown, Some(&input));
        assert_eq!(accepted.current.as_ref().unwrap().as_slice(), yaml);
        assert_eq!(fs::read(&path).unwrap(), vault);
        fs::remove_file(&path).unwrap();
        let (undo, previous) = review(tx(yaml, Operation::Undo).offline().unwrap());
        let restored = adopt(&undo, &previous, None);
        assert_eq!(restored.current.as_ref().unwrap().as_slice(), B);
        assert!(transaction(root, B, Operation::Inspect).before == baseline);
    }
}

#[tokio::test]
async fn linux_sync_file_rejects_device_bindings_on_export_and_authenticated_restore() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = root.join("device.cns");
    let name = path.to_str().unwrap();
    let original = root.join("input.yaml");
    for binding in ["interface-name: private-adapter", "routing-mark: 0"] {
        let source = format!("proxies: [{{name: x, type: http, server: edge.test, port: 80, {binding}}}]\nrules: ['MATCH,x']\n");
        // The runtime rejects these socket options before a window can open.
        // Independently exercise the real file writer with that same input.
        let ir = profile::parse("clash", source.as_bytes()).unwrap();
        assert!(dns::local_runtime(&ir).is_err());
        fs::write(&original, &source).unwrap();
        let output = file::Backup::open(name, true).unwrap();
        let settings = file::target(name).unwrap().settings;
        assert!(matches!(sync(&output, &original, settings, PASS.as_bytes(), Action::Push), Err(SyncError::InvalidProfile)));
        assert!(fs::read(&original).unwrap() == source.as_bytes());
        assert!(!path.exists() && !root.join("input.yaml.sync.json").exists());
        let vault = cn_sync::encrypt(source.as_bytes(), PASS.as_bytes()).unwrap();
        fs::write(&path, &vault).unwrap();
        let input = file::Backup::open(name, false).unwrap();
        let restore = Transaction::open(session(root, A), file::target(name).unwrap(), Operation::Pull).unwrap();
        let store = restore.store.clone();
        let before = store.snapshot().unwrap();
        assert!(matches!(restore.transfer(&input, PASS.as_bytes()), Err(INVALID)));
        assert!(store.snapshot().unwrap() == before && fs::read(&path).unwrap() == vault);
        fs::remove_file(&path).unwrap();
    }
}

#[tokio::test]
async fn linux_sync_file_rejects_aliases_oversize_tampering_and_unsafe_exports() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for path in ["relative.cns", "https://example.org/file.cns", "/tmp/../bad.cns", "/path/file.yaml", "/bad\nname.cns"] {
        assert!(file::target(path).is_err());
    }
    let path = root.join("copy.cns");
    let name = path.to_str().unwrap();
    let input = file::Backup::open(name, false).unwrap();
    let output = file::Backup::open(name, true).unwrap();
    let secret = b"secret: test-only\nrules: ['MATCH,REJECT']\n";
    let tx = |profile, op| Transaction::open(session(root, profile), file::target(name).unwrap(), op).unwrap();
    assert!(matches!(tx(secret, Operation::Push).transfer(&output, PASS.as_bytes()), Err(INVALID)));
    assert!(!path.exists());
    let other = root.join("other.cns");
    let mut vault = cn_sync::encrypt(A, PASS.as_bytes()).unwrap();
    fs::write(&other, &vault).unwrap();
    symlink(&other, &path).unwrap();
    assert!(input.get().is_err() && output.put(&vault, None).is_err());
    fs::remove_file(&path).unwrap();
    fs::hard_link(&other, &path).unwrap();
    assert!(input.get().is_err());
    fs::remove_file(&path).unwrap();
    assert!(fs::read(&other).unwrap() == vault);
    *vault.last_mut().unwrap() ^= 1;
    fs::write(&path, &vault).unwrap();
    assert!(tx(B, Operation::Pull).transfer(&input, PASS.as_bytes()).is_err());
    // This is the envelope reader, before authentication. The raw vault limit is larger.
    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    let max = (cn_client::MAX_PROFILE_BYTES + cn_sync::MIN_VAULT_LEN) as u64;
    file.set_len(max).unwrap();
    assert_eq!(input.get().unwrap().unwrap().0.len() as u64, max);
    for length in [max + 1, cn_sync::MAX_VAULT_LEN as u64 + 1, cn_sync::MIN_VAULT_LEN as u64] {
        file.set_len(length).unwrap();
        assert!(matches!(input.get(), Err(SyncError::InvalidVault)));
    }
}

#[tokio::test]
async fn linux_sync_review_private_s3_webdav_raw_yaml_retry_and_reject_secret_or_symlink() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let path = root.join("object.cns");
    let remote = Object(LocalVaultStore::new(&path));
    let mut form = Form::new(false);
    let mut ids = Vec::new();
    for s3 in [false, true] {
        form.fields = fields(s3);
        let target = form.fields.target().unwrap();
        assert!(form.fields.connect(Operation::Push).is_ok());
        ids.push(target.id.clone());
        let mut active = session(root, A);
        fs::write(&active.settings_path, br#"{"mixed-port":8199}"#).unwrap();
        active.settings = dns::Settings::read(&active.settings_path).unwrap();
        assert_eq!(active.settings.compose("clash", A).unwrap().0.port, 8199);
        // An unreadable object yields a real transport I/O error, then a
        // successful manual retry with the same credentials and clean store.
        fs::create_dir(&path).unwrap();
        let tx = Transaction::open(active.clone(), target, Operation::Push).unwrap();
        let store = tx.store.clone();
        let token = Arc::new(());
        form.pending = Some((token.clone(), Operation::Push));
        let failed = tx.transfer(&remote, PASS.as_bytes()).map(Arc::new);
        assert!(form.finish(&Arc::new(()), Err(FAILED)).is_none() && form.pending.is_some());
        assert!(form.finish(&token, failed).is_none() && form.retry == Some(Operation::Push));
        assert!(store.snapshot().unwrap() == Snapshot::default());
        fs::remove_dir(&path).unwrap();
        let retry = Transaction::open(active, form.fields.target().unwrap(), form.retry.take().unwrap()).unwrap();
        let saved = push(retry, &remote);
        let (ciphertext, _) = remote.0.get_vault().unwrap();
        assert!(cn_sync::decrypt(&ciphertext, PASS.as_bytes()).unwrap() == A);
        let log = format!("{:?}", Message::Sync(Event::Input(7, Field(PASS.to_owned()))));
        let state = std::str::from_utf8(saved.baseline.as_ref().unwrap()).unwrap();
        for private in ["test-only-account", "test-only-id", "test-only-secret", PASS] {
            assert!(!state.contains(private) && !log.contains(private));
        }
        let slot = root.join("sync").join(ids.last().unwrap()).join("active");
        assert_eq!(slot.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(slot.join(PROFILE).metadata().unwrap().mode() & 0o777, 0o600);
        fs::remove_file(slot.join(PROFILE)).unwrap();
        symlink(&path, slot.join(PROFILE)).unwrap();
        assert!(store.snapshot().is_err());
        form.fields.clear_auth();
        assert!([1, 5, 6, 7].iter().all(|i| form.fields.values[*i].is_empty()));
        fs::remove_file(&path).unwrap();
        fs::remove_file(root.join("dns-overrides.json")).unwrap();
    }
    assert_ne!(ids[0], ids[1]);
    let mut invalid = fields(false);
    for url in ["http://dav.example.org/p", "https://user:token@dav.example.org/p", "https://dav.example.org/p?key=x"] {
        invalid.change(0, url.into());
        assert!(invalid.target().is_err() && invalid.values[7].is_empty());
    }
    let cancelled = transaction(&root.join("cancelled"), A, Operation::Push);
    cancelled.session.cancelled.store(true, Ordering::Release);
    assert!(cancelled.transfer(&remote, PASS.as_bytes()).is_err() && !path.exists());
    let secret = b"secret: do-not-replicate\nrules: ['MATCH,REJECT']\n";
    let tx = transaction(&root.join("secret"), secret, Operation::Push);
    assert!(tx.transfer(&remote, PASS.as_bytes()).is_err() && !path.exists());
}
