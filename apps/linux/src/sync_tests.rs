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
    f.s3 = s3;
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
    assert!(diff.starts_with("规则 · 端口 "));
    assert!(diff.contains("CNRB") && diff.contains("SHA256") && !diff.contains(PASS));
    assert!(candidate.tx.store.snapshot().unwrap() == candidate.tx.before);
    (candidate, review)
}

fn adopt(candidate: &Candidate, review: &Review) -> Snapshot {
    let prepared = candidate.prepare(review).unwrap();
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
    let (cancelled, first) = review(pull());
    let old = Arc::new(());
    let mut form = Form::new(true);
    form.review = Some((old.clone(), cancelled.clone()));
    form.cancel_review();
    assert!(form.reviewed(&old, &first).is_err());
    assert!(cancelled.tx.store.snapshot().unwrap() == Snapshot::default());
    let (candidate, current) = review(pull());
    let nonce = Arc::new(());
    form.review = Some((nonce.clone(), candidate.clone()));
    assert!(form.reviewed(&old, &current).is_err());
    assert!(form.reviewed(&nonce, &first).is_err());
    let accepted = adopt(&form.reviewed(&nonce, &current).unwrap(), &current);
    assert!(accepted.current == uploaded.current && accepted.baseline == uploaded.baseline);
    assert!(accepted.previous.as_ref().unwrap().as_slice() == profile::DEFAULT);
    push(transaction(left, B, Operation::Push), &remote);
    assert!(candidate.tx.store.snapshot().unwrap() == accepted);
    let (next, review_b) = review(transaction(right, A, Operation::Pull).transfer(&remote, PASS.as_bytes()).unwrap());
    let synced = adopt(&next, &review_b);
    assert!(synced.current.as_ref().unwrap().as_slice() == B && synced.previous == accepted.current);
    let ciphertext = remote.0.get_vault().unwrap();
    let (undo, review_a) = review(transaction(right, B, Operation::Undo).offline().unwrap());
    let restored = adopt(&undo, &review_a);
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
    assert!(remote_c.source.1.as_slice() == C && comparison.prepare(&remote_c).is_err());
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
    let prepared = candidate.prepare(&chosen).unwrap();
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
    assert!(bad.prepare(&bad_review).is_err() && bad.tx.store.snapshot().unwrap() == initial);
    object.0.push_plaintext(b"mode: rule\n", PASS.as_bytes(), None).unwrap();
    assert!(transaction(root, A, Operation::Pull).transfer(&object, PASS.as_bytes()).is_err());
    assert!(bad.tx.store.snapshot().unwrap() == initial);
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
        assert!(form.fields.connect().is_ok());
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
