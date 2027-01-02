use super::*;
use crate::{pins, profile};

fn feed(id: u64, root: &Path) -> Feed {
    let url = http::endpoint(&format!("https://subscriptions.test/private?key=secret-{id}")).unwrap();
    Feed::open(id, url, root).unwrap()
}

fn receive(state: &mut State, id: u64, bytes: &[u8]) {
    let now = Instant::now();
    let (request, _, scope) = state.begin(id, now).unwrap();
    let result = validate(bytes.to_vec(), scope, &dns::Settings::default());
    state.finish(id, request, result, now);
}

#[tokio::test]
async fn subscription_auto_is_opt_in_focused_serial_throttled_and_late_results_are_ignored() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let mut state = State { entries: vec![feed(1, root), feed(2, root)], sequence: 2, ..State::default() };
    let now = Instant::now();
    state.focused = true;
    assert_eq!(state.due(now), None);
    state.entries[0].automatic = true;
    state.focused = false;
    assert_eq!(state.due(now), None);
    state.focused = true;
    assert_eq!(state.due(now), Some(1));
    let (first, _, _) = state.begin(1, now).unwrap();
    state.entries[1].automatic = true;
    assert!(state.begin(2, now).is_none() && state.due(now + INTERVAL).is_none());
    state.finish(1, first, Err("网络超时"), now);
    assert_eq!(state.due(now), Some(2));
    let (second, _, scope) = state.begin(2, now).unwrap();
    let reply = validate(profile::DEFAULT.to_vec(), scope, &dns::Settings::default()).unwrap();
    state.finish(1, first, Ok(reply.clone()), now);
    assert!(state.entries[0].candidate.is_none() && state.fetching == Some((2, second)));
    state.finish(2, second, Ok(reply.clone()), now);
    assert!(state.entries[1].candidate.is_some() && state.entries[1].history.confirmed.is_none());
    assert!(state.entries[1].store.read().unwrap().confirmed.is_none());
    assert_eq!(state.entries[0].health, "网络超时");
    assert_eq!(state.due(now + INTERVAL - Duration::from_secs(1)), None);
    assert_eq!(state.due(now + INTERVAL), Some(1));
    // Manual retry does not wait for cooldown; a removed address, re-added
    // under a fresh source id, cannot receive the retired request.
    let (retry, _, _) = state.begin(1, now).unwrap();
    state.entries.remove(0);
    state.entries.push(feed(5, root));
    state.finish(1, retry, Ok(reply), now);
    assert!(state.find(5).unwrap().candidate.is_none() && state.find(2).unwrap().candidate.is_some());
    let debug = format!("{:?}", Message::Feeds(Event::Added(Ok(state.entries[0].clone()))));
    assert!(!debug.contains("private") && !debug.contains("secret") && !debug.contains("subscriptions.test"));
}

fn prepare(state: &mut State, id: u64, slot: Slot, old: &Source) -> (Ticket, Review) {
    let ticket = state.ticket(id, slot).unwrap();
    let scope = state.find(id).unwrap().store.scope.clone();
    let (review, report) = preview(&ticket, scope, old, &dns::Settings::default()).unwrap();
    assert!(report.starts_with("规则 / 端口 "));
    assert!(report.contains("CNRB") && !report.contains("secret-") && !report.contains("subscriptions.test"));
    state.review = Some(ticket.clone());
    (ticket, review)
}

fn confirm(state: &State, ticket: &Ticket, review: &Review, active: &Pins, runtime: &ProxyRuntime) -> Installed {
    let (feed, current) = state.reviewed(&ticket.nonce, review).ok_or(STALE)?;
    install(&feed.store, feed.history.clone(), current, review, active, runtime, dns::Settings::default())
}

#[tokio::test]
async fn subscription_source_review_comment_only_cancel_preserves_source_and_private_history() {
    let directory = tempfile::tempdir().unwrap();
    let mut state = State { entries: vec![feed(1, directory.path())], sequence: 1, ..State::default() };
    let old = ("clash", Arc::new(b"mode: rule\nrules: ['MATCH,REJECT']\n".to_vec()));
    let bytes = b"mode: rule\n# private-address\nrules: ['MATCH,REJECT']\n";
    receive(&mut state, 1, bytes);
    let ticket = state.ticket(1, Slot::Candidate).unwrap();
    let store = state.entries[0].store.clone();
    let (review, report) = preview(&ticket, store.scope.clone(), &old, &dns::Settings::default()).unwrap();
    assert!(report.contains("原文对照：2 → 3 行 / 第 2 行起，范围 0 → 1 行"));
    assert!(report.contains("注释和换行") && !report.contains("private-address") && !report.contains("subscriptions.test"));
    state.review = Some(ticket.clone());
    state.cancel_review();
    assert!(state.reviewed(&ticket.nonce, &review).is_none());
    assert!(store.read().unwrap() == History::default());
    assert_eq!(old.1.as_slice(), b"mode: rule\nrules: ['MATCH,REJECT']\n");
    assert_eq!(state.entries[0].candidate.as_ref().unwrap().bytes.as_slice(), bytes);
}

#[tokio::test]
async fn subscription_switch_rejects_old_confirmation_and_restores_only_destination_pins() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let mut state = State { entries: vec![feed(1, root), feed(2, root)], sequence: 2, ..State::default() };
    let old = ("clash", Arc::new(profile::DEFAULT.to_vec()));
    let ir = profile::parse("clash", &old.1).unwrap();
    let original = dns::local_runtime(&ir).unwrap();
    let active = Pins::load(Arc::new(Scope::session()), &ir).unwrap();
    receive(&mut state, 1, profile::DEFAULT);
    receive(&mut state, 2, profile::DEFAULT);
    let (cancelled, _) = prepare(&mut state, 1, Slot::Candidate, &old);
    state.cancel_review();
    let (first, a) = prepare(&mut state, 1, Slot::Candidate, &old);
    assert!(confirm(&state, &cancelled, &a, &active, &original).is_err());
    let (next, history) = confirm(&state, &first, &a, &active, &original).unwrap();
    state.entries[0].history = history;
    state.entries[0].candidate = None;
    state.cancel_review();
    next.runtime.select_group("Local policy", "DIRECT").unwrap();
    let pins_a = a.pins.save(&next.runtime, &a.source.1, "Local policy", "DIRECT").unwrap();
    let (second, b) = prepare(&mut state, 2, Slot::Candidate, &a.source);
    assert!(confirm(&state, &first, &b, &pins_a, &next.runtime).is_err());
    assert!(confirm(&state, &second, &a, &pins_a, &next.runtime).is_err());
    assert!(state.find(2).unwrap().store.read().unwrap().confirmed.is_none());
    let (other, _) = confirm(&state, &second, &b, &pins_a, &next.runtime).unwrap();
    assert!(pins::matches_current(&other.runtime.snapshot_v2_typed(false), "Local policy", "REJECT"));
    assert!(pins::matches_current(&next.runtime.snapshot_v2_typed(false), "Local policy", "DIRECT"));
    assert!(other.runtime.manual_selections().is_empty());
    state.cancel_review();
    let (back, restored) = prepare(&mut state, 1, Slot::Confirmed, &b.source);
    let (chosen, _) = confirm(&state, &back, &restored, &b.pins, &other.runtime).unwrap();
    assert_eq!(chosen.runtime.manual_selections()["Local policy"], "DIRECT");
    assert!(!chosen.runtime.snapshot_v2_typed(false).takeover.proxy_listening);
}

#[tokio::test]
async fn subscription_invalid_payload_missing_selection_and_failed_apply_preserve_recovery_versions() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let mut state = State { entries: vec![feed(1, root)], sequence: 1, ..State::default() };
    let old = ("clash", Arc::new(profile::DEFAULT.to_vec()));
    let ir = profile::parse("clash", &old.1).unwrap();
    let runtime = dns::local_runtime(&ir).unwrap();
    let scope = state.entries[0].store.scope.clone();
    let pins = Pins::load(scope, &ir).unwrap();
    runtime.select_group("Local policy", "DIRECT").unwrap();
    let saved = pins.save(&runtime, &old.1, "Local policy", "DIRECT").unwrap();
    let prior = Version::new(b"rules: ['MATCH,REJECT']\n".to_vec());
    let history = History::default().promote(prior.clone()).promote(Version::new(profile::DEFAULT.to_vec()));
    let store = state.entries[0].store.clone();
    store.replace(&History::default(), &history).unwrap();
    state.entries[0].history = history.clone();
    let before = runtime.policy_generation();
    for bytes in ["error: expired", "rules: []", "rules: [", "rules: ['MATCH,Missing']", "allow-lan: true\nrules: ['MATCH,DIRECT']"] {
        receive(&mut state, 1, bytes.as_bytes());
        assert!(state.entries[0].candidate.is_none() && state.entries[0].success.is_none());
    }
    let missing = std::str::from_utf8(profile::DEFAULT).unwrap().replace("REJECT, DIRECT", "REJECT");
    receive(&mut state, 1, missing.as_bytes());
    assert!(state.entries[0].health.contains("手选"));
    let (stale, mut review) = prepare(&mut state, 1, Slot::Candidate, &old);
    assert!(review.pins.blocked() && confirm(&state, &stale, &review, &saved, &runtime).is_err());
    assert!(store.read().unwrap() == history && runtime.policy_generation() == before);
    assert_eq!(runtime.manual_selections()["Local policy"], "DIRECT");
    // Explicitly clearing stale choices makes the destination eligible again.
    review.pins = review.pins.clear(&review.source.1).unwrap();
    let detached = Pins::load(Arc::new(Scope::session()), &ir).unwrap();
    let (recovered, _) = confirm(&state, &stale, &review, &detached, &runtime).unwrap();
    assert!(pins::matches_current(&recovered.runtime.snapshot_v2_typed(false), "Local policy", "REJECT"));
    state.cancel_review();
    // A competing writer invalidates the old cached revision. Never publish
    // its proposed rollback over a newer checkpoint, or change live choices.
    let (ticket, rollback) = prepare(&mut state, 1, Slot::Previous, &old);
    assert!(confirm(&state, &ticket, &rollback, &detached, &runtime).is_err());
    assert_eq!(runtime.policy_generation(), before);
    assert_eq!(runtime.manual_selections()["Local policy"], "DIRECT");
    state.cancel_review();
    state.entries[0] = feed(1, root);
    let (ticket, rollback) = prepare(&mut state, 1, Slot::Previous, &review.source);
    let (_, restored) = confirm(&state, &ticket, &rollback, &review.pins, &recovered.runtime).unwrap();
    assert!(restored.confirmed == history.confirmed && restored.previous.as_ref().unwrap().bytes == review.source.1);
    assert!(store.read().unwrap() == restored);
}
