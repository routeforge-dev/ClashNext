use super::*;
use cn_dataplane::{runtime::ProxyRuntime, tun::UserspaceTunEngine};
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

fn call(runtime: &ProxyRuntime, op: HeaderOp) -> Value {
    runtime.packet_capture(&serde_json::to_vec(&op).unwrap())
}

fn complete(form: &mut Form, runtime: &ProxyRuntime, op: HeaderOp) {
    let reply = call(runtime, op);
    assert!(form.apply(Event::Result(form.ticket(), Status::parse(&reply))).is_none());
}

fn submit(form: &mut Form, runtime: &ProxyRuntime, event: Event) {
    let op = form.apply(event).expect("missing capture transition");
    complete(form, runtime, op);
}

fn review(form: &mut Form) {
    for edit in [Event::Peer("192.0.2.99".into()), Event::Port("44000".into()),
                 Event::Protocol("udp"), Event::Direction("out"), Event::Review] {
        assert!(form.apply(edit).is_none());
    }
    assert!(form.reviewed.is_some());
}

fn stage(form: &mut Form, runtime: &ProxyRuntime, target: &Path) -> Event {
    assert!(form.apply(Event::Destination(target.to_str().unwrap().to_owned())).is_none());
    let export = form.apply(Event::Save(form.ticket())).unwrap();
    let reply = call(runtime, export);
    let file = stage_reply(reply, form.reviewed.unwrap(), form.status.as_ref().unwrap().packets,
        target.to_owned(), form.ticket());
    assert!(file.is_ok());
    Event::Staged(form.ticket(), file)
}

#[test]
fn scope_requires_one_numeric_peer_and_explicit_protocol_and_direction() {
    for invalid in ["", "server.test", "*", "0.0.0.0", "::", "255.255.255.255", "ff02::1",
                    "192.0.2.0/24", "192.0.2.1,192.0.2.2", "::ffff:224.0.0.1", "[::1]:123"] {
        assert!(Filter::parse(invalid, "123", "tcp", "both").is_none());
    }
    for port in ["", "0", "+1", "65536", "123-456", " 53"] {
        assert!(Filter::parse("::1", port, "udp", "in").is_none());
    }
    assert!(Filter::parse("::1", "1", "icmp", "out").is_none());
    assert!(Filter::parse("::1", "1", "udp", "any").is_none());
    assert!(Filter::parse("::1", "65535", "tcp", "in").is_some());
    assert!(Filter::parse("127.0.0.1", "1", "udp", "both").is_some());
    assert!(!format!("{:?}", Message::TunCapture(Event::Peer("private".into()))).contains("private"));
}

#[tokio::test]
async fn live_headers_require_review_current_revision_and_stopped_nonempty_private_export() {
    let profile = crate::profile::parse("clash", b"rules: ['MATCH,REJECT']").unwrap();
    let runtime = ProxyRuntime::from_profile(&profile).unwrap();
    let mut form = Form::default();
    submit(&mut form, &runtime, Event::Read);
    assert!(form.status.is_none() && form.note == UNAVAILABLE);
    assert!(form.apply(Event::Confirm(form.ticket())).is_none());
    let engine = UserspaceTunEngine::start(runtime.clone(), 1500, &tokio::runtime::Handle::current()).unwrap();
    submit(&mut form, &runtime, Event::Read);
    assert!(form.phase() == Some(Phase::Idle));
    assert!(form.apply(Event::Confirm(form.ticket())).is_none());
    review(&mut form);
    let stale = form.ticket();
    assert!(form.apply(Event::Port("44001".into())).is_none());
    assert!(form.apply(Event::Confirm(stale)).is_none());
    review(&mut form);
    let expired = form.ticket();
    form.reviewed_at = Some(std::time::Instant::now() - std::time::Duration::from_secs(61));
    assert!(form.apply(Event::Confirm(expired)).is_none() && form.reviewed.is_none());
    submit(&mut form, &runtime, Event::Read);
    review(&mut form);
    let cancelled = form.ticket();
    submit(&mut form, &runtime, Event::Cancel);
    assert!(form.apply(Event::Confirm(cancelled)).is_none());
    assert!(form.phase() == Some(Phase::Idle) && form.reviewed.is_none());
    review(&mut form);
    let confirm = Event::Confirm(form.ticket());
    submit(&mut form, &runtime, confirm);
    assert!(form.phase() == Some(Phase::Recording));
    assert!(form.apply(Event::Save(form.ticket())).is_none());
    submit(&mut form, &runtime, Event::Stop);
    assert!(!form.exportable() && form.phase() == Some(Phase::Stopped));
    assert!(form.apply(Event::Save(form.ticket())).is_none());
    submit(&mut form, &runtime, Event::Clear);
    review(&mut form);
    let confirm = Event::Confirm(form.ticket());
    submit(&mut form, &runtime, confirm);

    // An in-memory engine with a reject policy: no routes, DNS lab or NIC.
    let mut packet = [0u8; 36];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&36u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&[192, 0, 2, 99]);
    packet[20..22].copy_from_slice(&25000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&44001u16.to_be_bytes());
    packet[24..26].copy_from_slice(&16u16.to_be_bytes());
    packet[28..].copy_from_slice(b"bodyonly");
    engine.send_packet(&packet).unwrap();
    packet[22..24].copy_from_slice(&44000u16.to_be_bytes());
    engine.send_packet(&packet).unwrap();
    submit(&mut form, &runtime, Event::Poll);
    assert!(form.status.as_ref().unwrap().packets == 1 && !form.exportable());
    let poll = form.apply(Event::Poll).unwrap();
    let late = Event::Result(form.ticket(), Status::parse(&call(&runtime, poll)));
    submit(&mut form, &runtime, Event::Stop);
    assert!(form.apply(late).is_none() && form.exportable());

    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("private.pcap");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Export::stage_headers(target.clone(), b"restricted").is_err());
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let cancelled = stage(&mut form, &runtime, &target);
    assert!(form.apply(Event::Cancel).is_none());
    assert!(form.apply(cancelled).is_none() && !target.exists());
    let event = stage(&mut form, &runtime, &target);
    submit(&mut form, &runtime, event);
    let data = fs::read(&target).unwrap();
    assert!(form.note == SAVED && data.len() == 24 + 16 + 28 && data[40..] == packet[..28]);
    assert!(!data.windows(8).any(|part| part == b"bodyonly"));
    assert!(target.metadata().unwrap().permissions().mode() & 0o777 == 0o600);
    let event = stage(&mut form, &runtime, &target);
    submit(&mut form, &runtime, event);
    assert!(form.note == private_file::EXISTS && fs::read(&target).unwrap() == data);

    let revoked = directory.path().join("revoked.pcap");
    let event = stage(&mut form, &runtime, &revoked);
    let verify = form.apply(event).unwrap();
    engine.on_memory_warning().unwrap();
    complete(&mut form, &runtime, verify);
    assert!(form.note == CHANGED && !revoked.exists() && !form.exportable());
    assert!(fs::read_dir(directory.path()).unwrap().count() == 1);
}
