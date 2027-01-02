//! DNS grants never rely on a real resolver or modify the system configuration.
use hickory_proto::{op::{Message, MessageType}, rr::{rdata::{A, AAAA}, Name, RData, Record, RecordType}};
use serde_json::Value;
use std::{fs, net::{Ipv4Addr, UdpSocket}, process::Command, thread, time::Duration};

#[test]
fn resolution_requires_unchanged_consent_and_a_unique_owned_answer_before_export() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("nodes");
    let output = dir.path().join("new");
    let text = "http://reader:fixture@one.test:8080#First\nsocks5://one.test:1080#Second";
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let endpoint = socket.local_addr().unwrap().to_string();
    let call = |v6: bool, grant: Option<&str>, revision: Option<&str>| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cn"));
        c.args(["sub", "convert", "--from", "uri-list", "--to", "uri-list", "--input"]).arg(&input)
            .args(["--resolve-via", &endpoint]);
        if v6 { c.arg("--resolve-ipv6"); }
        if let Some(plan) = grant { c.args(["--allow-resolve", plan]); }
        if let Some(rev) = revision { c.args(["--expect-revision", rev, "--output"]).arg(&output); }
        else { c.arg("--preview"); }
        let reply = c.output().unwrap();
        for data in [&reply.stdout,&reply.stderr] {
            let note = String::from_utf8_lossy(data);
            for private in ["one.test", "fixture", "192.0.2.", "2001:db8", "First", "Second"] { assert!(!note.contains(private)); }
        }
        reply.status.success().then(|| serde_json::from_slice::<Value>(&reply.stdout).unwrap())
    };
    fs::write(&input, text).unwrap();
    let review = call(false, None, None).unwrap();
    assert_eq!(review["status"], "dns_permission_required");
    assert_eq!(review["domains"], 1);
    let plan = review["plan"].as_str();
    assert!(call(true, plan, None).is_none());
    fs::write(&input, text.replace("one.test", "other.test")).unwrap();
    assert!(call(false, plan, None).is_none());
    fs::write(&input, "https://one.test#TLS").unwrap();
    assert!(call(false, None, None).is_none());
    socket.set_nonblocking(true).unwrap();
    assert_eq!(socket.recv_from(&mut [0; 512]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let server = thread::spawn(move || {
        for i in 0..6 {
            let mut packet = [0; 1024];
            let (len, peer) = socket.recv_from(&mut packet).unwrap();
            let req = Message::from_vec(&packet[..len]).unwrap();
            let query = &req.queries()[0];
            assert_eq!(query.query_type(), if i >= 4 { RecordType::AAAA } else { RecordType::A });
            assert_eq!(query.name(), &Name::from_ascii("one.test.").unwrap());
            let mut resp = Message::new();
            resp.set_id(req.id()).set_message_type(MessageType::Response).set_recursion_available(true)
                .set_recursion_desired(req.recursion_desired()).add_query(query.clone());
            let owner = if i == 0 { Name::from_ascii("other.test.").unwrap() } else { query.name().clone() };
            let data = if i >= 4 { RData::AAAA(AAAA("2001:db8::1".parse().unwrap())) }
                else { RData::A(A(Ipv4Addr::new(192,0,2,if i == 3 { 9 } else { 8 }))) };
            resp.add_answer(Record::from_rdata(owner, 60, data));
            if i == 1 { resp.add_answer(Record::from_rdata(query.name().clone(), 60, RData::A(A(Ipv4Addr::new(192,0,2,10))))); }
            socket.send_to(&resp.to_vec().unwrap(), peer).unwrap();
        }
    });
    fs::write(&input, text).unwrap();
    assert!(call(false, plan, None).is_none()); // foreign owner
    assert!(call(false, plan, None).is_none()); // multiple addresses
    let preview = call(false, plan, None).unwrap();
    assert_eq!(preview["resolved_domains"], 1);
    assert!(call(false, plan, preview["revision"].as_str()).is_none() && !output.exists());
    let v6 = call(true, None, None).unwrap();
    let allowed = v6["plan"].as_str();
    let ready = call(true, allowed, None).unwrap();
    assert_eq!(call(true, allowed, ready["revision"].as_str()).unwrap()["status"], "saved");
    server.join().unwrap();
    let saved = fs::read_to_string(&output).unwrap();
    assert_eq!(saved.matches("[2001:db8::1]").count(), 2);
    assert!(saved.contains("reader:fixture@") && !saved.contains("one.test"));
    assert!(fs::read_to_string(input).unwrap() == text);
}
