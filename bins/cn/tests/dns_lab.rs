use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn test(mode: &str, file: Option<&Path>) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    if let Some(file) = file {
        cmd.args(["capture", "sample", "--mode", mode, "--output"]).arg(file);
    } else {
        cmd.args(["test", "dns", "--mode", mode]);
    }
    cmd.output().unwrap()
}

#[test]
fn a_test_cannot_opt_into_capture_and_capture_requires_its_own_destination() {
    let work = tempfile::tempdir().unwrap();
    for args in [
        &["test", "dns", "--mode", "fake-ip", "--capture", "leak.pcap"][..],
        &["test", "dns", "--mode", "fake-ip", "--capture-hex"],
        &["dns", "test", "--mode", "fake-ip"],
        &["capture", "sample", "--mode", "fake-ip"],
        &["capture", "sample", "--mode", "fake-ip", "--capture-hex", "--output", "leak.pcap"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_cn")).current_dir(work.path()).args(args).output().unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(!work.path().join("leak.pcap").exists());
    }
}

#[test]
fn isolated_dns_export_is_private_create_only_and_contains_the_matching_ip_frames() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("dns.pcap");
    for (mode, expected) in [("fake-ip", "198.18.0.1"), ("redir-host", "203.0.113.7")] {
        let plain = test(mode, None);
        assert!(plain.status.success(), "{}", String::from_utf8_lossy(&plain.stderr));
        let report: Value = serde_json::from_slice(&plain.stdout).unwrap();
        assert_eq!(report["mode"], mode);
        assert_eq!(report["address"], expected);
        assert_eq!(report["packets"], 0);
        assert!(report.get("pcap_hex").is_none() && !file.exists());
        let exported = test(mode, Some(&file));
        assert!(exported.status.success());
        let report: Value = serde_json::from_slice(&exported.stdout).unwrap();
        assert_eq!(report["packets"], 2);
        assert!(report.get("pcap_hex").is_none());
        let bytes = fs::read(&file).unwrap();
        assert_eq!(&bytes[..8], &[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
        assert_eq!(&bytes[20..24], &101u32.to_le_bytes());
        let mut records = &bytes[24..];
        let mut id = None;
        for response in [false, true] {
            let len = u32::from_le_bytes(records[8..12].try_into().unwrap()) as usize;
            assert_eq!(records[8..12], records[12..16]);
            let ip = cn_dataplane::packet::Datagram::parse(&records[16..16 + len]).unwrap();
            let packet = hickory_proto::op::Message::from_vec(ip.payload).unwrap();
            if response {
                assert_eq!(id, Some(packet.id()));
                assert_eq!(ip.source.port(), 53);
                assert_eq!(packet.answers()[0].data().unwrap().to_string(), expected);
            } else {
                assert_eq!(ip.destination.port(), 53);
                assert_eq!(packet.queries()[0].name().to_ascii(), "dns-lab.test.");
                id = Some(packet.id());
            }
            records = &records[16 + len..];
        }
        assert!(records.is_empty());
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o077, 0);
        }
        assert!(!test(mode, Some(&file)).status.success());
        assert_eq!(fs::read(&file).unwrap(), bytes);
        fs::remove_file(&file).unwrap();
    }
    assert!(!test("global", Some(&file)).status.success());
    assert!(!file.exists());
}
