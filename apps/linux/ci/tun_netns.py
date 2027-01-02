"""Ubuntu 24.04 Actions only: exercise the shipped worker and its real ExecStopPost."""
from collections import Counter
import contextlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


NAME = f"cntest{os.getpid()}"
HOST, PEER = NAME, NAME + "p"
SOCKET = f"/run/{NAME}.sock"
UNIT = NAME + ".socket"
UID, GID = 41001, 41002
TARGETS = [(socket.AF_INET, "203.0.113.2"), (socket.AF_INET6, "2001:db8:42::2")]
PORT = 28413
HTTP_RESPONSE = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
RESOLVER_UID = UID + 2
RESOLVER_IPC = "\0" + NAME + "-dns"
STUB, DNS_PEER = "127.0.0.53", TARGETS[0][1]
DNS_PORTS = {53: 1, 5353: 2, 5354: 3}
DNS_PROFILE = f"""
ipv6: true
dns:
  enable: true
  ipv6: true
  enhanced-mode: redir-host
  nameserver: ['{DNS_PEER}:5353']
  direct-nameserver: ['{DNS_PEER}:5353']
  nameserver-policy: {{'*.corp.test': '{DNS_PEER}:5354'}}
""".encode()


def run(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def ip(*args, ns=HOST):
    return run("ip", "-n", ns, *args)


def nft(*args):
    return run("ip", "netns", "exec", HOST, "nft", *args)


def wait_for(predicate):
    end = time.monotonic() + 12
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError(f"timeout: {predicate}")


@contextlib.contextmanager
def inside(ns, uid=0, gid=0):
    with open("/proc/self/ns/net", "rb") as original, open(f"/run/netns/{ns}", "rb") as target:
        os.setns(target.fileno(), os.CLONE_NEWNET)
        try:
            os.setegid(gid)
            os.seteuid(uid)
            yield
        finally:
            os.seteuid(0)
            os.setegid(0)
            os.setns(original.fileno(), os.CLONE_NEWNET)


def network(stack):
    for ns in (HOST, PEER):
        run("ip", "netns", "add", ns)
        stack.callback(run, "ip", "netns", "del", ns)
        ip("link", "set", "lo", "up", ns=ns)
    ip("link", "add", "uplink", "type", "veth", "peer", "name", "echo0", "netns", PEER)
    for idx, (ns, dev) in enumerate(((HOST, "uplink"), (PEER, "echo0")), 1):
        ip("link", "set", "dev", dev, "addrgenmode", "none", ns=ns)
        ip("addr", "add", f"203.0.113.{idx}/24", "dev", dev, ns=ns)
        ip("-6", "addr", "add", f"2001:db8:42::{idx}/64", "dev", dev, "nodad", ns=ns)
        ip("link", "set", dev, "up", ns=ns)


def echo_server(log):
    os.setgroups([])
    os.setgid(GID)
    os.setuid(UID)
    listeners = []
    for family, host in TARGETS:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            server = socket.socket(family, kind)
            server.bind((host, PORT))
            if kind == socket.SOCK_STREAM:
                server.listen()
            listeners.append(server)
    os.write(log, b"+")
    while True:
        for server in select.select(listeners, [], [])[0]:
            os.write(log, b"!")
            if server.type == socket.SOCK_STREAM:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(4)
                    # All echo probes are 24 bytes. Read past TCP fragmentation
                    # before distinguishing them from the HTTP fixture.
                    payload = exact(conn, 24)
                    if payload.startswith(b"GET /private "):
                        while b"\r\n\r\n" not in payload:
                            part = conn.recv(1024)
                            assert part and len(payload) < 2048
                            payload.extend(part)
                        conn.sendall(HTTP_RESPONSE)
                    else:
                        conn.sendall(payload)
            else:
                payload, addr = server.recvfrom(1024)
                server.sendto(payload, addr)


@contextlib.contextmanager
def fixture(ns, serve):
    log, writer = os.pipe()
    with inside(ns):
        child = os.fork()
        if child == 0:
            try:
                os.close(log)
                serve(writer)
            finally:
                os._exit(1)
    os.close(writer)
    try:
        assert select.select([log], [], [], 5)[0] and os.read(log, 1) == b"+"
        yield log
    finally:
        os.kill(child, signal.SIGTERM)
        os.waitpid(child, 0)
        os.close(log)


def dns_exchange(host, kind, query, port=53):
    with socket.socket(socket.AF_INET6 if host == "::1" else socket.AF_INET, kind) as client:
        client.settimeout(4)
        if kind == socket.SOCK_DGRAM and host in (STUB, "::1"):
            # Reuse the exact tuple across UIDs and after teardown, before NAT expires.
            client.bind(("::1" if host == "::1" else "127.0.0.1", 25153))
        client.connect((host, port))
        if kind == socket.SOCK_STREAM:
            client.sendall(struct.pack("!H", len(query)) + query)
            return bytes(exact(client, struct.unpack("!H", exact(client, 2))[0]))
        client.sendall(query)
        return client.recv(4096)


def dns_record(port, qtype):
    marker = DNS_PORTS[port]
    if qtype == 1:
        return socket.inet_pton(socket.AF_INET, f"192.0.2.{marker}")
    assert qtype == 28
    return socket.inet_pton(socket.AF_INET6, f"2001:db8::{marker}")


def dns_server(log, stub=False):
    listeners = []
    for port in ((53,) if stub else DNS_PORTS):
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            for host in ((STUB, "::1") if stub else (DNS_PEER,)):
                server = socket.socket(socket.AF_INET6 if host == "::1" else socket.AF_INET, kind)
                server.bind((host, port))
                if kind == socket.SOCK_STREAM:
                    server.listen()
                listeners.append(server)
    if stub:
        ipc = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        ipc.bind(RESOLVER_IPC)
        ipc.listen()
        listeners.append(ipc)
    # Bind privileged listeners first, but create every forwarding socket as the resolver.
    os.setgroups([])
    os.setgid(GID)
    os.setuid(RESOLVER_UID)
    os.write(log, b"+")

    def answer(server, query):
        port = server.getsockname()[1]
        tcp = server.type == socket.SOCK_STREAM
        os.write(log, bytes([DNS_PORTS[port] + 10 * tcp]))
        if stub:
            return dns_exchange(DNS_PEER, server.type, query)
        # Only the uncompressed single-question probes below are supported.
        end = query.index(b"\0", 12) + 5
        qtype, qclass = struct.unpack("!HH", query[end - 4:end])
        assert qclass == 1 and query[4:6] == b"\0\1"
        data = dns_record(port, qtype)
        header = query[:2] + struct.pack("!5H", 0x8580, 1, 1, 0, 0)
        rr = struct.pack("!HHHIH", 0xc00c, qtype, 1, 0, len(data))
        return header + query[12:end] + rr + data

    while True:
        for server in select.select(listeners, [], [])[0]:
            if server.family == socket.AF_UNIX:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(4)
                    _, uid, _ = struct.unpack("iII", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    assert uid == UID and os.geteuid() == RESOLVER_UID
                    request = conn.recv(4096)
                    kind = socket.SOCK_STREAM if request[0] else socket.SOCK_DGRAM
                    os.write(log, b"I")
                    conn.sendall(dns_exchange(DNS_PEER, kind, request[1:]))
            elif server.type == socket.SOCK_STREAM:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(4)
                    size, = struct.unpack("!H", exact(conn, 2))
                    reply = answer(server, bytes(exact(conn, size)))
                    conn.sendall(struct.pack("!H", len(reply)) + reply)
            else:
                query, addr = server.recvfrom(4096)
                server.sendto(answer(server, query), addr)


def dns_counts(log):
    counts = Counter()
    while select.select([log], [], [], 0)[0]:
        events = os.read(log, 4096)
        assert events, "DNS fixture exited"
        counts.update(events)
    return counts


def dns_question(zone, qtype):
    # Unique labels prevent a cache hit from hiding the actual upstream.
    name = b"\x10" + os.urandom(8).hex().encode() + b"\x04" + zone + b"\x04test\0"
    question = name + struct.pack("!HH", qtype, 1)
    return os.urandom(2) + struct.pack("!5H", 0x100, 1, 0, 0, 0) + question


def dns_traffic(logs, active):
    upstream, stub = logs
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        for qtype in (1, 28):
            for uid, host, zone in ((UID, DNS_PEER, b"main"), (UID, DNS_PEER, b"corp"),
                                    (UID + 1, DNS_PEER, b"corp"), (UID, STUB, b"corp"),
                                    (UID + 1, STUB, b"corp"), (UID, "::1", b"corp"),
                                    (UID + 1, "::1", b"corp")):
                query = dns_question(zone, qtype)
                try:
                    with inside(HOST, uid, GID):
                        reply = dns_exchange(host, kind, query)
                except OSError as error:
                    raise AssertionError((active, uid, host, kind, qtype, zone)) from error
                intercepted = active and uid == UID
                port = (5354 if zone == b"corp" else 5353) if intercepted else 53
                # The TUN terminates client TCP; configured plain upstreams use UDP.
                tcp = 10 if kind == socket.SOCK_STREAM else 0
                event = DNS_PORTS[port] + (0 if intercepted else tcp)
                observed = dns_counts(upstream), dns_counts(stub)
                expected = Counter([event]), Counter([1 + tcp] if host in (STUB, "::1") and not intercepted else [])
                case = (active, uid, host, kind, qtype, zone, port)
                assert observed == expected, (case, observed, expected)
                ident, flags, questions, answers, _, _ = struct.unpack("!6H", reply[:12])
                assert ident == int.from_bytes(query[:2], "big") and flags & 0x820f == 0x8000, case
                assert (questions, answers) == (1, 1) and reply[12:].startswith(query[12:]), case
                assert reply.endswith(dns_record(port, qtype)), (case, reply)
            # Same caller and split domain, but the independent service owns the IP socket.
            query = dns_question(b"corp", qtype)
            with inside(HOST, UID, GID), socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.settimeout(6)
                client.connect(RESOLVER_IPC)
                client.sendall(bytes([kind == socket.SOCK_STREAM]) + query)
                reply = client.recv(4096)
            assert reply[:2] == query[:2] and reply[12:].startswith(query[12:])
            assert reply.endswith(dns_record(53, qtype)), (active, kind, qtype, reply)
            assert dns_counts(stub) == Counter(b"I")
            assert dns_counts(upstream) == Counter([1 if kind == socket.SOCK_DGRAM else 11])
    print(f"Delegated DNS IPC A/AAAA UDP+TCP: tun={active}, independent resolver UID preserved", flush=True)
    print(f"DNS A/AAAA UDP+TCP 53: tun={active}, split upstreams and UID/stub counts passed (IPv4 and ::1)", flush=True)


def dns_lease():
    entries = json.loads(nft("-j", "-a", "-n", "list", "ruleset"))["nftables"]
    table, = (item["table"]["name"] for item in entries if "table" in item
              and item["table"]["name"].startswith("cnxt_") and item["table"]["name"] != "cnxt_foreign")
    return table, [item["rule"] for item in entries if "rule" in item and item["rule"]["table"] == table]


def private_dns(logs):
    _, rules = dns_lease()
    endpoints = {expr["dnat"]["addr"]: expr["dnat"]["port"] for rule in rules
                 for expr in rule["expr"] if "dnat" in expr}
    assert endpoints.keys() == {"127.0.0.1", "::1"}, endpoints
    with inside(HOST, UID + 1, GID):
        for host, port in endpoints.items():
            for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                try:
                    dns_exchange(host, kind, dns_question(b"corp", 1), port)
                except (ConnectionRefusedError, ConnectionResetError, PermissionError):
                    continue
                raise AssertionError(("other UID reached private resolver", host, port, kind))
    assert all(not dns_counts(log) for log in logs)


def dns_faults(request, before, logs):
    for fault in ("missing-guard", "replaced-dnat", "lost-table", "replaced-table"):
        with worker() as (stream, _):
            stream.sendall(request)
            snapshot(stream)
            table, rules = dns_lease()
            if fault == "missing-guard":
                guard = next(rule for rule in rules if rule["chain"] == "private")
                nft("delete", "rule", "inet", table, "private", "handle", str(guard["handle"]))
            elif fault == "replaced-dnat":
                # Keep the rule handle and both DNAT statements, but redirect to a wrong port.
                rule = next(rule for rule in rules if any(expr.get("dnat", {}).get("addr") == "::1"
                                                          for expr in rule["expr"]))
                nft("replace", "rule", "inet", table, "stub", "handle", str(rule["handle"]),
                    f"meta skuid {UID} ip6 daddr ::1 meta l4proto {{ tcp, udp }} th dport 53 dnat ip6 to [::1]:25154")
            elif fault == "lost-table":
                nft("delete", "table", "inet", table)
            else:
                nft(f"delete table inet {table}; create table inet {table}; add chain inet {table} foreign")
            # No control requests: the periodic check itself must end the session.
            assert response(stream) == b"!session", fault
        if fault == "replaced-table":
            nft("list", "chain", "inet", table, "foreign")
            nft("delete", "table", "inet", table)
        restored(before)
        dns_traffic(logs, False)
        print(f"DNS lease recovery passed: {fault}", flush=True)


def traffic(log, allowed, uid=UID):
    with inside(HOST, uid, GID):
        for family, host in TARGETS:
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                token = os.urandom(24)
                with socket.socket(family, kind) as client:
                    client.settimeout(3 if allowed else 0.7)
                    try:
                        client.connect((host, PORT))
                        client.sendall(token)
                        data = client.recv(1024)
                    except (TimeoutError, ConnectionResetError, BrokenPipeError, ConnectionRefusedError):
                        if allowed:
                            raise
                        data = b""
                    assert data == (token if allowed else b""), "unexpected echo result"
                if allowed:
                    assert select.select([log], [], [], 1)[0] and os.read(log, 1) == b"!"
                else:
                    assert not select.select([log], [], [], 0.1)[0], "REJECT reached peer"


@contextlib.contextmanager
def activate(binary):
    # Keep the real sandbox, dynamic identity, socket activation and cleanup command.
    with tempfile.TemporaryDirectory(dir="/usr/libexec") as tmp, contextlib.ExitStack() as stack:
        os.chmod(tmp, 0o755)
        exe = Path(tmp) / "worker"
        shutil.copyfile(binary, exe)
        exe.chmod(0o755)
        # SocketGroup must resolve through NSS when systemd creates the socket.
        run("groupadd", "--gid", str(GID), NAME)
        stack.callback(run, "groupdel", NAME)
        stack.callback(run, "systemctl", "daemon-reload")
        for suffix in (".socket", "@.service"):
            text = Path("clashnext-tun" + suffix).read_text()
            text = text.replace("SocketGroup=clashnext-tun", f"SocketGroup={NAME}")
            text = text.replace("clashnext-tun", NAME).replace("/usr/libexec/clashnext-linux", str(exe))
            if suffix == "@.service":
                text += f"\nNetworkNamespacePath=/run/netns/{HOST}\n"
            unit = Path("/run/systemd/system") / (NAME + suffix)
            with unit.open("x") as out:
                stack.callback(unit.unlink)
                out.write(text)
        run("systemctl", "daemon-reload")
        stack.callback(run, "systemctl", "clean", "--what=state", NAME + "@cleanup.service")
        try:
            run("systemctl", "start", UNIT)
        except subprocess.CalledProcessError:
            subprocess.run(["journalctl", "-b", "--no-pager", "-u", UNIT])
            raise
        stack.callback(run, "systemctl", "stop", UNIT)
        meta = os.stat(SOCKET)
        assert (meta.st_uid, meta.st_gid, meta.st_mode & 0o777) == (0, GID, 0o660)
        try:
            yield
        except Exception:
            subprocess.run(["journalctl", "-b", "--no-pager", "-u", NAME + "@*.service"])
            raise


def idle():
    return run("systemctl", "show", UNIT, "-p", "NConnections", "--value") == "0"


def exact(stream, size):
    data = bytearray()
    while len(data) < size:
        part = stream.recv(size - len(data))
        assert part, (len(data), size)
        data.extend(part)
    return data


def frame(data):
    return struct.pack("!I", len(data)) + data


def response(stream):
    size, = struct.unpack("!I", exact(stream, 4))
    assert 0 < size <= 16 * 1024 * 1024
    return exact(stream, size)


def snapshot(stream, command=b""):
    if command:
        stream.sendall(command)
    snap = json.loads(response(stream))
    assert snap["status"] == "ok" and snap["origin"] == "live_runtime"
    assert snap["takeover"]["tun_active"] and snap["takeover"]["mode"] == "tun"
    assert snap["takeover"]["dns_enabled"]
    return snap


def headers(stream, op, **fields):
    request = json.dumps(dict(op=op, **fields)).encode()
    assert len(request) <= 512
    stream.sendall(b"P" + frame(request))
    result = json.loads(response(stream))
    if result["status"] == "exported":
        assert op == "export" and set(result) == {"status", "packets", "pcap_hex"}
    else:
        assert set(result) <= {"status", "revision", "packets", "reason"}
    return result


def network_control(stream, op, previous=None, expected="ok"):
    request = {"op": op}
    if previous is not None:
        request["revision"] = previous["revision"]
    stream.sendall(b"N" + frame(json.dumps(request).encode()))
    result = json.loads(response(stream))
    assert result["status"] == expected
    if expected != "ok":
        assert set(result) == {"status"}
        return
    assert set(result) == {"status", "revision", "kill_switch", "kill_switch_tripped",
                           "health_probes", "dns_enabled", "dns_mode", "sniff_enabled"}
    if previous is not None:
        assert result["revision"] != previous["revision"]
    live = snapshot(stream, b"S")
    for key in ("kill_switch", "kill_switch_tripped", "dns_enabled", "dns_mode", "sniff_enabled"):
        assert result[key] == live["takeover"][key], key
    assert result["health_probes"] is live["capabilities"]["health_probes"]
    return result


def measurement(stream, op, previous=None, expected="ok", **fields):
    if previous is not None:
        fields["revision"] = previous["revision"]
    request = json.dumps(dict(op=op, **fields)).encode()
    assert len(request) <= 4096
    stream.sendall(b"B" + frame(request))
    reply = json.loads(response(stream))
    assert reply["status"] == expected
    if expected != "ok":
        assert set(reply) == {"status"}
    return reply


def worker_measurements(stream, sink):
    assert dns_query(stream, "", "tun-measurements-v1") == {"tun_measurements": True}
    idle = measurement(stream, "status")
    assert idle["phase"] == "idle" and not select.select([sink], [], [], 0)[0]
    url = f"http://127.0.0.1:{sink.getsockname()[1]}/private"
    active = measurement(stream, "begin", idle, all=True, url=url, timeout_ms=30000)
    assert active["phase"] == "running" and active["total"] == 1
    with sink.accept()[0] as peer:
        peer.settimeout(3)
        assert exact(peer, 3) == b"\x05\x01\x00"
        measurement(stream, "cancel", idle, "conflict")
        stopped = measurement(stream, "cancel", active)
        assert stopped["phase"] == "cancelled" and stopped["completed"] == 0
        assert not peer.recv(1), "manual cancellation left the handshake open"
    measurement(stream, "report", stopped, "conflict")
    direct = measurement(stream, "begin", stopped, target="DIRECT", url=url, exit_url=url)
    for body in (b"", b"203.0.113.10"):
        with sink.accept()[0] as peer:
            peer.settimeout(3)
            data = bytearray()
            while b"\r\n\r\n" not in data:
                part = peer.recv(2048)
                assert part and len(data) < 4096
                data.extend(part)
            assert data.startswith(b"GET /private HTTP/1.1\r\n")
            peer.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                         str(len(body)).encode() + b"\r\n\r\n" + body)
    wait_for(lambda: measurement(stream, "status")["phase"] == "complete")
    finished = measurement(stream, "status")
    assert finished["revision"] == direct["revision"] and finished["completed"] == 1
    reading = finished["results"][0]
    assert reading["exit_ip"] == body.decode() and reading["name"] == "DIRECT"
    assert reading["result"] == "ok" and reading["exit_observed"] is True
    assert all(type(reading[k]) is int for k in ("delay_ms", "handshake_ms"))
    sample = {k: reading[k] for k in ("index", "result", "delay_ms", "handshake_ms", "exit_observed")}
    assert measurement(stream, "report", finished) == {"status": "ok", "report": {
        "schema_version": 1, "kind": "latency", "phase": "complete", "total": 1,
        "completed": 1, "exit_requested": True, "samples": [sample]}}
    assert measurement(stream, "clear", finished)["phase"] == "idle"
    measurement(stream, "report", finished, "conflict")
    return finished


def worker_network_controls(before):
    # The worker, loopback SOCKS sink and both sessions live in HOST without
    # an uplink. Leave the handshake pending to observe real cancellation.
    with inside(HOST, UID, GID):
        sink = socket.socket()
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(3)
        sink.listen()
    with sink:
        source = DNS_PROFILE + f"""
sniffer: {{enable: true, protocols: [http]}}
proxies:
  - {{name: local, type: socks5, server: 127.0.0.1, port: {sink.getsockname()[1]}}}
proxy-groups:
  - {{name: auto, type: url-test, proxies: [local], url: 'http://127.0.0.1:8080/check', interval: 60}}
rules: ['MATCH,auto']
""".encode()
        hello = b"\0" + frame(source) + frame(b'["rule",[],null]')
        with worker() as (stream, _):
            stream.sendall(hello)
            assert not snapshot(stream)["capabilities"]["health_probes"]
            assert dns_query(stream, "", "tun-network-controls-v1") == {"tun_network_controls": True}
            initial = network_control(stream, "status")
            assert initial["dns_mode"] == "redir-host" and initial["sniff_enabled"]
            assert not initial["kill_switch"] and not initial["kill_switch_tripped"]
            armed = network_control(stream, "arm", initial)
            assert armed["kill_switch"] and not armed["kill_switch_tripped"]
            network_control(stream, "start", initial, "conflict")
            assert not select.select([sink], [], [], 0)[0]
            active = network_control(stream, "start", armed)
            assert active["health_probes"] and active["kill_switch"]
            with sink.accept()[0] as peer:
                peer.settimeout(3)
                assert exact(peer, 3) == b"\x05\x01\x00"
                stopped = network_control(stream, "stop", active)
                assert not stopped["health_probes"] and stopped["kill_switch"]
                assert not peer.recv(1), "stop did not cancel the inflight probe"
            off = network_control(stream, "disarm", stopped)
            assert not off["kill_switch"] and not off["health_probes"]
            measured = worker_measurements(stream, sink)
            last = network_control(stream, "start", off)
            assert last["health_probes"]
            with sink.accept()[0] as peer:
                peer.settimeout(3)
                assert exact(peer, 3) == b"\x05\x01\x00"
                stream.sendall(b"Z")
                assert response(stream) == b"released" and not peer.recv(1)
        restored(before)
        with worker() as (stream, _):
            stream.sendall(hello)
            assert not snapshot(stream)["capabilities"]["health_probes"]
            network_control(stream, "start", last, "conflict")
            measurement(stream, "report", measured, "conflict")
            assert measurement(stream, "status")["phase"] == "idle"
            fresh = network_control(stream, "status")
            assert not fresh["health_probes"] and fresh["revision"] != last["revision"]
            assert not select.select([sink], [], [], 0)[0]
            stream.sendall(b"X")
        restored(before)
    print("MEASUREMENTS_LINUX_TUN all=started cancel=peer-eof stale=refused "
          "exit=observed report=allowlist clear=revoked", flush=True)
    print("NETWORK_CONTROLS_LINUX_TUN guard=arm-disarm dns=redir-host sniff=on "
          "probes=loopback-stop-release stale=refused reconnect=off", flush=True)


def private_headers(stream, log):
    # Same socket, dynamic worker, actual adapter and isolated echo peers as
    # the route regression. Never put endpoints, revisions or PCAP in evidence.
    assert dns_query(stream, "", "tun-headers-v1") == {"tun_headers": True}
    idle = headers(stream, "status")
    assert idle["status"] == "idle" and idle["packets"] == 0
    target = dict(peer=TARGETS[0][1], port=PORT, protocol="udp", direction="both")
    for bad in (dict(direction="all"), dict(port=0), dict(port=65536), dict(protocol="any"),
                dict(peer="*"), dict(interface="any"), dict(output="capture")):
        assert headers(stream, "start", revision=idle["revision"], **(target | bad))["status"] == "invalid"
    recording = headers(stream, "start", revision=idle["revision"], **target)
    assert recording["status"] == "recording" and recording["revision"] != idle["revision"]
    revision = recording["revision"]
    assert headers(stream, "stop", revision=idle["revision"])["status"] == "conflict"
    assert headers(stream, "export", revision=revision)["status"] == "conflict"
    traffic(log, True, UID + 1)
    assert headers(stream, "status")["packets"] == 0
    # Leave a status read incomplete while both families and transports pass.
    # Only this UID's matching outbound datagram and reply may be present.
    request = frame(b'{"op":"status"}')
    stream.sendall(b"P" + request[:2])
    traffic(log, True)
    stream.sendall(request[2:])
    current = json.loads(response(stream))
    assert current["status"] == "recording" and current["packets"] == 2
    assert current["revision"] == revision and "pcap_hex" not in current
    stopped = headers(stream, "stop", revision=revision)
    assert stopped["status"] == "stopped" and stopped["reason"] == "user"
    export = headers(stream, "export", revision=stopped["revision"])
    assert export["status"] == "exported" and export["packets"] == 2
    data = bytes.fromhex(export["pcap_hex"])
    assert len(data) == 24 + 2 * (16 + 28)
    assert struct.unpack_from("<IHHIIII", data) == (0xa1b2c3d4, 2, 4, 0, 0, 60, 101)
    for incoming in (False, True):
        offset = 24 + 44 * incoming
        assert struct.unpack_from("<II", data, offset + 8) == (28, 52)
        packet = data[offset + 16:offset + 44]
        assert packet[0] == 0x45 and packet[9] == 17
        address = packet[12:16] if incoming else packet[16:20]
        assert address == socket.inet_aton(target["peer"])
        assert struct.unpack_from("!H", packet, 20 if incoming else 22)[0] == PORT
    public = snapshot(stream, b"S")
    assert not public["capabilities"]["requests"] and not public.get("requests")
    assert revision not in json.dumps(public) and "pcap_hex" not in json.dumps(public)
    cleared = headers(stream, "clear", revision=stopped["revision"])
    assert cleared["status"] == "idle" and cleared["packets"] == 0 and cleared["revision"] != revision
    assert headers(stream, "export", revision=revision)["status"] == "conflict"
    empty = headers(stream, "start", revision=cleared["revision"], **target)
    stopped = headers(stream, "stop", revision=empty["revision"])
    assert stopped["packets"] == 0 and headers(stream, "export", revision=stopped["revision"])["status"] == "conflict"
    assert headers(stream, "clear", revision=stopped["revision"])["status"] == "idle"
    print("TUN_HEADERS_LINUX_NETNS scope=uid filters=passed headers=2 payload=absent stale=refused empty=refused", flush=True)


def private_requests(stream, log):
    def exchange():
        with inside(HOST, UID, GID), socket.create_connection((TARGETS[0][1], PORT), timeout=4) as client:
            client.sendall(b"GET /private HTTP/1.1\r\nHost: hidden.test\r\nUser-Agent: private-agent\r\n\r\n")
            assert exact(client, len(HTTP_RESPONSE)) == HTTP_RESPONSE
        assert select.select([log], [], [], 1)[0] and os.read(log, 1) == b"!"

    exchange()
    assert not snapshot(stream, b"S").get("requests")
    started = snapshot(stream, b"+")
    assert started["capabilities"]["requests"] and not started.get("requests")
    exchange()
    sample = snapshot(stream, b"S")
    item, = sample["requests"]
    assert item["protocol"] == "http" and item["method"] == "GET" and item["status"] == 404
    assert item["chains"][0] == "DIRECT" and item["chains"][1].startswith("GROUP-")
    assert all(marker not in json.dumps(item) for marker in ("private", "hidden.test", "Local policy"))
    stopped = snapshot(stream, b"-")
    assert not stopped["capabilities"]["requests"] and not stopped.get("requests")
    assert not snapshot(stream, b"+").get("requests")
    assert not snapshot(stream, b"-")["capabilities"]["requests"]
    print("Private TUN requests: consent, 404 metadata, anonymous chain, stop and re-grant verified", flush=True)


def connect(uid=UID, gid=GID):
    wait_for(idle)
    with inside(HOST, uid, gid):
        stream = socket.socket(socket.AF_UNIX)
        stream.settimeout(10)
        stream.connect(SOCKET)
    return stream


@contextlib.contextmanager
def worker(uid=UID):
    with connect(uid=uid) as stream:
        assert exact(stream, 4) == b"CNT4"
        unit = run("systemctl", "list-units", "--state=running", "--no-legend", "--plain",
                   NAME + "@*.service").split()[0]
        pid = int(run("systemctl", "show", unit, "-p", "MainPID", "--value"))
        assert pid > 1 and os.path.samefile(f"/proc/{pid}/ns/net", f"/run/netns/{HOST}")
        status = Path(f"/proc/{pid}/status").read_text().splitlines()
        assert int(next(line for line in status if line.startswith("Uid:")).split()[2]) not in (0, uid)
        yield stream, pid
    wait_for(idle)


def routes():
    return tuple(ip("-N", family, *args) for family in ("-4", "-6")
                 for args in (("rule", "show"), ("route", "show", "table", "all"))) + (
                     nft("-n", "-a", "list", "ruleset"),)


def restored(before):
    assert routes() == before, routes()
    assert "cnxt0" not in ip("link", "show")


def dns_query(stream, *args):
    stream.sendall(b"Q" + frame(json.dumps(args).encode()))
    return json.loads(response(stream))


def diagnostics(stream, log, dns_logs):
    upstream, stub = dns_logs
    pool = snapshot(stream)["takeover"]["fake_ip_pool"]
    assert network_control(stream, "status")["dns_mode"] == "fake-ip"
    # Deliberately leave a query frame incomplete until the TUN has forwarded
    # TCP and UDP in both families. Blocking the pump would deadlock this test.
    stream.sendall(b"Q\0\0")
    traffic(log, True)
    stream.sendall(frame(b'["inspect.corp.test","AAAA"]')[2:])
    v6 = json.loads(response(stream))
    assert v6["source"] == "nameserver_policy" and v6["addresses"] == ["2001:db8::3"], v6
    assert v6["type"] == "AAAA" and v6["ttl"] == 0 and v6["fake_ip"] is None
    assert dns_counts(upstream) == Counter([3]) and not dns_counts(stub)
    name = "inspect.main.test"
    v4 = dns_query(stream, name, "A")
    assert v4["source"] == "upstream" and v4["addresses"] == ["192.0.2.2"], v4
    assert v4["status"] == "ok" and v4["elapsed_ms"] >= 0 and v4["fake_ip"] is None
    assert dns_counts(upstream) == Counter([2]) and not dns_counts(stub)
    assert dns_query(stream, name, "A", "127.0.0.53:53")["status"] == "invalid_query"
    assert dns_query(stream, name, "reverse")["status"] == "invalid_query"
    assert dns_query(stream, "198.18.0.1", "reverse")["domain"] is None
    assert snapshot(stream, b"S")["takeover"]["fake_ip_pool"] == pool
    # Only normal intercepted DNS traffic may create this mapping.
    question = b"\x07inspect\x04main\x04test\0" + struct.pack("!HH", 1, 1)
    query = os.urandom(2) + struct.pack("!5H", 0x100, 1, 0, 0, 0) + question
    with inside(HOST, UID, GID):
        packet = dns_exchange(DNS_PEER, socket.SOCK_DGRAM, query)
    fake = socket.inet_ntop(socket.AF_INET, packet[-4:])
    reverse = dns_query(stream, fake, "reverse")
    assert reverse["domain"] == name and reverse["source"] == "fake_ip_pool", reverse
    assert not dns_counts(upstream) and not dns_counts(stub)
    real = dns_query(stream, name, "A")
    assert real["fake_ip"] == fake and real["addresses"] == ["192.0.2.2"]
    assert dns_counts(upstream) == Counter([2]) and not dns_counts(stub)
    used = snapshot(stream, b"S")["takeover"]["fake_ip_pool"]
    assert used["ipv4_used"] == pool["ipv4_used"] + 1 and used["ipv6_used"] == pool["ipv6_used"]
    assert dns_query(stream, "", "clear-upstreams")["upstreams_cleared"]
    cleared = snapshot(stream, b"S")
    assert cleared["dns_cache_entries"] == 0 and cleared["takeover"]["fake_ip_pool"] == used
    assert dns_query(stream, fake, "reverse")["domain"] == name
    print("Worker DNS diagnostics: split A/AAAA, read-only Fake-IP and concurrent TUN passed", flush=True)


def exercise(log, dns_logs):
    try:
        connect(gid=GID + 1).close()
        raise AssertionError("non-member connected")
    except PermissionError:
        pass
    with connect(uid=0) as root:
        assert not root.recv(1), "root accepted"
    traffic(log, True)
    nft("create table inet cnxt_foreign; add chain inet cnxt_foreign unrelated")
    before = routes()
    dns_traffic(dns_logs, False)
    profile = Path("default.yaml").read_bytes() + DNS_PROFILE
    def start(source, mtu=None):
        settings = json.dumps(["rule", [["Local policy", "DIRECT"]], mtu]).encode()
        return b"\0" + frame(source) + frame(settings)

    request = start(profile)
    duplicate = b"\0" + frame(profile) + frame(b'["rule",[["Local policy","REJECT"],["Local policy","DIRECT"]],null]')
    for invalid, expected in ((b"\0\xff\xff\xff\xff", b"!protocol"), (duplicate, b"!profile"),
                              (start(profile, 1280), b"!profile"),
                              (request.replace(b"DIRECT\"", b"ABSENT\""), b"!profile")):
        with worker() as (stream, _):
            stream.sendall(invalid)
            assert response(stream) == expected
        restored(before)
    switches = ("auto-route", "auto-detect-interface", "strict-route")
    for disabled in (*((key,) for key in switches), switches, switches[1:]):
        fields = ", ".join(f"{key}: false" for key in reversed(disabled))
        source = profile + f"\ntun: {{{fields}}}\n# private-marker\n".encode()
        with worker() as (stream, _):
            stream.sendall(start(source))
            assert response(stream) == f"!tun.{disabled[0]}".encode()
        restored(before)
    print("TUN route requirements: each disabled switch and precedence rejected, dual-stack routes and DNS unchanged", flush=True)
    worker_network_controls(before)
    for family, args in (("-4", ("rule", "pref", "10901", "lookup", "main")),
                         ("-6", ("route", "blackhole", "2001:db8:99::/64", "table", "40901")),
                         # The local table wins the second lookup only after both rules have been added.
                         ("-6", ("addr", "2001:db8::1/128", "dev", "lo", "nodad"))):
        ip(family, args[0], "add", *args[1:])
        foreign = routes()
        with worker() as (stream, _):
            stream.sendall(request)
            assert response(stream) == b"!network"
        restored(foreign)
        ip(family, args[0], "del", *args[1:])
    restored(before)
    with worker() as (stream, _):
        fake_profile = profile.replace(b"redir-host", b"fake-ip")
        fake_profile += b"\ntun: {auto-route: true, auto-detect-interface: true, strict-route: true}\n"
        stream.sendall(start(fake_profile))
        diagnostics(stream, log, dns_logs)
        stream.sendall(b"X")
    restored(before)
    for mtu in (1280, 9000):
        with worker() as (stream, _):
            source = profile + f"\ntun: {{mtu: {mtu}}}\nsniffer: {{enable: true, protocols: [http]}}\n".encode()
            stream.sendall(start(source, mtu))
            assert snapshot(stream)["takeover"]["sniff_enabled"]
            assert json.loads(ip("-j", "link", "show", "cnxt0"))[0]["mtu"] == mtu
            traffic(log, True)
            ip("link", "set", "dev", "cnxt0", "mtu", "1500")
            assert response(stream) == b"!session"
        restored(before)
        print(f"TUN MTU {mtu}, sniffer, dual-stack traffic and MTU drift recovery passed", flush=True)
    recorded = None
    previous_capture = None
    for stop in ("normal", "eof", "bad-control", "lost-route", "kill"):
        with worker() as (stream, pid):
            stream.sendall(request)
            first = snapshot(stream)
            assert not first["capabilities"]["requests"] and not first.get("requests")
            if previous_capture is not None:
                fresh = headers(stream, "status")
                assert fresh["status"] == "idle" and fresh["revision"] != previous_capture
                assert headers(stream, "export", revision=previous_capture)["status"] == "conflict"
            if recorded:
                daily = first["traffic"]["daily"]
                saved = next(day for day in daily["days"] if day["date"] == recorded["date"])
                assert daily["persisted"] and saved["downloaded"] >= recorded["downloaded"]
            assert first["mode"] == "rule" and first["groups"]["Local policy"]["now"] == "DIRECT"
            assert "tun" in ip("-d", "link", "show", "cnxt0")
            assert json.loads(ip("-j", "link", "show", "cnxt0"))[0]["mtu"] == 1500
            for _, host in TARGETS:
                assert "dev cnxt0" in ip("route", "get", host, "uid", str(UID))
                assert "dev uplink" in ip("route", "get", host, "uid", str(UID + 1))
            traffic(log, True)
            if stop in ("normal", "kill"):
                dns_traffic(dns_logs, True)
            if stop == "normal":
                private_headers(stream, log)
                private_requests(stream, log)
                private_dns(dns_logs)
                active = snapshot(stream, b"S")
                assert active["counts"]["direct_connections"] >= 2
                recorded = active["traffic"]["daily"]
                assert recorded["persisted"] and recorded["downloaded"] > 0
                blocked = snapshot(stream, b"M" + frame(b'["Local policy","REJECT"]'))
                assert blocked["groups"]["Local policy"]["now"] == "REJECT"
                traffic(log, False)
                assert snapshot(stream, b"S")["counts"]["rejected_connections"] > 0
                traffic(log, True, UID + 1)
                assert snapshot(stream, b"D")["mode"] == "direct"
                traffic(log, True)
                assert snapshot(stream, b"G")["mode"] == "global"
                assert snapshot(stream, b"R")["mode"] == "rule"
                restored_mode = snapshot(stream, b"S")
                assert restored_mode["mode"] == "rule"
                assert restored_mode["groups"]["Local policy"]["now"] == "REJECT"
                traffic(log, False)
                stream.sendall(b"X")
            elif stop == "eof":
                assert snapshot(stream, b"+")["capabilities"]["requests"]
                idle_capture = headers(stream, "status")
                active_capture = headers(stream, "start", revision=idle_capture["revision"], peer=TARGETS[1][1],
                                         protocol="tcp", direction="out", port=PORT)
                assert active_capture["status"] == "recording"
                previous_capture = active_capture["revision"]
            elif stop == "lost-route":
                ip("-6", "route", "del", "default", "dev", "cnxt0", "table", "40901")
                assert response(stream) == b"!session"
            elif stop == "kill":
                os.kill(pid, signal.SIGKILL)  # No manual cleanup: only systemd can recover the rules.
            elif stop == "bad-control":
                stream.sendall(b"M" + frame(b'["Local policy","invalid"]'))
                assert response(stream) == b"!session"
        restored(before)
        traffic(log, True)
        if stop in ("normal", "kill"):
            dns_traffic(dns_logs, False)
        print(f"IPv4+IPv6 TCP/UDP and recovery passed: {stop}", flush=True)
    with worker(UID + 1) as (stream, _):
        stream.sendall(request)
        separate = snapshot(stream)["traffic"]["daily"]
        assert separate["persisted"] and separate["downloaded"] == separate["uploaded"] == 0
        assert not separate["routes"]
        stream.sendall(b"X")
    restored(before)
    dns_faults(request, before, dns_logs)

    # Do not wait for systemd cleanup before checking the receipt: another
    # takeover can start as soon as the desktop reads this frame.
    with worker() as (stream, _):
        stream.sendall(request)
        snapshot(stream)
        dns_lease()
        stream.sendall(b"Z")
        assert response(stream) == b"released"
        restored(before)
    # A read-only probe after a lost reply must refuse both an orphan route
    # and a replaced DNS table, without modifying either of them.
    orphan = "cnxt_" + os.urandom(16).hex()
    ip("-6", "route", "add", "blackhole", "2001:db8:99::/64", "table", "40901")
    for residue in ("route", "dns", None):
        expected = routes()
        with worker() as (stream, _):
            stream.sendall(b"Z")
            assert response(stream) == (b"!network" if residue else b"released"), residue
        restored(expected)
        if residue == "route":
            ip("-6", "route", "del", "blackhole", "2001:db8:99::/64", "table", "40901")
            nft("create", "table", "inet", orphan)
        elif residue == "dns":
            nft("delete", "table", "inet", orphan)
    restored(before)
    print("TUN handoff: dual-stack and DNS restored before receipt, read-only residue rejection and recovery passed", flush=True)


if __name__ == "__main__":
    assert os.geteuid() == 0 and Path("/dev/net/tun").is_char_device() and __debug__
    with contextlib.ExitStack() as resources:
        network(resources)
        events = resources.enter_context(fixture(PEER, echo_server))
        upstream = resources.enter_context(fixture(PEER, dns_server))
        stub = resources.enter_context(fixture(HOST, lambda log: dns_server(log, stub=True)))
        with activate(sys.argv[1]):
            exercise(events, (upstream, stub))
