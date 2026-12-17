"""Ubuntu 24.04 Actions only: exercise the shipped worker and its real ExecStopPost."""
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


def run(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def ip(*args, ns=HOST):
    return run("ip", "-n", ns, *args)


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
                    conn.sendall(conn.recv(1024))
            else:
                payload, addr = server.recvfrom(1024)
                server.sendto(payload, addr)


@contextlib.contextmanager
def echo():
    log, writer = os.pipe()
    with inside(PEER):
        child = os.fork()
        if child == 0:
            try:
                os.close(log)
                echo_server(writer)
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
                    assert data == (token if allowed else b""), (host, kind, data)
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


def connect(uid=UID, gid=GID):
    wait_for(idle)
    with inside(HOST, uid, gid):
        stream = socket.socket(socket.AF_UNIX)
        stream.settimeout(10)
        stream.connect(SOCKET)
    return stream


@contextlib.contextmanager
def worker():
    with connect() as stream:
        assert exact(stream, 4) == b"CNT1"
        unit = run("systemctl", "list-units", "--state=running", "--no-legend", "--plain",
                   NAME + "@*.service").split()[0]
        pid = int(run("systemctl", "show", unit, "-p", "MainPID", "--value"))
        assert pid > 1 and os.path.samefile(f"/proc/{pid}/ns/net", f"/run/netns/{HOST}")
        status = Path(f"/proc/{pid}/status").read_text().splitlines()
        assert int(next(line for line in status if line.startswith("Uid:")).split()[2]) not in (0, UID)
        yield stream, pid
    wait_for(idle)


def routes():
    return tuple(ip("-N", family, *args) for family in ("-4", "-6")
                 for args in (("rule", "show"), ("route", "show", "table", "all")))


def restored(before):
    assert routes() == before, routes()
    assert "cnxt0" not in ip("link", "show")


def exercise(log):
    try:
        connect(gid=GID + 1).close()
        raise AssertionError("non-member connected")
    except PermissionError:
        pass
    with connect(uid=0) as root:
        assert not root.recv(1), "root accepted"
    traffic(log, True)
    before = routes()
    request = b"\0" + frame(Path("default.yaml").read_bytes()) + frame(b'["rule",[["Local policy","DIRECT"]]]')
    for invalid, expected in ((b"\0\xff\xff\xff\xff", b"!protocol"),
                              (request.replace(b"DIRECT\"", b"ABSENT\""), b"!profile")):
        with worker() as (stream, _):
            stream.sendall(invalid)
            assert response(stream) == expected
        restored(before)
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
    for stop in ("normal", "eof", "bad-control", "lost-route", "kill"):
        with worker() as (stream, pid):
            stream.sendall(request)
            first = snapshot(stream)
            assert first["mode"] == "rule" and first["groups"]["Local policy"]["now"] == "DIRECT"
            assert "tun" in ip("-d", "link", "show", "cnxt0")
            for _, host in TARGETS:
                assert "dev cnxt0" in ip("route", "get", host, "uid", str(UID))
                assert "dev uplink" in ip("route", "get", host, "uid", str(UID + 1))
            traffic(log, True)
            if stop == "normal":
                active = snapshot(stream, b"S")
                assert active["counts"]["direct_connections"] >= 2
                blocked = snapshot(stream, b"M" + frame(b'["Local policy","REJECT"]'))
                assert blocked["groups"]["Local policy"]["now"] == "REJECT"
                traffic(log, False)
                assert snapshot(stream, b"S")["counts"]["rejected_connections"] > 0
                traffic(log, True, UID + 1)
                assert snapshot(stream, b"D")["mode"] == "direct"
                traffic(log, True)
                stream.sendall(b"X")
            elif stop == "lost-route":
                ip("-6", "route", "del", "default", "dev", "cnxt0", "table", "40901")
                time.sleep(3.2)
                stream.sendall(b"S")
                assert response(stream) == b"!session"
            elif stop == "kill":
                os.kill(pid, signal.SIGKILL)  # No manual cleanup: only systemd can recover the rules.
            elif stop == "bad-control":
                stream.sendall(b"M" + frame(b'["Local policy","invalid"]'))
                assert response(stream) == b"!session"
        restored(before)
        traffic(log, True)
        print(f"IPv4+IPv6 TCP/UDP and recovery passed: {stop}", flush=True)


if __name__ == "__main__":
    assert os.geteuid() == 0 and Path("/dev/net/tun").is_char_device() and __debug__
    with contextlib.ExitStack() as resources:
        network(resources)
        with echo() as events, activate(sys.argv[1]):
            exercise(events)
