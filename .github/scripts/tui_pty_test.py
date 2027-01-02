#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Verify `cn cui` and `cn tui` over real Linux PTY and Windows ConPTY."""

from __future__ import annotations

import http.client
import json
import os
import queue
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

LOOPBACK = "127.0.0.1"
TIMEOUT = 15.0
F1 = b"\x1bOP"  # SS3, supported by xterm and ConPTY
F9 = b"\x1b[20~"
RECIPE = b"\x12"  # Ctrl+R
TEMPLATE = b"\x14"  # Ctrl+T
FULL_PROFILE = b"\x10"  # Ctrl+P
F11 = b"\x1b[23~"
NETWORK = b"\x05"  # Ctrl+E


def serve_tagged_socks5(listener: socket.socket, tag: bytes, stop_event: threading.Event,
                        session_probe: threading.Event, batch_started: threading.Event,
                        batch_closed: threading.Event) -> None:
    listener.settimeout(0.2)
    while not stop_event.is_set():
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break

        def handle(sock: socket.socket) -> None:
            with sock:
                sock.settimeout(TIMEOUT)
                try:
                    greet = sock.recv(2)
                    if len(greet) < 2:
                        return
                    _ = sock.recv(greet[1])
                    sock.sendall(b"\x05\x00")
                    hdr = sock.recv(4)
                    if len(hdr) < 4 or hdr[1] != 1:
                        return
                    atyp = hdr[3]
                    if atyp == 1:
                        _ = sock.recv(6)
                    elif atyp == 3:
                        ln = sock.recv(1)[0]
                        _ = sock.recv(ln + 2)
                    elif atyp == 4:
                        _ = sock.recv(18)
                    else:
                        return
                    sock.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                    while True:
                        b = sock.recv(1)
                        if not b:
                            break
                        if b == b'G':
                            # The proxy's HTTP probes terminate here, never on the public network.
                            with sock.makefile('rb') as request:
                                line = b + request.readline(512)
                                while request.readline(512) not in (b'', b'\r\n'):
                                    pass
                                if line.startswith(b'GET /session-private '):
                                    session_probe.set()
                                    sock.sendall(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
                                    return
                                if line.startswith(b'GET /batch-hold '):
                                    batch_started.set()
                                    try:
                                        if request.read(1) == b'':
                                            batch_closed.set()
                                    except ConnectionResetError:
                                        batch_closed.set()
                                    return
                                if line.startswith(b'GET /batch-exit '):
                                    ip = b'203.0.113.45'
                                    sock.sendall(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: '
                                                 + str(len(ip)).encode() + b'\r\n\r\n' + ip)
                                    return
                                if line.startswith(b'GET /ok '):
                                    sock.sendall(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
                                elif line.startswith(b'GET /wait '):
                                    request.read(1)  # EOF when the probe deadline closes the stream.
                            return
                        sock.sendall(tag + b)
                except OSError:
                    return

        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def open_socks5_stream(proxy_port: int, host: str, dst_port: int) -> socket.socket:
    sock = socket.create_connection((LOOPBACK, proxy_port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)
    sock.sendall(b"\x05\x01\x00")
    assert sock.recv(2) == b"\x05\x00"
    host_b = host.encode("ascii")
    req = bytes([5, 1, 0, 3, len(host_b)]) + host_b + dst_port.to_bytes(2, "big")
    sock.sendall(req)
    rep = sock.recv(10)
    assert len(rep) == 10 and rep[1] == 0
    return sock


def control_call(ctrl_port: int, payload: dict) -> dict:
    with socket.create_connection((LOOPBACK, ctrl_port), timeout=TIMEOUT) as sock:
        sock.settimeout(TIMEOUT)
        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        with sock.makefile("r", encoding="utf-8") as reader:
            return json.loads(reader.readline())


def terminal_env(colors: dict[str, str] | None) -> dict[str, str]:
    env = dict(os.environ)
    if sys.platform != "win32":
        env["TERM"] = "xterm-256color"
    if colors is not None:
        for key in ("NO_COLOR", "COLORTERM", "COLORFGBG"):
            env.pop(key, None)
        env.update(colors)
    return env


class PosixPtySession:
    def __init__(self, argv: list[str], cols: int = 120, rows: int = 36, *,
                 colors: dict[str, str] | None = None) -> None:
        import fcntl
        import pty
        import termios

        master_fd, slave_fd = pty.openpty()
        winsz = struct.pack("HHHH", rows, cols, 0, 0)
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsz)
        self.proc = subprocess.Popen(
            argv,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=terminal_env(colors),
            close_fds=True,
        )
        os.close(slave_fd)
        self.master_fd = master_fd
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._closed = False
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()

    def _pump(self) -> None:
        while True:
            try:
                chunk = os.read(self.master_fd, 4096)
                if not chunk:
                    break
                with self._lock:
                    self._buf.extend(chunk)
            except OSError:
                break

    def output_text(self) -> str:
        with self._lock:
            return self._buf.decode("utf-8", errors="replace")

    def wait_for(self, needle: str, timeout: float = TIMEOUT) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            txt = self.output_text()
            if needle in txt:
                return txt
            if self.proc.poll() is not None:
                time.sleep(0.05)
                txt = self.output_text()
                if needle in txt:
                    return txt
                break
            time.sleep(0.04)
        raise AssertionError(f"Timed out waiting for {needle!r}; got:\n{self.output_text()[-1200:]}")

    def send(self, data: bytes) -> None:
        os.write(self.master_fd, data)

    def resize(self, cols: int, rows: int) -> None:
        import fcntl
        import termios

        winsz = struct.pack("HHHH", rows, cols, 0, 0)
        with self._lock:
            fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, winsz)
            # Ratatui repaints on resize. Never replay wide rows into a narrower grid.
            self._buf.clear()

    def wait_exit(self, timeout: float = TIMEOUT) -> int:
        rc = self.proc.wait(timeout=timeout)
        self.close()
        return rc

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            if self.proc.poll() is None:
                self.proc.kill()
            try:
                os.close(self.master_fd)
            except OSError:
                pass


class WindowsConPtySession:
    def __init__(self, argv: list[str], cols: int = 120, rows: int = 36, *,
                 colors: dict[str, str] | None = None) -> None:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._k32 = kernel32

        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        class STARTUPINFOW(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("lpReserved", wintypes.LPWSTR),
                ("lpDesktop", wintypes.LPWSTR),
                ("lpTitle", wintypes.LPWSTR),
                ("dwX", wintypes.DWORD),
                ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD),
                ("dwYSize", wintypes.DWORD),
                ("dwXCountChars", wintypes.DWORD),
                ("dwYCountChars", wintypes.DWORD),
                ("dwFillAttribute", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD),
                ("cbReserved2", wintypes.WORD),
                ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
                ("hStdInput", wintypes.HANDLE),
                ("hStdOutput", wintypes.HANDLE),
                ("hStdError", wintypes.HANDLE),
            ]

        class STARTUPINFOEXW(ctypes.Structure):
            _fields_ = [
                ("StartupInfo", STARTUPINFOW),
                ("lpAttributeList", ctypes.c_void_p),
            ]

        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("hProcess", wintypes.HANDLE),
                ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD),
                ("dwThreadId", wintypes.DWORD),
            ]

        self._COORD = COORD
        in_read = wintypes.HANDLE()
        in_write = wintypes.HANDLE()
        out_read = wintypes.HANDLE()
        out_write = wintypes.HANDLE()
        assert kernel32.CreatePipe(ctypes.byref(in_read), ctypes.byref(in_write), None, 0)
        assert kernel32.CreatePipe(ctypes.byref(out_read), ctypes.byref(out_write), None, 0)

        hpc = ctypes.c_void_p()
        CreatePseudoConsole = kernel32.CreatePseudoConsole
        CreatePseudoConsole.argtypes = [COORD, wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        CreatePseudoConsole.restype = ctypes.c_long
        hr = CreatePseudoConsole(COORD(cols, rows), in_read, out_write, 0, ctypes.byref(hpc))
        assert hr == 0, f"CreatePseudoConsole failed: 0x{hr & 0xffffffff:08x}"
        kernel32.CloseHandle(in_read)
        kernel32.CloseHandle(out_write)

        size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        attr_buf = ctypes.create_string_buffer(size.value)
        assert kernel32.InitializeProcThreadAttributeList(attr_buf, 1, 0, ctypes.byref(size))

        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
        UpdateProcThreadAttribute = kernel32.UpdateProcThreadAttribute
        UpdateProcThreadAttribute.argtypes = [
            ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p
        ]
        UpdateProcThreadAttribute.restype = wintypes.BOOL
        assert UpdateProcThreadAttribute(
            attr_buf, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            hpc, ctypes.sizeof(ctypes.c_void_p), None, None
        )

        si = STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        si.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)
        pi = PROCESS_INFORMATION()

        EXTENDED_STARTUPINFO_PRESENT = 0x00080000
        # A CI parent has redirected standard handles. Attach a tiny launcher to
        # ConPTY, then give cn handles opened from that console explicitly.
        cmdline = subprocess.list2cmdline([
            sys.executable, "-I", __file__, "--conpty-child", json.dumps(colors), *argv,
        ])
        cmd_buf = ctypes.create_unicode_buffer(cmdline)
        CreateProcessW = kernel32.CreateProcessW
        CreateProcessW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
            wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.POINTER(STARTUPINFOEXW), ctypes.POINTER(PROCESS_INFORMATION),
        ]
        CreateProcessW.restype = wintypes.BOOL
        ok = CreateProcessW(
            None, cmd_buf, None, None, False,
            EXTENDED_STARTUPINFO_PRESENT, None, None,
            ctypes.byref(si), ctypes.byref(pi)
        )
        assert ok, f"CreateProcessW failed: {ctypes.get_last_error()}"
        kernel32.DeleteProcThreadAttributeList(attr_buf)
        kernel32.CloseHandle(pi.hThread)

        self._hpc = hpc
        self._in_write = in_write
        self._out_read = out_read
        self._hproc = pi.hProcess
        self._closed = False
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()

    def _pump(self) -> None:
        import ctypes
        from ctypes import wintypes

        chunk = ctypes.create_string_buffer(4096)
        read_n = wintypes.DWORD(0)
        while True:
            ok = self._k32.ReadFile(self._out_read, chunk, 4096, ctypes.byref(read_n), None)
            if not ok or read_n.value == 0:
                break
            raw = chunk.raw[: read_n.value]
            if b"\x1b[6n" in raw:
                self.send(b"\x1b[1;1R")
            with self._lock:
                self._buf.extend(raw)

    def output_text(self) -> str:
        with self._lock:
            return self._buf.decode("utf-8", errors="replace")

    def wait_for(self, needle: str, timeout: float = TIMEOUT) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            txt = self.output_text()
            if needle in txt:
                return txt
            if self._k32.WaitForSingleObject(self._hproc, 0) == 0:
                time.sleep(0.05)
                txt = self.output_text()
                if needle in txt:
                    return txt
                break
            time.sleep(0.04)
        raise AssertionError(f"Timed out waiting for {needle!r}; got:\n{self.output_text()[-1200:]}")

    def send(self, data: bytes) -> None:
        import ctypes
        from ctypes import wintypes

        written = wintypes.DWORD(0)
        assert self._k32.WriteFile(self._in_write, data, len(data), ctypes.byref(written), None)

    def resize(self, cols: int, rows: int) -> None:
        import ctypes

        ResizePseudoConsole = self._k32.ResizePseudoConsole
        ResizePseudoConsole.argtypes = [ctypes.c_void_p, self._COORD]
        ResizePseudoConsole.restype = ctypes.c_long
        # Do not hold the pump lock during ResizePseudoConsole: it can write to the pipe.
        # Start a fresh transcript before the resize-induced repaint, as on POSIX.
        with self._lock:
            self._buf.clear()
        hr = ResizePseudoConsole(self._hpc, self._COORD(cols, rows))
        assert hr == 0, f"ResizePseudoConsole failed: 0x{hr & 0xffffffff:08x}"

    def wait_exit(self, timeout: float = TIMEOUT) -> int:
        import ctypes
        from ctypes import wintypes

        res = self._k32.WaitForSingleObject(self._hproc, int(timeout * 1000))
        assert res == 0, f"ConPTY child did not exit within {timeout}s"
        code = wintypes.DWORD(0)
        assert self._k32.GetExitCodeProcess(self._hproc, ctypes.byref(code))
        self.close()
        return int(code.value)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._k32.ClosePseudoConsole(self._hpc)
            self._k32.CloseHandle(self._in_write)
            self._k32.CloseHandle(self._out_read)
            self._k32.CloseHandle(self._hproc)


def spawn_pty(argv: list[str], cols: int = 120, rows: int = 36, *, colors: dict[str, str] | None = None):
    session = WindowsConPtySession if sys.platform == "win32" else PosixPtySession
    return session(argv, cols=cols, rows=rows, colors=colors)


def wait_screen(session, marker: str, cols: int = 120, rows: int = 36, *, occurrences: int = 1, private: bool = False):
    """Match visible cells after Ratatui's incremental cursor updates."""
    import pyte

    deadline = time.monotonic() + TIMEOUT
    while True:
        screen = pyte.Screen(cols, rows)
        transcript = session.output_text()
        if re.search(r"pcap_hex|d4c3b2a102000400", transcript, re.I):
            raise AssertionError("Unexpected raw payload in terminal output")
        pyte.Stream(screen).feed(transcript)
        # A partial ConPTY repaint may leave an orphaned wide-character continuation.
        # Use terminal cells directly: empty continuation cells occupy no extra text.
        visible = "\n".join(
            "".join(screen.buffer[y][x].data for x in range(cols)) for y in range(rows)
        )
        if visible.count(marker) >= occurrences:
            if marker == "[OBSERVED / 已观测]":
                print(f"{sys.platform} route inspector ({cols}x{rows})", flush=True)
                sys.stdout.buffer.write((visible + "\n").encode("utf-8"))
                sys.stdout.buffer.flush()
            return screen
        if time.monotonic() >= deadline:
            if private:
                raise AssertionError(f"Missing {marker!r} in private terminal frame")
            raise AssertionError(f"Missing {marker!r} in terminal frame:\n{visible}")
        time.sleep(0.05)


def check_lab_pcap(data: bytes, address: str) -> None:
    # Read the published file independently, not the form's packet count.
    magic, major, minor, _, _, snaplen, link = struct.unpack_from("<IHH4I", data)
    assert (magic, major, minor, link) == (0xA1B2C3D4, 2, 4, 101)
    offset = 24
    question = b"\x07dns-lab\x04test\0\0\1\0\1"
    for response in (False, True):
        _, usec, size, original = struct.unpack_from("<4I", data, offset)
        offset += 16
        packet = data[offset:offset + size]
        offset += size
        assert usec < 1_000_000 and len(packet) == size == original <= snaplen
        assert packet[0] >> 4 == 4 and packet[9] == socket.IPPROTO_UDP
        assert struct.unpack_from("!H", packet, 2)[0] == size
        udp = (packet[0] & 15) * 4
        sport, dport, length = struct.unpack_from("!3H", packet, udp)
        assert length == size - udp and ((sport == 53) if response else (dport == 53))
        dns = packet[udp + 8:]
        ident, flags, questions, answers, _, _ = struct.unpack_from("!6H", dns)
        assert ident == 0x434E and bool(flags & 0x8000) == response
        assert questions == 1 and answers == int(response)
        assert dns[12:12 + len(question)] == question
        if response:
            # Skip a compressed answer name or an uncompressed copy of the query name.
            at = 12 + len(question)
            at += 2 if dns[at] & 0xC0 == 0xC0 else len(question) - 4
            kind, dns_class, _, n = struct.unpack_from("!HHIH", dns, at)
            assert (kind, dns_class, n) == (1, 1, 4)
            assert socket.inet_ntoa(dns[at + 10:at + 14]) == address
    assert offset == len(data)


def check_hourly_window(screen):
    text = "\n".join("".join(screen.buffer[y][x].data for x in range(screen.columns))
                     for y in range(screen.lines))
    assert re.search(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d–\d\d:\d\d:\d\d", text), text
    assert re.search(r"00 [·▁▂▃▄▅▆▇█-]{24} 23", text), text


# Expected text on paper, graphite and the xterm-256 cube, respectively.
# Do not derive these from the application palette: this checks the rendered cells.
LIGHT_INK = dict(policy="2256ae", requests="006c71", rules="954409", dns="9e2058",
                 nodes="176843", config="633da9", trace="795818", diagnostics="445668")
DARK_INK = dict(policy="90b5ff", requests="56d5d8", rules="ffaa65", dns="ff85b7",
                nodes="78dead", config="bea3ff", trace="e0be82", diagnostics="b0c0d0")
INDEXED_INK = dict(policy="87afff", requests="5fd7d7", rules="ffaf5f", dns="ff87af",
                   nodes="87d7af", config="afafff", trace="d7af87", diagnostics="afafd7")


def label_cell(screen, label):
    # String offsets are not terminal columns after a wide glyph.
    for y in range(screen.lines):
        row = screen.buffer[y]
        cells = [row[x] for x in range(screen.columns) if row[x].data]
        start = "".join(cell.data for cell in cells).find(label)
        if start >= 0:
            return cells[start]
    raise AssertionError(f"Missing terminal label {label!r}")


def check_ink(screen, expected, labels, *, graphite=False):
    palette = DARK_INK if graphite or expected == "d6d119" else LIGHT_INK
    if expected == "d7d700":
        palette = INDEXED_INK
    seen = {}
    for label, role in labels.items():
        actual = label_cell(screen, label).fg
        target = "default" if expected == "default" else palette[role]
        # ConPTY may reduce truecolor to host ANSI slots. In that case check
        # consistent roles and visible separation, not the host's choice of RGB.
        if sys.platform != "win32":
            assert actual == target, (label, target, actual)
        assert seen.setdefault(role, actual) == actual, (label, role, seen)
    if expected == "default":
        assert len(set(seen.values())) == 1, seen
    elif len(seen) > 1:
        assert len(set(seen.values())) > 1, seen


def check_network(cn, subcmd, endpoint, secret, source, settings, session_probe):
    """Real session, real loopback HTTP and SOCKS. Never log the transcript or response."""
    def request(body, *, fault=False, reload=False):
        conn = http.client.HTTPConnection(LOOPBACK, int(endpoint.rsplit(":", 1)[1]), timeout=TIMEOUT)
        try:
            path = "/configs" if reload else "/v2/kill-switch" if fault else "/v2/network-controls"
            conn.request("PUT" if fault or reload else "POST", path, json.dumps(body),
                         {"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
            response = conn.getresponse()
            if reload:
                assert response.status == 204, "loopback profile reload failed"
                return
            assert response.status == 200, "network control unavailable"
            return json.load(response)
        finally:
            conn.close()

    def status():
        return request({"op": "status"})

    args = ["--http-controller", endpoint, "--secret", secret]
    initial = status()
    assert initial["dns_enabled"] and initial["dns_mode"] == "fake-ip" and initial["sniff_enabled"]
    assert not initial["kill_switch"] and not initial["health_probes"]
    session_probe.clear()
    original = source.read_bytes()
    panel = spawn_pty([cn, subcmd, *args, "--profile", str(source), "--settings-file", str(settings)], cols=80, rows=24)

    def see(label):
        return wait_screen(panel, label, 80, 24, private=True)

    def press(key, label):
        panel.send(key)
        return see(label)

    try:
        see("Ctrl+E 网络增强")
        press(NETWORK, "当前 DNS │ Fake-IP")
        see("嗅探 │ 已启用")
        see("继承配置 Fake-IP")
        see("继承配置 未启用 │ 待重启")
        see("非系统防火墙")
        press(b"k", "确认启用故障阻断")
        press(b"\x1b", "已取消操作")
        assert status()["revision"] == initial["revision"] and not session_probe.is_set()
        # Change the grant while the real UI is showing the old review.
        press(b"k", "确认启用故障阻断")
        external = request({"op": "arm", "revision": initial["revision"]})
        press(b"y", "连接或状态已变化")
        assert status()["revision"] == external["revision"]
        see("故障阻断待命")
        request({"action": "trip"}, fault=True)
        press(b"r", "内核已阻断")
        press(b"k", "确认解除阻断并保留待命")
        press(b"y", "故障阻断待命")
        reset = status()
        assert reset["kill_switch"] and not reset["kill_switch_tripped"]
        press(b"k", "确认关闭故障阻断")
        press(b"y", "故障阻断关闭")
        assert not status()["kill_switch"]
        press(b"k", "确认启用故障阻断")
        press(b"y", "故障阻断待命")
        assert status()["kill_switch"]
        press(b"k", "确认关闭故障阻断")
        press(b"y", "故障阻断关闭")

        for number, choice, setting, value, label in [
            (b"1", b"d", "dns.enable", False, "已保存 未启用 │ 待重启"),
            (b"2", b"r", "dns.enhanced-mode", "redir-host", "已保存 Redir-Host │ 待重启"),
            (b"3", b"e", "sniffer.enable", True, "已保存 已启用"),
        ]:
            press(number, "恢复继承")
            press(choice, "保存覆写")
            press(b"\x1b", "已取消操作")
            assert json.loads(settings.read_text(encoding="utf-8")) == {}
            press(number, "恢复继承")
            press(choice, "保存覆写")
            press(b"y", "已保存，当前连接未更改")
            see(label)
            assert json.loads(settings.read_text(encoding="utf-8")) == {setting: value}
            assert status()["dns_mode"] == "fake-ip" and source.read_bytes() == original
            press(number, "恢复继承")
            press(b"i", "恢复继承 │")
            press(b"y", "已保存，当前连接未更改")
            assert json.loads(settings.read_text(encoding="utf-8")) == {}

        press(b"a", "确认授权启动自动组测速")
        see("访问配置地址，每轮结束后等待 300 秒")
        see("断开后授权失效")
        press(b"\x1b", "已取消操作")
        assert not session_probe.is_set() and not status()["health_probes"]
        press(b"a", "确认授权启动自动组测速")
        press(b"y", "自动组测速 │ 已启用")
        assert session_probe.wait(TIMEOUT) and status()["health_probes"]
        press(b"\x1b[21~", "DNS CACHE")
        press(b"\x1b", "已取消清空 DNS 缓存")
        press(F11, "a 自动组测速")
        press(b"a", "自动组测速 │ 已启用")
        press(b"a", "确认停止自动组测速")
        press(b"y", "自动组测速 │ 未启用")
        assert not status()["health_probes"]
        session_probe.clear()
        press(b"a", "确认授权启动自动组测速")
        press(b"y", "自动组测速 │ 已启用")
        assert session_probe.wait(TIMEOUT)
        press(b"\x1b", "a 自动组测速")
        press(b"\x1b", "Ctrl+E 网络增强")
        press(NETWORK, "自动组测速 │ 已启用")
        press(b"a", "确认停止自动组测速")
        press(b"y", "自动组测速 │ 未启用")
        final = status()
        assert not final["health_probes"] and not final["kill_switch"]
        # Swapping the actual active policy must revoke approval. A subsequent
        # profile without automatic groups must not report successful startup.
        press(b"a", "确认授权启动自动组测速")
        press(b"y", "自动组测速 │ 已启用")
        before = status()
        manual = "\n".join(line for line in original.decode().splitlines()
                           if "session-private" not in line and "session.test,Session" not in line)
        request({"payload": manual}, reload=True)
        revoked = status()
        assert not revoked["health_probes"] and revoked["revision"] != before["revision"]
        see("自动组测速 │ 未启用")
        press(b"a", "确认授权启动自动组测速")
        press(b"y", "请检查自动组")
        assert not status()["health_probes"]
        request({}, reload=True)
        assert not status()["health_probes"]
        transcript = panel.output_text()
        assert secret not in transcript and "session-private" not in transcript
        assert not re.search(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}|[0-9a-f]{64}", transcript, re.I)
    finally:
        panel.close()
    print(f"{subcmd} Ctrl+E: live DNS, sniff overrides, stale review, guard reset, F10 and F11 session start/stop, reload revocation and ineligible group verified", flush=True)


def check_batch(cn, args, denied_endpoint, source, port, started, closed):
    """Private process pipes and real SOCKS sockets only. Never capture the session."""
    endpoint, secret = args[1], args[3]
    hold = f"http://{LOOPBACK}/batch-hold"
    ok = f"http://{LOOPBACK}/ok"
    exit_url = f"http://{LOOPBACK}/batch-exit"
    target = source.parent / "batch-report.json"

    def cli(*cmd, deny=False, address=endpoint):
        try:
            proc = subprocess.run([cn, "test", "batch", "--http-controller", address,
                                   "--secret", secret, *cmd], stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            raise AssertionError("batch CLI timed out") from None
        assert secret.encode() not in proc.stderr + proc.stdout
        if deny:
            assert proc.returncode != 0 and not proc.stdout
            return
        assert proc.returncode == 0, "batch CLI failed"
        return json.loads(proc.stdout)

    def reload(payload=None):
        conn = http.client.HTTPConnection(LOOPBACK, int(endpoint.rsplit(":", 1)[1]), timeout=TIMEOUT)
        try:
            conn.request("PUT", "/configs", json.dumps({} if payload is None else {"payload": payload}),
                         {"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
            assert conn.getresponse().status == 204, "batch fixture reload failed"
        finally:
            conn.close()

    def check_file(count):
        report = json.loads(target.read_bytes())
        assert set(report) == {"schema_version", "kind", "phase", "completed", "total", "exit_requested", "samples"}
        assert report["kind"] == "latency" and report["schema_version"] == 1 and report["phase"] == "complete"
        assert report["total"] == report["completed"] == len(report["samples"]) == count
        assert report["exit_requested"] is True
        for i, row in enumerate(report["samples"]):
            assert set(row) == {"result", "index", "exit_observed", "handshake_ms", "delay_ms"}
            assert row["result"] == "ok" and row["index"] == i and row["exit_observed"] is True
            assert 0 <= row["handshake_ms"] <= row["delay_ms"]
        if os.name == "posix":
            assert target.stat().st_mode & 0o077 == 0
        return report

    cli("status", deny=True, address=denied_endpoint)
    idle = cli("status")
    assert idle["phase"] == "idle"
    begin = ["begin", "--revision", idle["revision"], "--url", hold, "--all", "--timeout-ms", "30000"]
    cli(*begin, deny=True)
    cli(*begin, "--confirm", "--exit-url", exit_url, deny=True)
    assert not started.is_set() and cli("status")["revision"] == idle["revision"]
    running = cli(*begin, "--confirm")
    assert running["phase"] == "running" and running["total"] == 2 and started.wait(TIMEOUT)
    cli("cancel", "--revision", idle["revision"], deny=True)
    assert not closed.is_set()
    stopped = cli("cancel", "--revision", running["revision"])
    assert stopped["phase"] == "cancelled" and stopped["completed"] == 0 and closed.wait(3)
    cli("report", "--revision", stopped["revision"], "--output", str(target), deny=True)
    assert not target.exists()
    cleared = cli("clear", "--revision", stopped["revision"])
    assert cleared["phase"] == "idle" and cleared["revision"] != stopped["revision"]
    run = cli("begin", "--revision", cleared["revision"], "--target", "s2-bravo", "--url", ok,
              "--exit-url", exit_url, "--confirm-exit", "--confirm")
    deadline = time.monotonic() + TIMEOUT
    while run["phase"] == "running":
        assert time.monotonic() < deadline, "manual test did not finish"
        run = cli("status")
    assert run["phase"] == "complete" and run["results"][0]["exit_ip"] == "203.0.113.45"
    review = cli("report", "--revision", run["revision"])
    assert cli("report", "--revision", run["revision"], "--output", str(target))["status"] == "saved"
    assert review == {"status": "ok", "report": check_file(1)}
    target.unlink()

    # Nine referenced nodes force an actual second controller page, not client-side slicing.
    names = [f"batch-{i}" for i in range(9)]
    nodes = "".join(f"  - {{name: {name}, type: socks5, server: 127.0.0.1, port: {port}}}\n" for name in names)
    dns = source.read_text(encoding="utf-8").split("mixed-port:", 1)[0]
    expanded = (dns + "mixed-port: 0\nmode: rule\nproxies:\n" + nodes + "proxy-groups:\n"
                + "  - {name: Main, type: select, proxies: [" + ", ".join(names) + "]}\nrules: ['MATCH,Main']\n")
    reload(expanded)
    try:
        for subcmd in ("cui", "tui"):
            started.clear()
            closed.clear()
            panel = spawn_pty([cn, subcmd, *args], cols=80, rows=24)

            def see(marker):
                return wait_screen(panel, marker, 80, 24, private=True)

            def press(key, marker):
                panel.send(key)
                return see(marker)

            try:
                see("F11 测试")
                press(F11, "b 主动连通性")
                press(b"b", "n 指定节点")
                panel_start = len(panel.output_text())
                press(b"n", "节点名或 DIRECT")
                press(b"batch-0\t" + hold.encode() + b"\t\t30000\r", "确认开始测试")
                assert not started.is_set()
                press(b"y", "c 停止测试")
                assert started.wait(TIMEOUT)
                press(b"c", "已取消 │ 0/1")
                assert closed.wait(3) and cli("status")["phase"] == "cancelled"
                press(b"a", "全部节点 │ HTTP(S)")
                press(ok.encode() + b"\t" + exit_url.encode() + b"\r", "授权测试和出口查询")
                assert cli("status")["phase"] == "cancelled"
                press(b"y", "已完成 │ 9/9")
                press(b"\x1b[C", "009  │ 成功")
                page = cli("status", "--offset", "8")
                assert len(page["results"]) == 1 and page["results"][0]["index"] == 8
                assert page["results"][0]["exit_ip"] == "203.0.113.45"
                press(b"r", "脱敏报告 │ 不含节点")
                screen = see("s 另存报告  Esc 返回")
                # Upload only validated redacted rows, never the PTY buffer (it also
                # contains the underlying dashboard, file paths and any private views).
                cells = ("".join(screen.buffer[y][x].data for x in range(screen.columns)) for y in range(screen.lines))
                safe_rows = [line.rstrip() for line in cells if re.fullmatch(
                    r"\s*(?:脱敏报告 │ 不含节点、地址或出口 IP|已完成 │ 9/9 │ 未测 0|"
                    r"编号 │ 结果 │ 握手 / 延迟 \(ms\) │ 出口|009  │ 成功 │ \d+ / \d+ │ 已核验)\s*", line)]
                if output := os.getenv("CN_TERMINAL_FRAMES"):
                    assert len(safe_rows) == 4, "incomplete redacted result frame"
                    (Path(output) / f"{subcmd}-batch-report.txt").write_text("\n".join(safe_rows) + "\n", encoding="utf-8")
                press(b"s", "新文件 │")
                press(str(target).encode() + b"\r", "确认新建")
                press(b"y", "已新建脱敏报告")
                safe = check_file(9)
                target.unlink()
                export = ["report", "--revision", page["revision"], "--output", str(target)]
                assert cli(*export)["status"] == "saved" and check_file(9) == safe
                original = target.read_bytes()
                cli(*export, deny=True)
                assert target.read_bytes() == original
                target.unlink()
                transcript = panel.output_text()[panel_start:]
                assert all(text not in transcript for text in [secret, hold, exit_url, page["revision"], "203.0.113.45"])
                detail = press(b"1", "私有结果，请勿分享")
                assert any("203.0.113.45" in line for line in detail.display)
                press(b"\x1b", "r 脱敏报告")
                press(b"s", "新文件 │")
                press(str(target).encode() + b"\r", "确认新建")
                reload(expanded)
                press(b"y", "连接或状态已变化")
                cli(*export, deny=True)
                assert not target.exists()
                assert secret not in panel.output_text() and page["revision"] not in panel.output_text()
                press(b"a", "全部节点 │ HTTP(S)")
                press(ok.encode() + b"\r", "确认开始测试")
                press(b"y", "已完成 │ 9/9")
                press(b"x", "确认清空测试与报告")
                press(b"y", "未测 │ 0/0")
                assert cli("status")["phase"] == "idle"
                press(b"\x1b", "隔离自测不抓包")
            finally:
                panel.close()
            print(f"MEASURE_BATCH {subcmd}: real CLI and F11 consent, in-flight EOF, paging, private exit, redacted report and reload rejection passed", flush=True)
    finally:
        reload()


def check_local_certificate(cn, root, subcmd):
    """Disposable identity only; never install a root or enable interception."""
    state = root / ('local-ca-' + subcmd)
    panel = spawn_pty([cn, subcmd, '--certificate-dir', str(state)], cols=80, rows=24)
    try:
        def press(keys, marker):
            if keys:
                panel.send(keys)
            return wait_screen(panel, marker, 80, 24, private=True)

        press(None, '尚未创建本机证书')
        press(b'n', 'y 确认创建')
        press(b'\x1b', '已取消，未更改证书')
        assert not state.exists()
        press(b'n', 'y 确认创建')
        press(b'y', '创建已回读')
        def manage(action):
            result = subprocess.run([cn, 'mitm', 'manage', '--state-dir', str(state)], input=json.dumps(action).encode(),
                                    capture_output=True, timeout=TIMEOUT, check=True)
            return json.loads(result.stdout)
        first = manage({'op': 'status'})
        assert first['key_protected'] and first['identity_valid']
        screen = press(b'x', 'y 确认撤销')
        label_cell(screen, first['fingerprint_sha256'])
        assert manage({'op':'revoke', 'fingerprint_sha256':first['fingerprint_sha256']})['status'] == 'revoked'
        next_cert = manage({'op':'init', 'revoked_sha256':first['fingerprint_sha256']})
        assert next_cert['status'] == 'ready' and next_cert['fingerprint_sha256'] != first['fingerprint_sha256']
        press(b'y', '确认失效，未更改证书')
        assert manage({'op':'status'}) == next_cert
        screen = press(b'x', 'y 确认撤销')
        label_cell(screen, next_cert['fingerprint_sha256'])
        press(b'y', '撤销已回读')
        assert manage({'op':'status'})['status'] == 'revoked' and not (state / 'ca.key.der').exists()
        assert not any(text in panel.output_text() for text in ('PRIVATE KEY', 'BEGIN CERTIFICATE', str(state)))
        panel.send(b'\x1b')
        assert panel.wait_exit() == 0
    finally:
        panel.close()
    print(f'LOCAL_CERTIFICATE {subcmd}: no trust changes, cancel, fingerprint, conflict and revoke passed', flush=True)


def check_domain_revocation(cn, profile, secret, flags):
    # Only the control plane is used. No trust installation or client traffic.
    ca = profile.parent / 'disposable-domain-ca'
    host = 'retire.mitm.test'
    init = subprocess.run([cn, 'mitm', 'init', '--state-dir', str(ca)], capture_output=True, timeout=TIMEOUT, check=True)
    fingerprint = json.loads(init.stdout)['fingerprint_sha256']
    daemon = subprocess.Popen([cn, 'proxy', 'serve', '--sandbox-loopback', '--listen', LOOPBACK + ':0',
        '--http-controller', LOOPBACK + ':0', '--controller-secret', secret, '--profile', str(profile),
        '--mitm-ca-dir', str(ca), '--mitm-host', host, '--mitm-host', 'second.mitm.test'],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, creationflags=flags)
    try:
        ready = queue.Queue(maxsize=1)
        threading.Thread(target=lambda: ready.put(daemon.stdout.readline()), daemon=True).start()
        endpoint = json.loads(ready.get(timeout=TIMEOUT))['http_controller']
        args = ['--http-controller', endpoint, '--secret', secret]
        def current():
            conn = http.client.HTTPConnection(endpoint, timeout=TIMEOUT)
            try:
                conn.request('GET', '/v2/mitm', headers={'Authorization': 'Bearer ' + secret})
                response = conn.getresponse()
                assert response.status == 200
                return json.load(response)['hosts']
            finally:
                conn.close()
        for subcmd, name in [('cui', host), ('tui', 'second.mitm.test')]:
            panel = spawn_pty([cn, subcmd, *args], cols=80, rows=24)
            def press(keys, label):
                if keys:
                    panel.send(keys)
                wait_screen(panel, label, 80, 24, private=True)
            try:
                before = current()
                assert name in before
                press(None, 'Ctrl+E 网络增强')
                press(NETWORK, 'x 撤销单域解密许可')
                press(b'x*.mitm.test\r', '未确认域名或许可')
                request = b'x' + name.encode() + b'\r'
                press(request, '撤销此域名许可？')
                press(b'\x1b', '已取消操作')
                assert current() == before
                press(request, '撤销此域名许可？')
                other = subprocess.run([cn, 'mitm', 'exclude', *args, '--preview'], input=name.encode(),
                                       timeout=TIMEOUT, capture_output=True)
                assert other.returncode == 0
                press(b'y', '撤销未确认，请重新核对')
                assert current() == before
                press(request, '撤销此域名许可？')
                press(b'y', '已撤销单域许可，仅本次会话')
                assert current() == [entry for entry in before if entry != name]
                assert not any(s in panel.output_text() for s in (secret, 'mitm.test', json.loads(other.stdout)['revision']))
            finally:
                panel.close()
            print(f'DOMAIN_EXCLUSION {subcmd}: wildcard denied, cancel, stale, one removal, other grants preserved', flush=True)
    finally:
        daemon.terminate()
        daemon.wait(timeout=TIMEOUT)
        subprocess.run([cn, 'mitm', 'revoke', '--state-dir', str(ca), '--expect-fingerprint', fingerprint],
                       capture_output=True, timeout=TIMEOUT, check=True)


def check_source_review(cn, root, subcmd):
    state = root / ('source-' + subcmd)
    state.mkdir(mode=0o700)
    saved = state / 'profile.yaml'
    checkpoint = state / 'last-applied.yaml'
    original = b'# local-marker\r\nmode: rule\r\nsecret: private-value\r\n'
    pending = original.replace(b'mode: rule', b'mode: direct')
    checkpoint.write_bytes(original)
    saved.write_bytes(pending)
    panel = spawn_pty([cn, subcmd, '--review-profile', str(state)], cols=80, rows=24)
    try:
        def press(keys, marker):
            if keys:
                panel.send(keys)
            return wait_screen(panel, marker, 80, 24, private=True)
        press(None, '原文从第 2 行起不同')
        press(b'u', '撤销本次保存？')
        press(b'\x1b', 'r 重新读取')
        assert saved.read_bytes() == pending
        press(b'u', '撤销本次保存？')
        changed = b'# changed\n' + pending
        saved.write_bytes(changed)
        press(b'y', '版本已变化，未覆盖')
        assert saved.read_bytes() == changed and checkpoint.read_bytes() == original
        press(b'u', '撤销本次保存？')
        press(b'y', '已撤销本次保存，当前会话未变')
        assert saved.read_bytes() == original == checkpoint.read_bytes()
        press(b'e', '编辑托管副本')
        press(b'mode\tinvalid\r', '无法校验输入')
        press(b'\x15direct\r', 'y 确认保存副本')
        press(b'\x1b', '校验并比较')
        press(b'\x1b', '已取消，未写入')
        assert saved.read_bytes() == original
        press(b'emode\tglobal\r', 'y 确认保存副本')
        press(b'y', '已保存并回读副本')
        assert saved.read_bytes() == original.replace(b'mode: rule', b'mode: global')
        incoming = state / 'incoming.yaml'
        incoming.write_bytes(pending)
        press(b'i' + str(incoming).encode() + b'\r', 'y 确认保存副本')
        incoming.write_bytes(changed)
        press(b'y', '版本或来源已变化，未覆盖')
        assert saved.read_bytes() == original.replace(b'mode: rule', b'mode: global')
        press(b'i' + str(incoming).encode() + b'\r', 'y 确认保存副本')
        press(b'y', '已保存并回读副本')
        assert saved.read_bytes() == changed and checkpoint.read_bytes() == original
        press(b'u', '撤销本次保存？')
        press(b'y', '已撤销本次保存，当前会话未变')
        assert saved.read_bytes() == checkpoint.read_bytes() == original and incoming.read_bytes() == changed
        assert not any(v in panel.output_text() for v in ['local-marker', 'private-value', str(state), 'incoming.yaml'])
        print(f'SOURCE_EDIT {subcmd}: masked input, validation, cancel, changed origin, save and undo passed', flush=True)
        feed = state / 'feed.txt'
        feed.write_bytes(b'http://reader:fixture@nodes.test#Local\n')
        config = (b'proxy-providers:\n  hidden: {type: file, path: feed.txt, format: uri-list, interval: 120}\n'
                  b'proxy-groups: [{name: g, type: select, use: [hidden]}]\nrules: ["MATCH,g"]\n')
        saved.write_bytes(config)
        press(b's', '当前来源尚未刷新')
        press(b'u', 'y 确认刷新')
        press(b'\x1b', '已取消刷新')
        cache = state / 'providers' / 'hidden.yaml'
        assert not cache.exists()
        press(b'u', 'y 确认刷新')
        saved.write_bytes(b'# revised\n' + config)
        press(b'y', '订阅授权失效')
        assert not cache.exists()
        press(b'su', 'y 确认刷新')
        press(b'y', '已刷新并回读')
        previous = cache.read_bytes()
        assert b'nodes.test' in previous
        exported = state / 'private-nodes.txt'
        def review_export():
            press(b'e', '导出缓存节点')
            press(b'\x1b[C\x1b[C', '目标格式 │ URI 列表')
            press(str(exported).encode() + b'\r', 'y 允许写出凭据')
        review_export()
        press(b'\x1b', 'Enter 审阅缓存')
        press(b'\x1b', '已取消导出')
        assert not exported.exists()
        review_export()
        cache.write_bytes(previous.replace(b'nodes.test', b'other.test'))
        press(b'y', '审阅已失效')
        assert not exported.exists()
        cache.write_bytes(previous)
        review_export()
        exported.write_bytes(b'other writer')
        press(b'y', '未确认导出')
        assert exported.read_bytes() == b'other writer'
        exported.unlink()
        review_export()
        press(b'y', '已导出到新文件，未联网')
        assert b'nodes.test' in exported.read_bytes() and cache.read_bytes() == previous
        if os.name != 'nt':
            assert exported.stat().st_mode & 0o077 == 0
        assert 'private-nodes.txt' not in panel.output_text()
        print(f'PROVIDER_EXPORT {subcmd}: cancel, tampered cache, exclusive private file and reviewed URI passed', flush=True)
        feed.write_bytes(b'invalid')
        press(b'u', 'y 确认刷新')
        press(b'y', '刷新失败，保留上次副本')
        assert cache.read_bytes() == previous and checkpoint.read_bytes() == original
        assert not any(v in panel.output_text() for v in ('hidden', 'nodes.test', 'fixture', 'reader', 'feed.txt'))
        press(b'\x1b', '已返回配置')
        print(f'PROVIDER_REVIEW {subcmd}: cancel, stale, refresh, no disclosure and last good preserved', flush=True)
        panel.send(b'\x1b')
        assert panel.wait_exit() == 0
    finally:
        panel.close()
    print(f'SOURCE_REVIEW {subcmd}: exact ranges, redaction, cancel, conflict and byte-exact rollback passed', flush=True)


def check_recipe(cn, root, ctrl_addr):
    """Private PTYs only. Never upload a frame containing paths or field values."""
    source = root / "r.in"
    recipe = root / "r.json"
    rejected = root / "bad.json"
    rejected.write_text('{"version":1,"steps":[{"op":"script","url":"https://inactive.test/"}]}', encoding="utf-8")
    source.write_text("socks5://alice:local-only@alpha.test:1080#Blue\n"
                      "http://beta.test:80#Red\nhttp://gamma.test:81#Gone\n", encoding="utf-8")
    private = ("alpha.test", "beta.test", "gamma.test", "local-only", "privateTag-", "inactive.test")

    def press(keys, marker):
        if keys:
            panel.send(keys)
        return wait_screen(panel, marker, 80, 24, private=True)

    def path_key(path):
        return str(path).encode() + b"\r"

    panel = spawn_pty([cn, "sub", "recipe"], cols=80, rows=24)
    try:
        press(None, "处理链  0/32")
        press(b"a", "选择内置操作")
        press(b"3privateTag-\r", "01 │ 前缀")
        press(b"a1[\r", "第 2 步：正则无效")
        press(b"\x15^(Blue|Red)$\r", "02 │ 保留")
        press(b"u", "01 │ 保留")
        press(b"d", "02 │ 保留")
        press(b"ua6^privateTag-Red$\x0e^privateTag-Blue$\r", "03 │ 优先级")
        press(b"s" + path_key(recipe), "已私有另存处理链")
        original = recipe.read_bytes()
        steps = json.loads(original)["steps"]
        assert [row["op"] for row in steps] == ["keep", "prefix", "priority"]
        assert steps[2]["patterns"] == ["^privateTag-Red$", "^privateTag-Blue$"]
        assert b"local-only" not in original and b"alpha.test" not in original
        if os.name == "posix":
            assert recipe.stat().st_mode & 0o077 == 0
        press(b"xs" + path_key(recipe), "文件已存在")
        assert recipe.read_bytes() == original
        press(b"\x1b", "s 另存")
        assert all(text not in panel.output_text() for text in private)
        panel.send(b"\x1b")
        assert panel.wait_exit() == 0
    finally:
        panel.close()

    # Reopen for editing. Exercise every condition, including the distinction
    # between matching UDP and assigning UDP, without a raw JSON prompt.
    revised = root / "revised.json"
    panel = spawn_pty([cn, "sub", "recipe", "--recipe", str(recipe)], cols=80, rows=24)
    try:
        press(None, "03 │ 优先级")
        press(b"e\x15^(Blue|Red|Gray)$\r", "s 另存")
        press(b"a2\t\t1090\t1080\r", "第 4 步：最小端口不能大于最大端口")
        press(b"\x152000\r", "04 │ 移除")
        press(b"a4-end\r", "05 │ 后缀")
        press(b"a8\tSOCKS5\t1080\t1080\t1\t  \t  \t  \tHK,JP\t \t \t  \r", "06 │ 设置")
        press(b"a7  \t \r", "07 │ 排序")
        press(b"a5-end$\t$1\r", "08 │ 改名")
        press(b"a9\r", "09 │ 地区标记")
        press(b"a0 \r", "10 │ 节点去重")
        press(b"s" + path_key(revised), "已私有另存处理链")
        edited = json.loads(revised.read_bytes())["steps"]
        assert edited[0]["when"]["name"] == "^(Blue|Red|Gray)$"
        assert edited[3]["when"] == {"min_port": 1090, "max_port": 2000}
        assert edited[4] == {"op": "suffix", "text": "-end"}
        assert edited[5] == {"op": "set", "when": {"protocols": ["SOCKS5"], "min_port": 1080, "max_port": 1080,
                            "source": 1, "tls": False, "udp": False, "ipv6": False,
                            "regions": ["HK", "JP"], "endpoint_valid": True}, "udp": True, "tfo": False}
        assert edited[6] == {"op": "sort", "by": "port", "descending": True}
        assert edited[7] == {"op": "rename", "pattern": "-end$", "replacement": "$1"}
        assert edited[8:] == [{"op": "flag", "remove": False}, {"op": "deduplicate", "keep_last": True}]
        assert recipe.read_bytes() == original and all(text not in panel.output_text() for text in private)
        panel.send(b"\x1b")
        assert panel.wait_exit() == 0
    finally:
        panel.close()

    # Exercise the same document through the real CLI and require its review token.
    args = [cn, "sub", "convert", "--from", "auto", "--to", "clash", "--input", str(source), "--recipe", str(recipe)]
    def convert(*options, deny=False):
        try:
            proc = subprocess.run([*args, *options], capture_output=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            raise AssertionError("private CLI conversion timed out") from None
        assert (proc.returncode != 0) == deny
        assert all(text.encode() not in proc.stdout + proc.stderr for text in (*private, str(root)))
        return None if deny else json.loads(proc.stdout)

    review = convert("--preview")
    assert review["nodes"] == 2 and review["filtered"] == 1
    assert [(r["step"], r["before"], r["after"], r["removed"], r["changed"]) for r in review["steps"]] == [
        (1, 3, 2, 1, 0), (2, 2, 2, 0, 2), (3, 2, 2, 0, 2)]
    target = root / "cli.yaml"
    approval = ["--expect-revision", review["revision"], "--output", str(target)]
    recipe.write_bytes(original + b"\n")
    convert(*approval, deny=True)
    assert not target.exists()
    recipe.write_bytes(original)
    assert convert(*approval)["status"] == "saved"
    approved = target.read_bytes()
    assert approved.index(b"beta.test") < approved.index(b"alpha.test") and b"gamma.test" not in approved
    assert b"privateTag-Red" in approved and b"privateTag-Blue" in approved
    print("NODE_RECIPE CLI: visual create, reorder, private no-clobber, revision replay and receipts passed", flush=True)

    for subcmd in ("cui", "tui"):
        output = root / f"{subcmd}.yaml"
        copy = root / f"{subcmd}.json"
        panel = spawn_pty([cn, subcmd, "--control", ctrl_addr], cols=80, rows=24)
        home = "Main" if subcmd == "cui" else "CLASHNEXT"
        try:
            press(None, home)
            press(F9, "Ctrl+R 处理链")
            press(RECIPE + b"l" + path_key(revised), "已加载处理链")
            press(b"a", "选择内置操作")
            press(b"\x1b", "10 │ 节点去重")
            press(b"cy", "处理链  0/32")
            press(b"\x1b", "Ctrl+R 处理链")
            print(f"NODE_FILTERS {subcmd}: endpoint, region, flag and exact alias policy reopened", flush=True)
            press(TEMPLATE, "// ARTIFACT")
            press(b"\x1b", "Ctrl+P 完整配置转换")
            press(FULL_PROFILE, "// PROFILE")
            press(b"\x1b", "Ctrl+R 处理链")
            # Activate the old name sort first: it must not override explicit priority.
            press(str(source).encode() + b"\t" + str(output).encode() + b"\t" * 6 + b" ", "按名称")
            press(RECIPE + b"l" + path_key(recipe), "已加载处理链")
            press(b"d", "02 │ 保留")
            press(b"us" + path_key(copy), "已私有另存处理链")
            assert copy.read_bytes() == original
            press(b"\x1b", "按处理链")
            press(b"\r", "[y] 确认新建")
            press(RECIPE + b"a5^.*$\tduplicate\r", "04 │ 改名")
            press(b"\x1b", "Ctrl+R 处理链")
            press(b"y\r", "第 4 步失败")
            assert not output.exists()
            press(RECIPE + b"x ", "处理链  3/32  停用")
            press(b"\x1b", "按名称")
            press(b"\r", "节点 3 / 排除 0")
            press(RECIPE + b"cy", "处理链  0/32")
            press(b"l" + path_key(rejected), "第 1 步：操作或字段无效")
            press(b"\x15" + path_key(copy), "已加载处理链")
            press(b"\x1b", "按处理链")
            screen = press(b"\r", "[y] 确认新建")
            for row in ("1 保留 │ 3→2 增0 删1 改0", "2 前缀 │ 2→2 增0 删0 改2", "3 优先级 │ 2→2 增0 删0 改2"):
                label_cell(screen, row)
            press(b"y", "已新建节点文件")
            assert output.read_bytes() == approved
            press(F11, "隔离自测不抓包")
            press(b"\x1b", "Ctrl+R 处理链")
            press(b"\x1b", home)
            assert all(text not in panel.output_text() for text in (*private, review["revision"]))
            panel.send(b"\x1b" if subcmd == "cui" else b"q")
            assert panel.wait_exit() == 0
        finally:
            panel.close()
        print(f"NODE_RECIPE {subcmd}: live F9, revoke, disable, clear, reload, step counts, approved bytes and F11 passed", flush=True)


def check_document_tools(cn, root, subcmd):
    """Exercise native forms with no controller. Only fixed labels and counts may leave the PTY."""
    source = root / "hidden-input.test"
    private = (str(root), source.name, "hidden-output", "doc-private.test", "HiddenGroup",
               "HiddenNode", "HiddenModule", "doc-account", "doc-pass", "revision", "document")
    cases = [
        ("rule-set", "规则集", {"behavior": "classical", "format": "text", "rules": ["DOMAIN,doc-private.test"]}),
        ("module", "模块", {"name": "HiddenModule", "hosts": {"doc-private.test": "192.0.2.55"},
                            "rules": ["DOMAIN,doc-private.test,REJECT"]}),
        ("subscription", "订阅配置 / Clash", {"selector": "HiddenGroup", "rules": ["MATCH,HiddenGroup"],
            "nodes": {"from": "uri-list", "to": "clash",
                      "inputs": ["socks5://doc-account:doc-pass@doc-private.test:1080#HiddenNode"]}}),
        ("profile", "sing-box", None),
    ]
    for kind, label, fields in cases:
        profile = kind == "profile"
        cols, rows = (40, 15) if kind in ("module", "profile") else (80, 24)
        colors = {"COLORFGBG": "0;15" if cols == 40 else "15;0", "COLORTERM": "truecolor"}
        dest = root / f"hidden-output-{subcmd}-{kind}"
        paths = str(source).encode() + b"\t" + str(dest).encode()
        panel = spawn_pty([cn, subcmd, "--convert"], cols=cols, rows=rows, colors=colors)

        def visible(frame):
            return ["".join(frame.buffer[y][x].data for x in range(cols)).strip() for y in range(rows)]

        def press(keys, marker):
            if keys:
                panel.send(keys)
            frame = wait_screen(panel, marker, cols, rows, private=True)
            # Ratatui may split a private value across incremental cursor updates.
            for text in (panel.output_text(), "\n".join(visible(frame))):
                if any(item in text for item in private) or re.search(r"[0-9a-f]{64}", re.sub(r"\s", "", text)):
                    raise AssertionError("private document data appeared in terminal output")
            return frame

        try:
            frame = press(None, "Ctrl+P 完整配置转换")
            label_cell(frame, "Ctrl+T 模板产物")
            if profile:
                press(FULL_PROFILE, "Esc 返回节点转换")
                source.write_bytes(b"[General]\nhttp-listen = 127.0.0.1:8100\n[Rule]\nFINAL,DIRECT\n")
                press(paths + b"\t \r", "无法无损转换：来源选项")
                assert not dest.exists()
                press(b" ", "输入格式 │ sing-box")
                press(b" \t ", "输出格式 │ sing-box")
                data = (b"proxy-groups: [{name: HiddenGroup, type: select, proxies: [DIRECT, REJECT]}]\n"
                        b"rules: ['DOMAIN,doc-private.test,REJECT', 'MATCH,HiddenGroup']\n")
                source.write_bytes(b"mode: global\n" + data)
                press(b"\r", "无法无损转换：目标格式")
                assert not dest.exists()
            else:
                frame = press(TEMPLATE, "Esc 返回节点转换")
                for name in ("rule-set", "module", "subscription"):
                    label_cell(frame, name)
                artifact = {"kind": kind, **fields}
                data = json.dumps({"version": 1, "artifact": artifact}, indent=2).encode()
                source.write_bytes(json.dumps({"version": 2, "artifact": artifact}).encode())
                press(paths + b"\r", "文件无效")
                assert not dest.exists()

            source.write_bytes(data)
            press(b"\r", "[y] 确认新建")
            press(b"\x1b", "已取消审阅")
            assert not dest.exists()
            press(b"\r", "[y] 确认新建")
            # Both drafts currently focus the last field. Tab into the masked source,
            # then a late approval keystroke must only edit it, never publish.
            press(b"\ty\x15", "> 来源路径 │ 待输入")
            assert not dest.exists()
            press(str(source).encode() + b"\r", "[y] 确认新建")
            source.write_bytes(data + b"\n")  # Same semantics, different review identity.
            press(b"y", "审阅已失效")
            assert not dest.exists()
            source.write_bytes(data)
            press(b"\r", "[y] 确认新建")
            dest.write_bytes(b"existing")
            press(b"y", "不覆盖已有文件")
            press(b"\r", "文件已存在")
            assert dest.read_bytes() == b"existing"
            dest.unlink()
            frame = press(b"\r", "[y] 确认新建")
            cells = visible(frame)
            fixed = ["// PROFILE │ 完整配置转换" if profile else "// ARTIFACT │ 模板产物",
                     f"产物 │ {label}", "规则 │ 2" if profile else "规则 │ 1", "[y] 确认新建   [Esc] 返回修改"]
            if profile:
                fixed.append("策略组 │ 1")
            else:
                fixed.append("节点 │ 1" if kind == "subscription" else "节点 │ 0")
            assert all(row in cells for row in fixed)
            safe = [row for row in cells if row in fixed or re.fullmatch(r"节点 │ \d+|大小 │ [1-9]\d* B", row)]
            assert len(safe) == (7 if profile else 6)
            assert not dest.exists()
            press(b"y", "已新建私有文件，未应用")
            saved = dest.read_bytes()
            assert f"大小 │ {len(saved)} B" in safe
            if os.name == "posix":
                assert dest.stat().st_mode & 0o077 == 0
            if kind == "rule-set":
                assert saved == b"DOMAIN,doc-private.test\n"
            elif kind == "module":
                assert all(text in saved for text in (b"#!name=HiddenModule", b"[Host]", b"[Rule]", b"doc-private.test"))
            elif kind == "subscription":
                assert all(text in saved for text in (b"proxy-groups:", b"HiddenGroup", b"doc-pass", b"MATCH,HiddenGroup"))
            else:
                parsed = json.loads(saved)
                assert parsed["route"]["final"] == "HiddenGroup" and b"doc-private.test" in saved
                assert any(node["type"] == "selector" and node["tag"] == "HiddenGroup" for node in parsed["outbounds"])
            assert source.read_bytes() == data
            if frames := os.getenv("CN_TERMINAL_FRAMES"):
                Path(frames).mkdir(parents=True, exist_ok=True)
                (Path(frames) / f"{subcmd}-{kind}-review-{cols}x{rows}.txt").write_text("\n".join(safe) + "\n", encoding="utf-8")
            # Leave directly from a fresh review and reopen: no transferable approval.
            other = root / f"hidden-output-{subcmd}-{kind}-cancel"
            press(str(other).encode() + b"\r", "[y] 确认新建")
            press(F9, "Ctrl+T 模板产物")
            press(FULL_PROFILE if profile else TEMPLATE, "Esc 返回节点转换")
            press(b"y\r", "请填写本机来源和新文件路径")
            assert not other.exists()
            if profile:
                # Use the actual saved sing-box profile as a fresh input, this time targeting Clash.
                reverse = root / f"hidden-output-{subcmd}-reverse"
                frame = press(b"\x15" + str(dest).encode() + b"\t" + str(reverse).encode() + b"\t  \r", "[y] 确认新建")
                for name in ("产物 │ Clash", "策略组 │ 1", "规则 │ 2"):
                    label_cell(frame, name)
                press(b"y", "已新建私有文件，未应用")
                exported = reverse.read_bytes()
                assert b"proxy-groups:" in exported and b"MATCH,HiddenGroup" in exported and b"doc-private.test" in exported
            press(b"\x1b", "Ctrl+P 完整配置转换")
            panel.send(b"\x1b")
            assert panel.wait_exit() == 0
        finally:
            panel.close()
        print(f"REVIEWED_DOCUMENT {subcmd} {kind}: masked review, stale, cancel, exclusive save passed", flush=True)


def main() -> None:
    cn = os.environ["CLASHNEXT_TEST_CN"]
    stop_event = threading.Event()

    with (
        tempfile.TemporaryDirectory(prefix="cn-pty-test-") as tmp,
        socket.socket() as s1_sock,
        socket.socket() as s2_sock,
    ):
        for s in (s1_sock, s2_sock):
            s.bind((LOOPBACK, 0))
            s.listen(8)
        s1_port = s1_sock.getsockname()[1]
        s2_port = s2_sock.getsockname()[1]
        session_probe = threading.Event()
        batch_started, batch_closed = threading.Event(), threading.Event()
        for server, tag in [(s1_sock, b"S1:"), (s2_sock, b"S2:")]:
            threading.Thread(target=serve_tagged_socks5,
                             args=(server, tag, stop_event, session_probe, batch_started, batch_closed),
                             daemon=True).start()

        # Exercise a mixed-width name on the same live proxy used for the switch.
        first_name = "s1-alpha-" + "节点" * 5
        profile = Path(tmp) / "pty.yaml"
        profile.write_text(
            f"""\
mixed-port: 0
mode: rule
proxies:
  - {{name: {first_name}, type: socks5, server: 127.0.0.1, port: {s1_port}}}
  - {{name: s2-bravo, type: socks5, server: 127.0.0.1, port: {s2_port}}}
proxy-groups:
  - {{name: Main, type: select, proxies: [{first_name}, s2-bravo]}}
  - {{name: 流媒体, type: select, proxies: [s2-bravo]}}
rules:
  - DOMAIN-SUFFIX,corp.test,Main
  - DOMAIN,video.test,流媒体
  - MATCH,REJECT
""",
            encoding="utf-8",
        )

        settings = Path(tmp) / "preferences.json"
        settings.write_text("{}", encoding="utf-8")
        secret = os.urandom(16).hex()
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
        daemon = subprocess.Popen(
            [
                cn,
                "proxy",
                "serve",
                "--sandbox-loopback",
                "--control",
                f"{LOOPBACK}:0",
                "--http-controller",
                f"{LOOPBACK}:0",
                "--profile",
                str(profile),
                "--settings-file", str(settings),
                "--controller-secret", secret,
                "--persist-mode",
                "--state-dir", tmp, "--selection-id", "terminal-fixture",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=flags,
        )
        try:
            ready_q: queue.Queue[str] = queue.Queue(maxsize=1)
            threading.Thread(target=lambda: ready_q.put(daemon.stdout.readline()), daemon=True).start()
            ready = json.loads(ready_q.get(timeout=TIMEOUT))
            proxy_port = int(ready["listening"].rsplit(":", 1)[1])
            ctrl_addr = ready["control"]
            ctrl_port = int(ctrl_addr.rsplit(":", 1)[1])

            def capture(name, session, screen):
                if not (output := os.getenv("CN_TERMINAL_FRAMES")):
                    return
                # Only capture the loopback control sessions, never HTTP credentials.
                frame = Path(output) / f"{name}-{screen.columns}x{screen.lines}"
                frame.parent.mkdir(parents=True, exist_ok=True)
                ansi = session.output_text()
                text = "\n".join("".join(screen.buffer[y][x].data for x in range(screen.columns))
                                 for y in range(screen.lines))
                assert secret not in ansi and secret not in text
                frame.with_suffix(".ansi").write_bytes(ansi.encode("utf-8"))
                frame.with_suffix(".txt").write_bytes((text + "\n").encode("utf-8"))

            check_recipe(cn, Path(tmp), ctrl_addr)
            for subcmd in ("cui", "tui"):
                check_document_tools(cn, Path(tmp), subcmd)
                check_source_review(cn, Path(tmp), subcmd)
                check_local_certificate(cn, Path(tmp), subcmd)
            check_domain_revocation(cn, profile, secret, flags)

            # No controller: review only counts and file paths. A cancelled review
            # must not publish anything; changing the source cannot swap approved bytes.
            for subcmd in ("cui", "tui"):
                source = Path(tmp) / f"{subcmd}-source.txt"
                extra = Path(tmp) / f"{subcmd}-extra.txt"
                extra.write_text("South=http,south.example,8080", encoding="utf-8")
                output = Path(tmp) / f"{subcmd}-result.yaml"
                source.write_text("socks5://alice:private-fixture@edge.example:1080#East", encoding="utf-8")
                form = spawn_pty([cn, subcmd, "--convert"], cols=80, rows=24)
                try:
                    wait_screen(form, "CONVERT", 80, 24)
                    for key, label in [(F11, "隔离自测不抓包"), (F1, "当前 TUN")]:
                        form.send(key)
                        wait_screen(form, label, 80, 24)
                        form.send(b"\x1b")
                        wait_screen(form, "CONVERT", 80, 24)
                    form.send(str(source).encode() + b"\t" + str(output).encode() + b"\r")
                    wait_screen(form, "[y]", 80, 24, private=True)
                    form.send(b"\x1b")
                    wait_screen(form, "Ctrl+N", 80, 24, private=True)
                    assert not output.exists()
                    # Ctrl+N appends a source. Backward cycling from URI selects per-file detection.
                    form.send(b"\x0e" + str(extra).encode() + b"\t\t\t\t\x1b[D")
                    wait_screen(form, "逐文件自动识别", 80, 24, private=True)
                    for key, label in [(b"\x1b[D", "Loon"), (b"\x1b[D", "Quantumult X"), (b"\x1b[C" * 2, "逐文件自动识别")]:
                        form.send(key)
                        wait_screen(form, label, 80, 24, private=True)
                    form.send(b"\r")
                    screen = wait_screen(form, "[y]", 80, 24, private=True)
                    assert "south.example" not in form.output_text()
                    assert "private-fixture" not in form.output_text() and "edge.example" not in form.output_text()
                    # The PTY buffer contains every path prefix, not just the final frame.
                    assert secret not in form.output_text()
                    if frames := os.getenv("CN_TERMINAL_FRAMES"):
                        cells = ["".join(screen.buffer[y][x].data for x in range(screen.columns)) for y in range(screen.lines)]
                        assert secret not in "\n".join(cells)
                        safe = [line.strip() for line in cells if re.fullmatch(
                            r"\s*(?:// CONVERT │ 节点转换|节点 2 / 排除 0 / 重复 0|\[y\] 确认新建   \[Esc\] 返回修改)\s*", line)]
                        assert len(safe) == 3 and secret not in "".join(safe)
                        Path(frames).mkdir(parents=True, exist_ok=True)
                        (Path(frames) / f"{subcmd}-convert-review-80x24.txt").write_text("\n".join(safe) + "\n", encoding="utf-8")
                    source.write_text("socks5://replacement.example:8080#West", encoding="utf-8")
                    form.send(b"y")
                    wait_screen(form, "已新建节点文件", 80, 24, private=True)
                    saved = output.read_text(encoding="utf-8")
                    assert "edge.example" in saved and "replacement.example" not in saved and "rules:" not in saved
                    assert saved.index("edge.example") < saved.index("south.example")
                    assert "private-fixture" not in form.output_text()
                    form.send(b"\x1b")
                    assert form.wait_exit() == 0
                finally:
                    form.close()
                live = spawn_pty([cn, subcmd, "--control", ctrl_addr])
                try:
                    wait_screen(live, "Main" if subcmd == "cui" else "CLASHNEXT")
                    live.send(b"\x1b[20~")
                    wait_screen(live, "CONVERT")
                    live.send(b"\x1b")
                    wait_screen(live, "Main" if subcmd == "cui" else "CLASHNEXT")
                    live.send(b"\x1b" if subcmd == "cui" else b"q")
                    assert live.wait_exit() == 0
                finally:
                    live.close()
                print(f"{subcmd} conversion: offline review, cancel, approved bytes, privacy and live F9 return passed", flush=True)

            for subcmd in ("cui", "tui"):
                live = spawn_pty([cn, subcmd, "--control", ctrl_addr])
                try:
                    wait_screen(live, "F11 测试")
                    if subcmd == "tui":
                        live.send(b"5")
                    screen = wait_screen(live, "普通功能 F6 路由")
                    label_cell(screen, "增强功能")
                    for label in ("F11 测试", "F1 抓包", "Ctrl+D 诊断"):
                        label_cell(screen, label)
                    capture(f"{subcmd}-dns-features", live, screen)
                    live.send(F1)
                    screen = wait_screen(live, "需认证 HTTP 连接", private=True)
                    for label in ("当前 TUN", "固定包头", "60 秒或 256 包", "隔离样例抓取"):
                        label_cell(screen, label)
                    live.send(b"xysc")
                    live.send(b"\x1b")
                    wait_screen(live, "普通功能 F6 路由", private=True)
                    assert not re.search(r"确认清空|确认开始抓包|对端 IP|另存 PCAP|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}", live.output_text(), re.I)
                    live.send(b"\x04")
                    wait_screen(live, "RUNTIME DIAGNOSTICS 运行诊断")
                    live.send(b"\x1b")
                    wait_screen(live, "普通功能 F6 路由")
                    live.send(F11)
                    screen = wait_screen(live, "仅本地隔离自测")
                    label_cell(screen, "测速当前节点或组")
                    label_cell(screen, "查看策略规则")
                    live.send(b"p")
                    wait_screen(live, "路径测试 │ TCP 443")
                    live.send(b"route.corp.test\r")
                    screen = wait_screen(live, "规则索引 0", private=True)
                    label_cell(screen, "代理")
                    assert "route.corp.test" not in live.output_text()
                    live.send(b"\x1b")
                    wait_screen(live, "仅本地隔离自测")
                    live.send(b"\r")
                    screen = wait_screen(live, "自测成功")
                    label_cell(screen, "[Redir-Host]")
                    label_cell(screen, "203.0.113.7")
                    label_cell(screen, "包数 0")
                    live.send(b"\x1b")
                    wait_screen(live, "普通功能 F6 路由")
                    live.send(F11)
                    wait_screen(live, "查看策略规则")
                    live.send(b"r")
                    wait_screen(live, "RULES 规则" if subcmd == "cui" else "ACTIVE CONFIGURATION 当前配置")
                    live.send(b"\x1b" if subcmd == "cui" else b"q")
                    assert live.wait_exit() == 0
                finally:
                    live.close()

                target = Path(tmp) / f"{subcmd}-dns.pcap"
                form = spawn_pty([cn, subcmd, "--test"], cols=80, rows=24)
                try:
                    def lab(marker):
                        return wait_screen(form, marker, 80, 24)

                    lab("隔离自测不抓包")
                    form.send(b"cy\r")
                    screen = lab("自测成功")
                    label_cell(screen, "[Redir-Host]")
                    label_cell(screen, "203.0.113.7")
                    label_cell(screen, "包数 0")
                    assert "另存 PCAP" not in form.output_text()
                    capture(f"{subcmd}-dns-no-capture", form, screen)
                    form.send(b"\t")
                    lab("[Fake-IP]")
                    form.send(b"\r")
                    screen = lab("自测成功")
                    label_cell(screen, "198.18.0.1")
                    label_cell(screen, "包数 0")
                    form.send(b"\x1b")
                    assert form.wait_exit() == 0
                    assert not re.search(r"同意抓取|另存 PCAP|pcap_hex|[0-9a-f]{32,}", form.output_text(), re.I)
                finally:
                    form.close()
                form = spawn_pty([cn, subcmd, "--capture"], cols=80, rows=24)
                try:
                    screen = lab("未连接，请使用已授权")
                    label_cell(screen, "当前 TUN")
                    form.send(b"d")
                    lab("默认不抓包")
                    form.send(b"\t")
                    lab("[Fake-IP]")
                    form.send(b"c")
                    screen = lab("同意抓取样例")
                    label_cell(screen, "仅抓取隔离引擎")
                    capture(f"{subcmd}-dns-consent", form, screen)
                    form.send(b"\x1b")
                    lab("已取消抓包")
                    assert not target.exists()
                    form.send(b"c")
                    lab("同意抓取样例")
                    form.send(b"y")
                    screen = lab("s 另存 PCAP")
                    label_cell(screen, "自测成功")
                    label_cell(screen, "[Fake-IP]")
                    label_cell(screen, "198.18.0.1")
                    label_cell(screen, "包数 2")
                    label_cell(screen, "耗时 ")
                    capture(f"{subcmd}-dns-captured", form, screen)
                    assert not target.exists()
                    form.send(b"s")
                    lab("输入新文件路径")
                    form.send(str(target).encode() + b"\r")
                    lab("确认新建")
                    form.send(b"\x1b")
                    lab("已取消导出")
                    assert not target.exists()
                    form.send(b"s")
                    lab("输入新文件路径")
                    form.send(str(target).encode() + b"\r")
                    lab("确认新建")
                    # A competing file that appears after review must survive approval.
                    target.write_bytes(b"reserved")
                    form.send(b"y")
                    lab("无法确认写入")
                    assert target.read_bytes() == b"reserved"
                    target.unlink()
                    form.send(b"\r")
                    lab("确认新建")
                    form.send(b"y")
                    lab("已新建 PCAP 文件")
                    data = target.read_bytes()
                    check_lab_pcap(data, "198.18.0.1")
                    form.send(b"x")
                    lab("已清空样例抓包")
                    # No old file prompt may reopen, even after a rapid run/clear.
                    form.send(b"s\rcyxc")
                    screen = lab("同意抓取样例")
                    visible = "\n".join(screen.display)
                    assert "解析地址" not in visible and "包数" not in visible
                    form.send(b"\x1b")
                    screen = lab("已取消抓包")
                    assert "另存 PCAP" not in "\n".join(screen.display)
                    assert target.read_bytes() == data
                    form.send(b"\x1b")
                    lab("当前 TUN")
                    form.send(b"\x1b")
                    assert form.wait_exit() == 0
                    assert not re.search(r"pcap_hex|[0-9a-f]{32,}", form.output_text(), re.I)
                finally:
                    form.close()
                print(f"{subcmd} F11 tests: path, rules, offline Redir-Host and Fake-IP without capture; "
                      "F1 capture: control denied, sample consent, cancel, no-clobber, RAW 101 readback, clear and privacy passed", flush=True)

            # Mode persistence alone must not disclose network preferences.
            conn = http.client.HTTPConnection(LOOPBACK, int(ready["http_controller"].rsplit(":", 1)[1]), timeout=TIMEOUT)
            try:
                conn.request("GET", "/v2/settings", headers={"Authorization": "Bearer " + secret})
                response = conn.getresponse()
                assert response.status == 200 and "network_settings" not in json.load(response)
            finally:
                conn.close()

            # The ordinary fixture has no DNS policy. Neither the control socket
            # nor an authenticated but inactive resolver may open a clear review.
            for subcmd in ("cui", "tui"):
                for endpoint_args, message in [
                    (["--control", ctrl_addr], "DNS cache requires --http-controller"),
                    (["--http-controller", ready["http_controller"], "--secret", secret], "no active DNS policy"),
                ]:
                    panel = spawn_pty([cn, subcmd, *endpoint_args])
                    try:
                        wait_screen(panel, "Main" if subcmd == "cui" else "CLASHNEXT")
                        panel.send(b"\x1b[21~")
                        wait_screen(panel, message)
                        assert "DNS CACHE" not in panel.output_text() and secret not in panel.output_text()
                        panel.send(NETWORK)
                        wait_screen(panel, "需认证 HTTP 连接及 --allow-network-control", private=True)
                        wait_screen(panel, "当前 DNS │ 未启用", private=True)
                        panel.send(b"kyay")
                        panel.send(b"\x1b")
                        wait_screen(panel, "Ctrl+E 网络增强", private=True)
                        assert "[y] 确认" not in panel.output_text() and secret not in panel.output_text()
                    finally:
                        panel.close()

            # Use a separate disposable DNS listener. A real client datagram
            # allocates a mapping; the proxy stream must survive both decisions.
            dns_file = Path(tmp) / "dns-review.yaml"
            dns_file.write_text(
                "dns: {enable: true, listen: '127.0.0.1:0', enhanced-mode: fake-ip, "
                "fake-ip-range: 198.18.9.0/24, nameserver: ['127.0.0.1'], direct-nameserver: ['127.0.0.1']}\n"
                + profile.read_text(encoding="utf-8").replace("\nrules:",
                    "\n  - {name: Session, type: url-test, proxies: [s2-bravo], url: 'http://127.0.0.1/session-private', interval: 60}\nrules:"
                    "\n  - DOMAIN,session.test,Session"),
                encoding="utf-8")
            network_settings = Path(tmp) / "network.json"
            network_settings.write_text("{}", encoding="utf-8")
            dns_daemon = subprocess.Popen([cn, "proxy", "serve", "--sandbox-loopback", "--enable-dns", "--allow-tun-capture",
                "--allow-network-control", "--sniff", "--persist-mode", "--settings-file", str(network_settings),
                "--http-controller", f"{LOOPBACK}:0", "--controller-secret", secret, "--profile", str(dns_file)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, creationflags=flags)
            try:
                dns_q = queue.Queue(maxsize=1)
                threading.Thread(target=lambda: dns_q.put(dns_daemon.stdout.readline()), daemon=True).start()
                dns_ready = json.loads(dns_q.get(timeout=TIMEOUT))
                endpoint_args = ["--http-controller", dns_ready["http_controller"], "--secret", secret]
                for subcmd in ("cui", "tui"):
                    check_network(cn, subcmd, dns_ready["http_controller"], secret, dns_file, network_settings, session_probe)
                check_batch(cn, endpoint_args, ready["http_controller"], dns_file, s2_port,
                            batch_started, batch_closed)
                # No controller grant vs. explicit grant on a Mixed-only host. Never
                # record the authenticated session or include its transcript on failure.
                for subcmd in ("cui", "tui"):
                    for endpoint, label in [(ready["http_controller"], "需认证 HTTP 连接"),
                                            (dns_ready["http_controller"], "当前会话未接入 TUN")]:
                        panel = spawn_pty([cn, subcmd, "--http-controller", endpoint, "--secret", secret], cols=48, rows=16)
                        try:
                            wait_screen(panel, "F1 抓包", 48, 16, private=True)
                            panel.send(F1)
                            screen = wait_screen(panel, label, 48, 16, private=True)
                            label_cell(screen, "隔离样例抓取")
                            panel.send(b"xycsp")
                            panel.send(b"\x1b")
                            wait_screen(panel, "F1 抓包", 48, 16, private=True)
                            assert secret not in panel.output_text()
                            assert not re.search(r"确认清空|确认开始抓包|对端 IP|另存 PCAP|pcap_hex|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}", panel.output_text(), re.I)
                        finally:
                            panel.close()
                    print(f"{subcmd} F1: denied and no-TUN hosts stayed read-only at 48 columns", flush=True)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns_socket:
                    dns_socket.settimeout(TIMEOUT)
                    dns_socket.connect((LOOPBACK, int(dns_ready["dns_listening"].rsplit(":", 1)[1])))
                    dns_socket.send(struct.pack("!6H", 123, 256, 1, 0, 0, 0) + b"\x06review\x04corp\x04test\0\0\1\0\1")
                    answer = dns_socket.recv(512)
                    assert answer[:2] == b"\0{" and answer[-4:-1] == bytes([198, 18, 9])
                    mapped = socket.inet_ntoa(answer[-4:])
                for subcmd in ("cui", "tui"):
                    panel = spawn_pty([cn, subcmd, *endpoint_args])
                    try:
                        wait_screen(panel, "Main" if subcmd == "cui" else "CLASHNEXT")
                        port = int(dns_ready["listening"].rsplit(":", 1)[1])
                        with open_socks5_stream(port, "held.corp.test", 443) as stream:
                            for key, result in [(b"\x1b", "已取消清空 DNS 缓存"), (b"y", "已清空上游 DNS 缓存")]:
                                panel.send(b"\x1b[21~")
                                wait_screen(panel, "DNS CACHE")
                                screen = wait_screen(panel, "IPv4 1/")
                                if key == b"y":
                                    capture(f"{subcmd}-dns-cache-review", panel, screen)
                                panel.send(key)
                                wait_screen(panel, result)
                                stream.sendall(b"d")
                                assert stream.recv(4) == b"S1:d"
                                connection = http.client.HTTPConnection(LOOPBACK, int(dns_ready["http_controller"].rsplit(":", 1)[1]), timeout=TIMEOUT)
                                try:
                                    connection.request("POST", "/v2/dns/query", json.dumps({"name": mapped, "type": "reverse"}),
                                        {"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
                                    response = connection.getresponse()
                                    assert response.status == 200 and json.load(response)["domain"] == "review.corp.test"
                                finally:
                                    connection.close()
                        assert secret not in panel.output_text() and "review.corp.test" not in panel.output_text()
                        panel.send(b"\x1b" if subcmd == "cui" else b"q")
                        assert panel.wait_exit() == 0
                    finally:
                        panel.close()
                    print(f"{subcmd} DNS cache: authorization, inactive policy, cancel, clear, reverse mapping and live proxy stream passed", flush=True)
            finally:
                dns_daemon.terminate()
                try:
                    dns_daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    dns_daemon.kill()
                    dns_daemon.wait(timeout=5)

            # 1. Non-TTY guard check for both `cn cui` and `cn tui`
            for subcmd, expected_hint in (("cui", "cn groups"), ("tui", "cn status")):
                non_tty = subprocess.run(
                    [cn, subcmd, "--control", ctrl_addr],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=TIMEOUT,
                )
                assert non_tty.returncode != 0
                assert expected_hint in non_tty.stderr, non_tty.stderr

            groups = [cn, "groups", "--control", ctrl_addr]
            plain_groups = subprocess.check_output(groups, timeout=TIMEOUT).decode().splitlines()
            assert any(line.split()[:2] == ["Main", "select"] for line in plain_groups)
            assert json.loads(subprocess.check_output([*groups, "--json"], timeout=TIMEOUT))["groups"]["Main"]["kind"] == "select"
            # No probes or connections yet. Compare real cells, not code point offsets.
            for colors, expected in [
                ({"NO_COLOR": "1"}, "default"),
                ({"TERM": "dumb", "COLORTERM": "truecolor"}, "default"),
                ({"COLORFGBG": "0;15", "COLORTERM": "truecolor"}, "e5df19"),
                ({"COLORFGBG": "15;0", "COLORTERM": "24bit"}, "d6d119"),
                ({"COLORFGBG": "15;0"}, "d7d700"),
            ]:
                # Pipes and JSON stay free of styling, even when truecolor is advertised.
                status = [cn, "status", "--control", ctrl_addr]
                plain = subprocess.check_output(status, env=terminal_env(colors), timeout=TIMEOUT)
                assert b"\x1b" not in plain and b"ClashNext Runtime Status" in plain
                assert b"up " in plain and b"down " in plain and b"disabled" in plain
                assert any(line.split()[:2] == [b"Mode:", b"RULE"] for line in plain.splitlines()), plain
                wire = subprocess.check_output([*status, "--json"], env=terminal_env(colors), timeout=TIMEOUT)
                assert b"\x1b" not in wire and json.loads(wire)["mode"] == "rule"
                if sys.platform != "win32":
                    cli = spawn_pty(status, colors=colors)
                    try:
                        screen = wait_screen(cli, "规则命中")
                        assert any(line.split()[:2] == ["Mode:", "RULE"] for line in screen.display)
                        label_cell(screen, "Loopback sandbox")
                        check_ink(screen, expected, {
                            "Runtime Status": "requests", "Mode:": "policy", "Engine:": "diagnostics",
                            "Rules Loaded:": "rules", "DNS Takeover:": "dns", "规则命中": "rules",
                            "UP ": "rules", "DOWN ": "requests", "↑": "rules", "↓": "requests",
                        })
                        label_cell(screen, "TUN Stack:     OFF")
                        assert len({line.index(title) for line, title in zip(screen.display[1:5],
                                    ("Engine:", "TUN Stack:", "Scope:", "Fake-IP Pool:"))}) == 1
                        if expected != "default":
                            assert label_cell(screen, "[STATUS]").bg == expected
                        else:
                            assert "ClashNext Runtime Status" in screen.display[0]
                        assert cli.wait_exit() == 0
                        if expected in ("e5df19", "d6d119"):
                            capture("status-" + expected, cli, screen)
                    finally:
                        cli.close()
                    traffic = spawn_pty([cn, "traffic", "--control", ctrl_addr], colors=colors)
                    try:
                        wait_screen(traffic, "今日流量")
                        screen = wait_screen(traffic, "- 未采样 │ · 0 B")
                        check_hourly_window(screen)
                        check_ink(screen, expected, {
                            "Upload Rate:": "rules", "Download Rate:": "requests",
                            "Total Uploaded:": "rules", "Total Downloaded:": "requests",
                        })
                        assert traffic.wait_exit() == 0
                    finally:
                        traffic.close()
                    for args, end, labels in [
                        (["nodes"], "s2-bravo", {"NODE": "nodes", "PROTO": "policy", "HEALTH": "nodes", "LAST_ERR": "diagnostics"}),
                        (["trace", "peak.corp.test"], "Final Action:", {"Route Trace": "trace", "DNS Step:": "dns", "Rule Step:": "rules"}),
                    ]:
                        table = spawn_pty([cn, *args, "--control", ctrl_addr], cols=200, colors=colors)
                        try:
                            screen = wait_screen(table, end, cols=200)
                            assert table.wait_exit() == 0
                            check_ink(screen, expected, labels)
                            if args[0] == "nodes":
                                # Both full names (one wide) and the Chinese health label must
                                # leave the protocol, health and handshake columns aligned.
                                label_cell(screen, first_name)
                                for header, value in [("PROTO", "SOCKS5"), ("HEALTH", "未采样"), ("HS_RTT", "-")]:
                                    col = screen.display[0].index(header)
                                    for y in (1, 2):
                                        rest = "".join(screen.buffer[y][x].data for x in range(col, screen.columns))
                                        assert rest.startswith(value + " "), (header, y, rest)
                            else:
                                assert any(line.split() == ["Routing", "Mode:", "RULE"] for line in screen.display)
                                label_cell(screen, "peak.corp.test (TCP)")
                                label_cell(screen, "域名透传")
                                label_cell(screen, "运行中配置")
                                label_cell(screen, "Main (SELECT) -> s1-alpha")
                                label_cell(screen, "SOCKS5, 未采样")
                            if expected in ("e5df19", "d6d119"):
                                capture(args[0] + "-" + expected, table, screen)
                        finally:
                            table.close()
                empty = spawn_pty([cn, "tui", "--control", ctrl_addr], colors=colors)
                try:
                    screen = wait_screen(empty, "网络路径")
                    label_cell(screen, "端口监听中 │ 模式 [RULE] │ 接管 仅本地端口")
                    if sys.platform == "linux":
                        wait_screen(empty, "F3/F4/F5 端口/系统/增强模式（TUN）")
                    label_cell(screen, "没有匹配的连接")
                    label_cell(screen, "节点 可用/总 未采样/2")
                    check_ink(screen, expected, {
                        "实时连接": "requests", "今日按策略": "policy", "路由说明": "trace",
                        "出口核验": "trace", "网络路径": "trace", "节点 可用/总": "nodes",
                        "UP ": "rules", "DOWN ": "requests",
                    })
                    check_ink(screen, expected, {
                        "2:策略": "policy", "3:连接": "requests", "4:配置": "config",
                        "5:网络增强": "trace", "6:偏好": "diagnostics",
                    }, graphite=True)
                    selected = label_cell(screen, "[1:首页]")
                    if sys.platform != "win32":
                        assert selected.bg == expected, selected
                        if expected == "default":
                            assert selected.reverse, selected
                        else:
                            assert selected.fg == ("121212" if expected == "d7d700" else "161616"), selected
                    if expected in ("e5df19", "d6d119"):
                        capture("tui-empty-" + expected, empty, screen)
                    empty.send(b"5")
                    screen = wait_screen(empty, "DNS enabled:")
                    check_ink(screen, expected, {"NETWORK 网络增强": "trace", "DNS enabled:": "dns"})
                    empty.send(b"\x04")
                    screen = wait_screen(empty, "RUNTIME DIAGNOSTICS 运行诊断")
                    check_ink(screen, expected, {"RUNTIME DIAGNOSTICS 运行诊断": "diagnostics"}, graphite=True)
                    empty.send(b"\x1b")
                    wait_screen(empty, "DNS enabled:")
                    empty.send(b"q")
                    assert empty.wait_exit() == 0
                finally:
                    empty.close()
                cui_cancel = spawn_pty([cn, "cui", "--control", ctrl_addr], cols=114, colors=colors)
                try:
                    screen = wait_screen(cui_cancel, "[SOCKS5] 未采样 HS=", cols=114)
                    label_cell(screen, "Main (SELECT ->")
                    label_cell(screen, "活动连接 0 │ 最近采样 未采样")
                    label_cell(screen, "[NODES]  │  RULE  │")
                    if sys.platform == "linux":
                        wait_screen(cui_cancel, "F3/F4/F5 端口/系统/增强模式（TUN）", cols=114)
                    check_ink(screen, expected, {
                        "[NODES]": "nodes", "// GROUPS": "policy", "握手 RTT": "nodes", "出口": "trace",
                    }, graphite=True)
                    heading = next(y for y, line in enumerate(screen.display) if "握手 RTT" in line)
                    focus = next(y for y, line in enumerate(screen.display) if "> [ACTIVE]" in line)
                    assert first_name in "\n".join(screen.display)
                    assert not any("[SOCKS5] UP" in line or "[SOCKS5] DOWN" in line for line in screen.display)
                    hs = next(x for x in range(screen.columns) if screen.buffer[heading][x].data == "握")
                    cells = screen.buffer[focus]
                    assert cells[hs - 1].data == " " and cells[hs].data == "未", screen.display[focus]
                    # ConPTY can remap RGB to the host console palette.
                    if sys.platform != "win32":
                        assert cells[hs].bg == expected, (expected, cells[hs])
                    if expected in ("e5df19", "d6d119"):
                        capture("cui-" + expected, cui_cancel, screen)
                    cui_cancel.send(b"\t")
                    screen = wait_screen(cui_cancel, ">*", cols=114)
                    check_ink(screen, expected, {"[GROUPS]": "policy", "成员": "nodes"}, graphite=True)
                    cui_cancel.send(b"\t")
                    wait_screen(cui_cancel, "> [ACTIVE]", cols=114)
                    cui_cancel.send(b"\x1b")
                    assert cui_cancel.wait_exit() == 0
                finally:
                    cui_cancel.close()
                assert control_call(ctrl_port, {"op": "snapshot"})["groups"]["Main"]["now"] == first_name
            print("114-column CUI: wide names, metric alignment, focus and cancel passed", flush=True)

            # 2. Open long-lived stream on s1-alpha before switching via `cn cui`
            held = open_socks5_stream(proxy_port, "peak.corp.test", 443)
            try:
                held.sendall(b"1")
                assert held.recv(4) == b"S1:1"
                if sys.platform != "win32":
                    # The connection has an observed handshake now. Interactive
                    # labels change case; piped data and identifiers do not.
                    for args, marker, plain_text in [
                        (["trace", "peak.corp.test"], "SOCKS5, UP, RTT=", "healthy, rtt="),
                        (["nodes"], "SOCKS5     UP", "up"),
                        (["connections"], "Main › " + first_name, first_name + " <- Main"),
                    ]:
                        argv = [cn, *args, "--control", ctrl_addr]
                        assert plain_text in subprocess.check_output(argv, timeout=TIMEOUT).decode()
                        live = spawn_pty(argv, cols=200)
                        try:
                            wait_screen(live, marker, cols=200)
                            assert live.wait_exit() == 0
                        finally:
                            live.close()

                # 3. Cancel a pending change with an open connection and read back the JSON result.
                cancel_json = spawn_pty([cn, "cui", "--control", ctrl_addr, "--json"])
                try:
                    cancel_json.wait_for("s1-alpha")
                    cancel_json.send(b"bravo")
                    wait_screen(cancel_json, "> s2-bravo")
                    cancel_json.send(b"\x1b")
                    cancel_json.wait_for('"cancelled"')
                    assert cancel_json.wait_exit() == 0
                    assert '"changed":false' in cancel_json.output_text().replace(" ", "")
                finally:
                    cancel_json.close()
                assert control_call(ctrl_port, {"op": "snapshot"})["groups"]["Main"]["now"] == first_name

                # 4. `cn cui`: fuzzy filter `bravo` + Enter switches Main -> s2-bravo;
                # new connection hits s2-bravo while `held` stays on s1-alpha!
                cui_ok = spawn_pty([cn, "cui", "--control", ctrl_addr, "--json"], cols=180)
                try:
                    cui_ok.wait_for("s1-alpha")
                    cui_ok.send(b"bravo\r")
                    cui_ok.wait_for('"selected"')
                    assert cui_ok.wait_exit() == 0
                    output = cui_ok.output_text()
                    assert '"selected":"s2-bravo"' in output.replace(" ", ""), output[-1200:]
                finally:
                    cui_ok.close()

                assert control_call(ctrl_port, {"op": "snapshot"})["groups"]["Main"]["now"] == "s2-bravo"
                with open_socks5_stream(proxy_port, "fresh.corp.test", 443) as fresh:
                    fresh.sendall(b"2")
                    assert fresh.recv(4) == b"S2:2"
                held.sendall(b"3")
                assert held.recv(4) == b"S1:3"
                with open_socks5_stream(proxy_port, "video.test", 443) as video:
                    video.sendall(b"4")
                    assert video.recv(4) == b"S2:4"

                # Visit each page, then inspect the connection established before the switch.
                tui_sess = spawn_pty(
                    [cn, "tui", "--control", ctrl_addr, "--refresh-ms", "200"],
                    colors={"COLORFGBG": "0;15", "COLORTERM": "truecolor"},
                )
                try:
                    wait_screen(tui_sess, "实时连接")
                    wait_screen(tui_sess, "今日流量 ↑")
                    screen = wait_screen(tui_sess, "今日按策略")
                    label_cell(screen, "节点 可用/总 2/2")
                    capture("tui-home", tui_sess, screen)
                    snapshot = control_call(ctrl_port, {"op": "snapshot"})
                    if len(snapshot["traffic"]["daily"]["days"]) == 1:
                        wait_screen(tui_sess, "流媒体")
                        screen = wait_screen(tui_sess, "网络路径")
                        # The real ring and its two legend swatches must agree. ConPTY
                        # can remap RGB values, but still has to draw both labels.
                        wait_screen(tui_sess, "Main")
                        if sys.platform != "win32":
                            def series_colors(glyph):
                                return {screen.buffer[y][x].fg for y in range(5, 13)
                                        for x in range(60, 120) if screen.buffer[y][x].data == glyph}
                            assert series_colors("█") == {"1a9a9f", "3e7bfa"}, screen.display
                            assert series_colors("▪") == series_colors("█"), screen.display
                    tui_sess.send(b"v")
                    wait_screen(tui_sess, "今日每小时 │ 上传+下载")
                    screen = wait_screen(tui_sess, "- 未采样 │ · 0 B")
                    check_hourly_window(screen)
                    check_ink(screen, "e5df19", {
                        "TRAFFIC 流量": "requests", "↑": "rules", "↓": "requests",
                        "上传+": "rules", "下载": "requests",
                    })
                    tui_sess.send(b"w")
                    wait_screen(tui_sess, "近 7 天")
                    tui_sess.send(b"b")
                    wait_screen(tui_sess, "今日按实际节点")
                    # The closed stream must not disappear when the group or date view changes.
                    snapshot = control_call(ctrl_port, {"op": "snapshot"})
                    if len(snapshot["traffic"]["daily"]["days"]) == 1:
                        wait_screen(tui_sess, "s2-bravo")
                        wait_screen(tui_sess, "s1-alpha")
                    tui_sess.send(b"b")
                    wait_screen(tui_sess, "今日按实测出口")
                    if len(snapshot["traffic"]["daily"]["days"]) == 1:
                        wait_screen(tui_sess, "出口未确认")
                    tui_sess.send(b"v")
                    wait_screen(tui_sess, "实时连接")
                    for key, marker in ((b"\t", "s2-bravo"), (b"4", "ACTIVE CONFIGURATION 当前配置"),
                                        (b"5", "NETWORK 网络增强"), (b"6", "CONTROLLER SETTINGS 控制器设置")):
                        tui_sess.send(key)
                        wait_screen(tui_sess, marker)
                    tui_sess.send(b"4")
                    wait_screen(tui_sess, "No.0001 │ 命中 2")
                    tui_sess.send(b"\r")
                    wait_screen(tui_sess, "No.0001 活动连接")
                    wait_screen(tui_sess, "peak.corp.test")
                    tui_sess.send(b"r")
                    wait_screen(tui_sess, "筛选 全部")
                    tui_sess.send(b"3")
                    tui_sess.send(b"/peak\r")
                    wait_screen(tui_sess, "筛选 「peak」")
                    wait_screen(tui_sess, "实际出站: s1-alpha")
                    wait_screen(tui_sess, "所选节点: s1-alpha")
                    wait_screen(tui_sess, "连接时出口: 出口未确认")
                    tui_sess.send(b"t")
                    wait_screen(tui_sess, "[OBSERVED / 已观测]")
                    screen = wait_screen(tui_sess, "最终动作: PROXY")
                    label_cell(screen, "规则: 已命中  索引 0  DOMAIN-SUFFIX -> Main")
                    label_cell(screen, "DOMAIN-SUFFIX[0] › Main › s1-alpha")
                    label_cell(screen, "策略链: ▪ Main › ▪ s1-alpha")
                    active = control_call(ctrl_port, {"op": "snapshot"})["connections"]
                    held_id, = (c["id"] for c in active if c["host"] == "peak.corp.test")
                    label_cell(screen, f"端口 443  TCP  ID {held_id}")
                    label_cell(screen, "DNS: 域名透传  IP 未采样")
                    label_cell(screen, "策略组: Main (SELECT) ->")
                    label_cell(screen, "(SOCKS5)")
                    assert "Some(" not in "\n".join(screen.display)
                    capture("tui-trace", tui_sess, screen)
                    tui_sess.resize(64, 20)
                    tui_sess.send(b"4")
                    wait_screen(tui_sess, "Loaded rules:", 64, 20)
                    wait_screen(tui_sess, "Routing mode: RULE", 64, 20)
                    tui_sess.send(b"3")
                    wait_screen(tui_sess, "筛选 「peak」", 64, 20)
                    tui_sess.send(b"/q")
                    wait_screen(tui_sess, "peakq_", 64, 20)
                    tui_sess.send(("x" * 50 + "mno节点").encode("utf-8"))
                    screen = wait_screen(tui_sess, "mno节点_", 64, 20)
                    label_cell(screen, "筛选 「…")
                    label_cell(screen, "mno节点|」")
                    capture("tui-filter", tui_sess, screen)
                    tui_sess.send(b"\x1b")
                    wait_screen(tui_sess, "筛选 「peak」", 64, 20)
                    tui_sess.send(b"t")
                    wait_screen(tui_sess, "> // ROUTE INSPECTOR 路由说明", 64, 20)
                    tui_sess.send(b"h")
                    wait_screen(tui_sess, "> // CONNECTIONS", 64, 20)
                    tui_sess.resize(120, 36)
                    tui_sess.send(b"m")
                    deadline = time.monotonic() + TIMEOUT
                    while time.monotonic() < deadline:
                        if control_call(ctrl_port, {"op": "snapshot"})["mode"] == "global":
                            break
                        time.sleep(0.08)
                    else:
                        raise AssertionError("TUI 'm' key did not switch live mode to global")
                    wait_screen(tui_sess, "Temporary mode: GLOBAL")
                    tui_sess.send(b"q")
                    assert tui_sess.wait_exit() == 0
                finally:
                    tui_sess.close()
            finally:
                held.close()

            endpoint = ["--http-controller", ready["http_controller"], "--secret", secret]
            f6, f7 = b"\x1b[17~", b"\x1b[18~"
            assert json.loads(settings.read_text()) == {}
            assert not list(Path(tmp).glob("selection-*.json"))
            picker = spawn_pty([cn, "cui", "--group", "Main", *endpoint])
            try:
                picker.wait_for("s2-bravo")
                f8 = b"\x1b[19~"
                picker.send(b"bravo")
                picker.send(f8)
                wait_screen(picker, "Save selection? [y/Esc] Main -> s2-bravo")
                wait_screen(picker, "// REVIEW")
                assert secret not in picker.output_text()
                picker.send(b"\x1b")
                wait_screen(picker, "Selection save cancelled")
                assert not list(Path(tmp).glob("selection-*.json"))
                picker.send(f8)
                wait_screen(picker, "Save selection? [y/Esc] Main -> s2-bravo")
                picker.send(b"y")
                wait_screen(picker, "Saved selection: Main -> s2-bravo")
                pins, = Path(tmp).glob("selection-*.json")
                assert json.loads(pins.read_text()) == {"Main": "s2-bravo"}
                picker.send(f7)
                wait_screen(picker, "Save GLOBAL? [y/Esc] Configured: RULE (inherited)")
                picker.send(b"\x1b")
                wait_screen(picker, "Save cancelled")
                assert json.loads(settings.read_text()) == {}
                picker.send(f7)
                wait_screen(picker, "Save GLOBAL? [y/Esc] Configured: RULE (inherited)")
                settings.write_text('{"ipv6":false}', encoding="utf-8")
                picker.send(b"y")
                wait_screen(picker, "settings conflict")
                assert json.loads(settings.read_text()) == {"ipv6": False}
                assert control_call(ctrl_port, {"op": "snapshot"})["mode"] == "global"
                picker.send(f7)
                wait_screen(picker, "Save GLOBAL? [y/Esc] Configured: RULE (inherited)")
                picker.send(b"y")
                wait_screen(picker, "Saved mode: GLOBAL")
                assert json.loads(settings.read_text()) == {"ipv6": False, "mode": "global"}
                picker.send(f6)
                wait_screen(picker, "Temporary mode: DIRECT")
                assert json.loads(settings.read_text())["mode"] == "global"
                picker.send(b"\x1b")
                assert picker.wait_exit() == 0
            finally:
                picker.close()
            panel = spawn_pty([cn, "tui", *endpoint])
            try:
                wait_screen(panel, "实时连接")
                panel.send(f7)
                wait_screen(panel, "Save DIRECT?")
                wait_screen(panel, "Configured: GLOBAL (local)")
                wait_screen(panel, "// REVIEW")
                assert secret not in panel.output_text()
                panel.send(b"y")
                wait_screen(panel, "Saved mode: DIRECT")
                panel.send(b"2")
                wait_screen(panel, "> // GROUPS")
                wait_screen(panel, "s1-alpha")
                panel.send(b"l")
                wait_screen(panel, "> // NODES")
                panel.send(f8)
                wait_screen(panel, "Save selection?")
                panel.send(b"\x1b")
                wait_screen(panel, "Selection save cancelled")
                assert json.loads(pins.read_text()) == {"Main": "s2-bravo"}
                panel.send(b"q")
                assert panel.wait_exit() == 0
            finally:
                panel.close()
            saved = json.loads(subprocess.check_output(
                [cn, "mode", *endpoint, "--settings", "--json"], timeout=TIMEOUT,
            ))
            assert saved["settings"]["mode"] == {"source": "local", "value": "direct"}
            mode = [cn, "mode", *endpoint]
            assert subprocess.check_output(mode, timeout=TIMEOUT) == b"Routing Mode: direct\n"
            configured = subprocess.check_output([*mode, "--settings"], timeout=TIMEOUT)
            assert configured == f"Configured Mode: direct (local)\nRevision: {saved['revision']}\n".encode()
            if sys.platform != "win32":
                cli = spawn_pty([*mode, "--settings"])
                try:
                    wait_screen(cli, "Configured Mode: DIRECT (local)")
                    assert cli.wait_exit() == 0
                finally:
                    cli.close()
            assert control_call(ctrl_port, {"op": "snapshot"})["mode"] == "direct"
            print("CUI/TUI mode preview, cancellation, conflict and CLI readback passed", flush=True)

            # Probe the same named peer through the real daemon. Preserve the old
            # numeric probe in JSON but never show it as the current result.
            def probe(path: str, budget: int) -> dict:
                request = {"op": "probe", "target": "s2-bravo", "timeout_ms": budget,
                           "url": f"http://{LOOPBACK}/{path}"}
                return control_call(ctrl_port, request)["results"]["s2-bravo"]

            nodes_cmd = [cn, "nodes", "--control", ctrl_addr]
            assert probe("ok", 3000)["ok"]
            last = control_call(ctrl_port, {"op": "snapshot"})["nodes"]["s2-bravo"]["probe_rtt_ms"]
            assert last is not None
            assert probe("wait", 500)["error"] == "probe timed out"
            raw = json.loads(subprocess.check_output([*nodes_cmd, "--json"], timeout=TIMEOUT))["nodes"]["s2-bravo"]
            assert raw["last_error"] == "timed_out" and raw["probe_rtt_ms"] == last
            def filtered_nodes(kind):
                result = subprocess.check_output([*nodes_cmd, "--filter", kind, "--json"], timeout=TIMEOUT)
                return json.loads(result)["nodes"]

            assert list(filtered_nodes("timeout")) == ["s2-bravo"]
            assert not filtered_nodes("mismatch")
            assert set(filtered_nodes("unverified")) == {first_name, "s2-bravo"}
            plain = subprocess.check_output([*nodes_cmd, "--filter", "timeout"], timeout=TIMEOUT).decode()
            assert "s2-bravo" in plain and first_name not in plain and "timed_out" in plain
            for mode in ("nodes", "cui", "tui"):
                terminal = spawn_pty([cn, mode, "--control", ctrl_addr], cols=160)
                try:
                    if mode == "tui":
                        wait_screen(terminal, "实时连接", cols=160)
                        terminal.send(b"2")
                    screen = wait_screen(terminal, "timed_out" if mode == "nodes" else "PROBE=超时", cols=160)
                    if mode == "nodes":
                        y = next(i for i, line in enumerate(screen.display) if line.startswith("s2-bravo"))
                        row = screen.display[y]
                        assert row.split()[4] == "超时" and row.split()[5].endswith("ms"), row
                        col = screen.display[0].index("EWMA_RTT")
                        assert screen.buffer[y][col].data.isdigit(), row
                        assert y == 2 and screen.display[1].startswith(first_name), screen.display[:4]
                        for title, value in [("EXIT_STATUS", "未核验"), ("EXIT_IP / ASN", "-")]:
                            col = screen.display[0].index(title)
                            assert screen.buffer[y][col].data == value[0], (title, row)
                    capture(mode + "-timeout", terminal, screen)
                    if mode != "nodes":
                        for label in ("超时", "出口不符", "出口未确认", "全部"):
                            terminal.send(b"\x1b[24~")
                            current = wait_screen(terminal, "节点筛选：" + label, cols=160)
                            text = "\n".join(current.display)
                            # The group column can still show its active member.
                            assert ("PROBE=超时" in text) == (label != "出口不符"), text
                            if label == "超时":
                                capture(mode + "-filter-timeout", terminal, current)
                            if label == "出口不符":
                                terminal.send(b"t")
                                wait_screen(terminal, "没有匹配的成员，未发起探测", cols=160)
                        terminal.send(b"q" if mode == "tui" else b"\x1b")
                    assert terminal.wait_exit() == 0
                finally:
                    terminal.close()
            for cols in (48, 80, 120):
                terminal = spawn_pty(nodes_cmd, cols=cols, colors={"NO_COLOR": "1"})
                try:
                    screen = wait_screen(terminal, "EXIT_IP / ASN=-", cols=cols, occurrences=2)
                    text = "\n".join(screen.display)
                    assert "NODE=" + first_name in text and "NODE=s2-bravo" in text, text
                    assert "PROBE_RTT=超时" in text and text.count("EXIT_STATUS=未核验") == 2, text
                    assert "LAST_ERR=timed_out" in text and "EWMA_RTT=" in text and "DISCONNECTS=" in text, text
                    capture("nodes-timeout", terminal, screen)
                    assert terminal.wait_exit() == 0
                finally:
                    terminal.close()
            print("CLI nodes: 48/80/120 labeled records and aligned 160-column exit headings passed", flush=True)
            picker = spawn_pty([cn, "cui", "--control", ctrl_addr], cols=48)
            try:
                screen = wait_screen(picker, "ERR=timed_out", cols=48)
                text = "\n".join(screen.display)
                active = text.split("> [ACTIVE] s2-bravo", 1)[1]
                assert "PROBE=超时" in active and "EWMA=" in active, text
                assert f"OK/FAIL={raw['success_count']}/{raw['failure_count']}" in active, text
                assert "OK/FAI…" not in text and "ERR=timed_out" in active, text
                capture("cui-timeout", picker, screen)
                picker.send(b"\x1b")
                assert picker.wait_exit() == 0
            finally:
                picker.close()
            print("48-column CUI: complete probe, counts, error and active member verified", flush=True)
            assert probe("ok", 3000)["ok"]
            assert not filtered_nodes("timeout")
            print("Node filters: CLI and both panels agree on timeout, mismatch, unknown region, empty probe and recovery", flush=True)
            recovered = subprocess.check_output(nodes_cmd, timeout=TIMEOUT).decode().splitlines()
            row = next(line for line in recovered if line.startswith("s2-bravo"))
            assert row.split()[4].endswith("ms") and "timed_out" not in row, row
            print("CLI/CUI/TUI probe: success, timeout with retained history, and live recovery passed", flush=True)
            for subcmd in ("cui", "tui"):
                panel = spawn_pty([cn, subcmd, "--control", ctrl_addr, "--probe-url", f"http://{LOOPBACK}/ok"])
                try:
                    wait_screen(panel, "F11 测试")
                    panel.send(F11)
                    wait_screen(panel, "测速当前节点或组")
                    panel.send(b"t")
                    wait_screen(panel, "确认单次测速", private=True)
                    panel.send(b"y")
                    screen = wait_screen(panel, "测速完成 │ HTTP")
                    assert re.search(r"测速完成 │ HTTP \d+ms │ 握手 \d+ms", "\n".join(screen.display))
                finally:
                    panel.close()
                print(f"{subcmd} F11: live latency shortcut completed in loopback sandbox", flush=True)

            # Transition the real disposable daemon. The control socket stays up
            # while the Mixed listener rejects traffic, including DIRECT.
            def guard(payload, enabled, tripped, label):
                connection = http.client.HTTPConnection(LOOPBACK, int(ready["http_controller"].rsplit(":", 1)[1]), timeout=TIMEOUT)
                try:
                    connection.request("PUT", "/v2/kill-switch", json.dumps(payload),
                                       {"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
                    response = connection.getresponse()
                    assert response.status == 200, response.status
                    result = json.load(response)
                    assert result["enabled"] is enabled and result["tripped"] is tripped
                finally:
                    connection.close()
                status = [cn, "status", "--control", ctrl_addr]
                raw = json.loads(subprocess.check_output([*status, "--json"], timeout=TIMEOUT))["takeover"]
                assert raw["proxy_listening"] and raw["kill_switch"] is enabled and raw["kill_switch_tripped"] is tripped
                plain = subprocess.check_output(status, timeout=TIMEOUT).decode()
                assert label in plain and "仅此内核" in plain and "\x1b" not in plain
                assert "当前 DNS │ 未启用" in plain and "自动组测速 │ 未启用" in plain
                if tripped:
                    assert "含直连" in plain and "通过控制器重置" in plain

            guard({"enabled": True}, True, False, "故障阻断待命")
            guard({"action": "disconnect"}, True, False, "故障阻断待命")
            guard({"action": "trip"}, True, True, "内核已阻断")
            live = spawn_pty([cn, "tui", "--control", ctrl_addr], cols=80)
            try:
                screen = wait_screen(live, "端口监听中", cols=80)
                label_cell(screen, "内核已阻断")
                capture("tui-guard-blocked", live, screen)
                picker = spawn_pty([cn, "cui", "--control", ctrl_addr], cols=48)
                try:
                    screen = wait_screen(picker, "ERR=", cols=48, occurrences=2)
                    label_cell(screen, "快照：内核已阻断")
                    assert len(re.findall(r"OK/FAIL=\d+/\d+", "\n".join(screen.display))) == 2, screen.display
                    capture("cui-guard-blocked", picker, screen)
                    picker.send(b"\x1b")
                    assert picker.wait_exit() == 0
                finally:
                    picker.close()
                guard({"action": "reset"}, True, False, "故障阻断待命")
                screen = wait_screen(live, "故障阻断待命", cols=80)
                assert "内核已阻断" not in "\n".join(screen.display)
                capture("tui-guard-reset", live, screen)
                guard({"enabled": False}, False, False, "故障阻断关闭")
                wait_screen(live, "故障阻断关闭", cols=80)
                live.send(b"q")
                assert live.wait_exit() == 0
            finally:
                live.close()
            print("CLI/CUI/TUI guard: voluntary disconnect, fault with live listener, explicit reset and disarm passed", flush=True)
        finally:
            stop_event.set()
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)

    print("PTY/ConPTY verification of cn cui and cn tui passed", flush=True)


if __name__ == "__main__":
    if sys.platform == "win32" and sys.argv[1:2] == ["--conpty-child"]:
        flags = os.O_RDWR | os.O_BINARY
        console_in = os.open("CONIN$", flags)
        try:
            console_out = os.open("CONOUT$", flags)
            try:
                code = subprocess.call(sys.argv[3:], stdin=console_in, stdout=console_out, stderr=console_out,
                                       env=terminal_env(json.loads(sys.argv[2])))
            finally:
                os.close(console_out)
        finally:
            os.close(console_in)
        raise SystemExit(code)
    main()
