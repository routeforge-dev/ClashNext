"""Temporary screenshot job: CN runs as the child of each VTE, not an ANSI replay."""
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

import gi
gi.require_version('Gtk', '3.0')
gi.require_version('Gdk', '3.0')
gi.require_version('Vte', '2.91')
from gi.repository import Gdk, Gio, GLib, Gtk, Pango, Vte
sys.path.insert(0, str(Path(__file__).resolve().parent))
from tui_pty_test import control_call, open_socks5_stream, serve_tagged_socks5

CN, DEST = sys.argv[1], Path(sys.argv[2])


def color(code):
    c = Gdk.RGBA()
    assert c.parse(code)
    return c


def render(ctrl, theme, name, cols, rows, argv, markers):
    window = Gtk.Window()
    window.set_decorated(False)
    term = Vte.Terminal()
    term.set_scrollback_lines(0)
    term.set_font(Pango.FontDescription.from_string('DejaVu Sans Mono 13'))
    term.set_cell_height_scale(1.14)
    term.set_size(cols, rows)
    light = theme == 'light'
    term.set_color_background(color('#F6F5F0' if light else '#15161C'))
    term.set_color_foreground(color('#1E2027' if light else '#ECEDEF'))
    term.set_cursor_blink_mode(Vte.CursorBlinkMode.OFF)
    window.add(term)
    window.show_all()
    term.grab_focus()
    finished = []
    term.connect('child-exited', lambda _, status: finished.append(status))
    context = GLib.MainContext.default()
    def events():
        while context.pending():
            context.iteration(False)
    def visible():
        stream = Gio.MemoryOutputStream.new_resizable()
        term.write_contents_sync(stream, Vte.WriteFlags.DEFAULT, None)
        stream.close(None)
        return stream.steal_as_bytes().get_data().decode('utf-8')
    def wait_for(wanted):
        deadline = time.monotonic() + 12
        while True:
            events()
            text = visible()
            if all(m in text for m in wanted):
                return
            if time.monotonic() >= deadline or (finished and finished[0] != 0):
                raise RuntimeError((name, wanted, finished, text[:2000]))
            time.sleep(.04)
    def save(view):
        time.sleep(.15)
        events()
        window.get_window().get_display().sync()
        w, h = window.get_size()
        img = Gdk.pixbuf_get_from_window(window.get_window(), 0, 0, w, h)
        dest = DEST / f'{view}-{theme}.png'
        img.savev(str(dest), 'png', [], [])
        text = visible()
        assert '最新流量统计未保存' not in text, (view, 'private history not checkpointed')
        dest.with_suffix('.txt').write_text(text)
        print(dest.name, term.get_column_count(), term.get_row_count(), w, h, flush=True)
        assert w < 1920 and h < 1200 and dest.stat().st_size > 5000
    try:
        events()
        env = ['COLORTERM=truecolor', 'COLORFGBG=' + ('0;15' if light else '15;0')]
        ok, pid = term.spawn_sync(Vte.PtyFlags.DEFAULT, os.getcwd(), [CN, *argv, '--control', ctrl], env,
                                  GLib.SpawnFlags.DEFAULT, None, None, None)
        assert ok and pid > 0
        wait_for(markers)
        save(name)
        if name == 'tui':
            term.feed_child(b'v')
            wait_for(['TRAFFIC 流量', '今日每小时', '- 未采样 │ · 0 B', '峰值', '流媒体'])
            save('hours')
            term.feed_child(b'w')
            wait_for(['近 7 天', '已记录', '合计', '节点选择'])
            save('week')
            term.feed_child(b'v')
            wait_for(['实时连接', '网络路径'])
            term.feed_child(b'3')
            wait_for(['ROUTE INSPECTOR', 'download.test'])
            term.feed_child(b't')
            wait_for(['域名透传', '最终动作: PROXY', '已命中', 'SOCKS5', 'DOMAIN[0] › 节点选择 › 本地中继 A'])
            save('inspector')
            term.feed_child(b'q')
        if name == 'cui':
            term.feed_child(b'\t')
            wait_for(['[GROUPS]', '>*'])
            term.feed_child(b'\x1b')
        deadline = time.monotonic() + 5
        while not finished and time.monotonic() < deadline:
            events()
            time.sleep(.03)
        assert finished == [0], (name, finished)
    finally:
        window.destroy()
        events()


with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
    os.environ.pop('NO_COLOR', None)
    stop = threading.Event()
    names = ('本地中继 A', '本地中继 B', '本地中继 C', '本地中继 D')
    groups = ('节点选择', '流媒体', 'AI 服务', '漏网之鱼')
    profile = Path(tmp) / 'loopback.yaml'
    lines = ['mixed-port: 0', 'mode: rule', 'proxies:']
    for n, node in enumerate(names):
        listener = stack.enter_context(socket.socket())
        listener.bind(('127.0.0.1', 0))
        listener.listen(8)
        threading.Thread(target=serve_tagged_socks5, args=(listener, b'OK:', stop), daemon=True).start()
        lines.append(f'  - {{name: "{node}", type: socks5, server: 127.0.0.1, port: {listener.getsockname()[1]}}}')
    lines.append('proxy-groups:')
    for i, group in enumerate(groups):
        members = json.dumps(names[i:] + names[:i], ensure_ascii=False)
        lines.append(f'  - {{name: "{group}", type: select, proxies: {members}}}')
    hosts = ('download.test', 'video.test', 'chat.test', 'docs.test')
    lines += ['rules:'] + [f'  - DOMAIN,{host},{group}' for host, group in zip(hosts, groups)] + ['  - MATCH,REJECT']
    profile.write_text('\n'.join(lines) + '\n')
    history = Path(tmp).resolve() / 'history'
    history.mkdir(mode=0o700)
    proc = subprocess.Popen([CN, 'proxy', 'serve', '--sandbox-loopback', '--control', '127.0.0.1:0',
                             '--profile', str(profile), '--traffic-history-dir', str(history)],
                            stdout=subprocess.PIPE, text=True)
    try:
        ready = json.loads(proc.stdout.readline())
        assert ready['traffic_history_bound'] is True
        ctrl = ready['control']
        port = int(ready['listening'].rsplit(':', 1)[1])
        for i, host in enumerate(hosts):
            conn = stack.enter_context(open_socks5_stream(port, host, 443))
            size = (4 - i) * 64
            conn.sendall(b'x' * size)
            # The peer returns a separate tagged response for each byte. Sockets
            # with a timeout may return a short read even with MSG_WAITALL.
            with conn.makefile('rb') as replies:
                assert replies.read(size * 4) == b'OK:x' * size
            if i:
                conn.close()
        snapshot = control_call(int(ctrl.rsplit(':', 1)[1]), {'op':'snapshot'})
        assert snapshot['mode'] == 'rule' and snapshot['takeover']['proxy_listening']
        daily = snapshot['traffic']['daily']
        assert daily['persisted'] and daily['observed_hours']
        assert all(daily['observed_hours'] & (1 << h) for h, pair in enumerate(daily['hourly'])
                   if pair['uploaded'] or pair['downloaded'])
        for theme in ('light', 'dark'):
            render(ctrl, theme, 'status', 98, 13, ['status'], ['Mode:', 'RULE', '规则命中', 'Loopback sandbox', 'UP ', 'DOWN '])
            render(ctrl, theme, 'trace', 98, 11, ['trace', hosts[0]], ['运行中配置', '域名透传', '节点选择 (SELECT)', 'SOCKS5, UP, RTT=', 'PROXY'])
            render(ctrl, theme, 'cui', 138, 18, ['cui', '--group', groups[0]], ['[NODES]', '[ACTIVE]', '握手 RTT', 'SOCKS5', 'F8', '最近采样'])
            render(ctrl, theme, 'tui', 122, 30, ['tui'], ['端口监听中', '模式 [RULE]', hosts[0], '今日按策略', '流媒体', '网络路径'])
    finally:
        stop.set()
        proc.terminate()
        proc.wait(timeout=5)
