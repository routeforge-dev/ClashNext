#!/usr/bin/env python3
"""Exercise the shipped Linux UI with real, completed loopback transfers in Xvfb."""
from collections import Counter
from contextlib import ExitStack
from datetime import date, timedelta
from pathlib import Path
from PIL import Image
from overview import exercise as exercise_dashboard, pixels, verify_banks
import faulthandler
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time


POLICIES = ['流媒体', '节点选择', '直连', 'Apple', 'AI 服务', '漏网之鱼', '自动选择', 'Office-3']
PALETTES = {
    'light': '1a9a9f d2367a d9701a 3e7bfa 2e9e68 8457f0 a88540 6e7a88',
    'dark': '2ec4c9 e64a8c ff8a2a 5a8cff 5bd69a 9b6bff c9a86a 7d8a99',
}


def listen():
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(5)
    sock.listen()
    return sock


def transfer(proxy, origin, number):
    # The target, the client and the Mixed listener are local. No credentials,
    # Internet requests, test UI modes, or injected history/exit observations.
    with socket.create_connection(proxy, timeout=5) as client, client.makefile('rb') as stream:
        client.sendall(b'\x05\x01\x00')
        assert stream.read(2) == b'\x05\x00'
        client.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + struct.pack('!H', origin.getsockname()[1]))
        header = stream.read(4)
        assert header[:3] == b'\x05\x00\x00', header
        stream.read({1: 4, 4: 16}[header[3]] + 2)
        with origin.accept()[0] as peer:
            peer.settimeout(5)
            request = b'payload' * 128
            client.sendall(request)
            assert peer.recv(len(request), socket.MSG_WAITALL) == request
            payload = bytes([number]) * (number * 1024)
            peer.sendall(payload)
            assert stream.read(len(payload)) == payload
            return len(request), len(payload)


def capture(window, out, theme, page, accept, y=None, *, ready=None, prefix=''):
    if y is not None:
        subprocess.run(['xdotool', 'mousemove', '--window', window, '55', str(y), 'click', '1',
                        'mousemove', '--window', window, '125', '50'], check=True)
    path = out / f'{prefix}{page}-{theme}.png'
    palette = [tuple(bytes.fromhex(c)) for c in PALETTES[theme].split()]
    end = time.monotonic() + 10
    while True:
        subprocess.run(['import', '-window', window, path], check=True, timeout=5)
        with Image.open(path) as shot:
            im = shot.convert('RGB')
        # Exclude the rail and command bar. Require actual series in the body.
        counts = Counter(im.crop((116, 0, im.width, im.height - 60)).getdata())
        pixels = [counts[color] for color in palette]
        signal = tuple(bytes.fromhex('e5df19' if theme == 'light' else 'd6d119'))
        selected = y is None or Counter(im.crop((8, y-10, 100, y+10)).getdata())[signal] > 300
        if selected and accept(pixels) and (ready is None or ready(im)):
            if page == 'closed-exits':
                verify_banks(im, theme == 'light', 424)
            print(f'{page} {theme}: series pixels {pixels}', flush=True)
            return im
        if time.monotonic() >= end:
            raise AssertionError(f'{path.name}: series {pixels}, rail selected={selected}, frame ready={ready is None or ready(im)}')
        if page == 'policy-wheel':
            # Scroll over the page gutter, not either independently scrolling panel.
            subprocess.run(['xdotool', 'mousemove', '--window', window, '125', '440', 'click', '5'], check=True)
        time.sleep(.2)


def record_idle_day(binary, profile, env, ledger):
    # Use the shipped service to observe an idle day. Never manufacture a checkpoint.
    args = [binary, '--headless', '--profile', profile, '--listen', '127.0.0.1:0']
    with subprocess.Popen(args, env=env, stdout=subprocess.PIPE) as proc:
        try:
            assert select.select([proc.stdout], [], [], 10)[0], 'no idle service snapshot'
            assert json.loads(proc.stdout.readline())['traffic_history_persisted']
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    sample = json.loads(ledger.read_bytes())
    assert sample['days'] == [{'date': sample['date'], 'uploaded': 0, 'downloaded': 0}]
    return date.fromisoformat(sample['date'])


def exercise_bars(window, out, theme, image, previous, prefix):
    # Inspect the plot only, not the two swatches or the daily split above it.
    colors = [tuple(bytes.fromhex(c)) for c in PALETTES[theme].split()]
    signal = tuple(bytes.fromhex('e5df19' if theme == 'light' else 'd6d119'))
    ink = tuple(bytes.fromhex('1e2027' if theme == 'light' else 'ecedef'))
    path = out / f'{prefix}traffic-selection-{theme}.png'

    def frame():
        subprocess.run(['import', '-window', window, path], check=True, timeout=5)
        with Image.open(path) as shot:
            return shot.convert('RGB')

    def columns(im):
        # A completed upload sits directly above its matching download.
        data = im.load()
        return [x for x in range(145, im.width - 24)
                if data[x, 356] == colors[3] and data[x, 415] == colors[0]]

    def selection(im):
        # The current date also has a yellow axis label, above this detail row.
        return Counter(im.crop((150, 498, 220, 533)).getdata())[signal] > 150

    def selected_reading(im):
        # Only the line below the axis, never the daily totals, bars or navigation.
        box = (220, 496, im.width - 24, 532)
        inks = ('954409', '006c71') if theme == 'light' else ('ffaa65', '56d5d8')
        return selection(im) and all(pixels(im, box, color, 32) > 25 for color in inks)

    def click(x, y):
        subprocess.run(['xdotool', 'mousemove', '--window', window, str(x), str(y), 'click', '1',
                        'mousemove', '--window', window, '125', '50'], check=True)

    def wait_for(test, action):
        end = time.monotonic() + 5
        while time.monotonic() < end:
            shot = frame()
            if test(shot):
                return shot
            time.sleep(.08)
        raise AssertionError(f'{theme}: {action}')

    def selected_range(im, week):
        # The range chip, not the Traffic navigation item or the date label.
        today = Counter(im.crop((160, 265, 208, 297)).getdata())[signal]
        days = Counter(im.crop((222, 265, 278, 297)).getdata())[signal]
        return (days > 400 and today < 10) if week else (today > 400 and days < 10)

    assert selected_range(image, False), f'{theme}: expected Today to be selected'
    hourly = columns(image)
    assert 15 < len(hourly) < 90, f'{theme}: missing two-colour hour or padded hours: {len(hourly)}'
    click(hourly[len(hourly) // 2], 415)
    wait_for(selected_reading, 'hour click did not display both directions').save(out / f'{prefix}hour-selected-{theme}.png')
    click(253, 281)
    # A measured zero has its own plate and solid baseline. Missing days have neither.
    # Include the four-pixel gutter when deriving the slot pitch from the hour.
    pitch = (len(hourly) + 4) * 24 / 7
    quiet = tuple(bytes.fromhex('5e5a60' if theme == 'light' else 'a9adb8'))
    chip = tuple(bytes.fromhex('eceae2' if theme == 'light' else '262935'))

    def sparse_week(im):
        day = columns(im)
        if not day or not selected_range(im, True) or selection(im):
            return False
        if day[-1] - day[0] + 1 != len(day) or abs(len(day) + 4 - pitch) >= 9:
            return False
        data = im.load()
        zero = [x for x in range(145, im.width - 24) if data[x, 465] == quiet]
        if previous is not None:
            if (not zero or zero[0] >= 180 or abs(len(zero) - len(day)) > 1 or
                    zero[-1] - zero[0] + 1 != len(zero) or abs(day[0] - zero[-1] - 5) > 1):
                return False
        elif zero or day[0] >= 180:
            return False
        return (data[day[0] + 5, 474] == signal and
                all(data[x, 467] == chip for x in day) and
                all(data[x, 415] == chip and data[x, 464] == data[x, 466] == quiet for x in zero) and
                not any(data[x, 467] == chip for x in range(day[-1] + 2, im.width - 50)))

    week = wait_for(sparse_week, 'week lost a recorded slot, added data or kept the hour')
    # Focus the day with traffic, even when the first focusable day was idle.
    x = columns(week)[0]
    subprocess.run(['xdotool', 'windowfocus', '--sync', window], check=True, timeout=3)
    for _ in range(32):
        subprocess.run(['xdotool', 'key', 'Tab'], check=True)
        time.sleep(.08)
        focus = frame()
        if all(focus.getpixel((x - 1, y)) == ink for y in (365, 415, 455)):
            focus.save(out / f'{prefix}week-focus-{theme}.png')
            break
    else:
        raise AssertionError(f'{theme}: week bar not reachable by keyboard')
    subprocess.run(['xdotool', 'key', 'Return'], check=True)
    wait_for(selected_reading, 'Enter did not show both day directions').save(out / f'{prefix}week-selected-{theme}.png')
    click(180, 281)
    wait_for(lambda im: 15 < len(columns(im)) < 90 and selected_range(im, False) and not selection(im),
             'stale range or day selection after returning')
    print(f'{theme}: traffic bars verified both directions, pointer, keyboard and range reset; '
          f'{int(previous is not None)} idle days, active day x={x} width={len(columns(week))} px, '
          f'hour {len(hourly)} px', flush=True)


def exercise(binary, out, theme, rollover, *, probes=False):
    with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
        origins = [stack.enter_context(listen()) for _ in POLICIES]
        profile = Path(root) / 'loopback.yaml'
        # Rule mode retains only reachable nodes. Keep DIRECT selected on every route.
        claims = ('日本 01', '新加坡 02', '日本 / 香港 · 双地区中转线路')
        groups = ''.join(f'  - {{name: "{p}", type: select, proxies: [DIRECT, REJECT, "{claims[i % len(claims)]}"]}}\n'
                         for i, p in enumerate(POLICIES))
        rules = ''.join(f'  - "DST-PORT,{sock.getsockname()[1]},{p}"\n' for sock, p in zip(origins, POLICIES))
        # These configured loopback endpoints are never selected or probed.
        # Their names can colour the grid but cannot establish exit evidence.
        nodes = ''.join(f'  - {{name: "{name}", type: socks5, server: 127.0.0.1, port: {sock.getsockname()[1]}}}\n'
                        for name, sock in zip(claims, origins))
        profile.write_text('mode: rule\nallow-lan: false\ndns:\n  enable: true\n'
                           '  nameserver: ["127.0.0.1:53"]\nproxies:\n' + nodes + '\nproxy-groups:\n' + groups +
                           'rules:\n' + rules + '  - MATCH,REJECT\n')
        if probes:
            # Independent transient profile. The chart cases never authorize a
            # probe, and this window's frames stay in the disposable directory.
            profile.write_text('mode: rule\nallow-lan: false\ndns: {enable: true, enhanced-mode: fake-ip, nameserver: ["127.0.0.1:53"]}\n'
                               'sniffer: {enable: true, protocols: [http]}\nproxies:\n' + nodes +
                               'proxy-groups:\n  - {name: auto, type: url-test, proxies: ["' + claims[0] +
                               '"], url: "http://127.0.0.1:8080/check", interval: 60}\nrules: ["MATCH,auto"]\n')
        with listen() as available:
            proxy = available.getsockname()
        args = [binary, '--profile', profile, '--listen', f'{proxy[0]}:{proxy[1]}']
        if theme == 'dark':
            args.append('--dark')
        # The two child processes see adjacent local dates at the same real instant.
        # Choose a pair away from midnight; never change the runner's clock or zone.
        west, east = (12, 12) if time.gmtime().tm_hour < 11 else (10, 14)
        env = dict(os.environ, XDG_CONFIG_HOME=root, XDG_STATE_HOME=root, TZ=f'Etc/GMT-{east}')
        ledger = Path(root) / 'clashnext-traffic' / 'traffic-v1.json'
        previous = record_idle_day(binary, profile, dict(env, TZ=f'Etc/GMT+{west}'), ledger) if rollover else None
        prefix = 'rollover-' if rollover else ''
        app = subprocess.Popen(args, env=env)
        try:
            # Iced replaces its first mapped XID during startup. Wait for a drawable
            # application window rather than handing a destroyed XID to ImageMagick.
            deadline = time.monotonic() + 20
            while True:
                mapped = subprocess.run(['xdotool', 'search', '--all', '--onlyvisible', '--limit', '1',
                                         '--pid', str(app.pid), '--name', '^ClashNext$'],
                                        stdout=subprocess.PIPE, timeout=3, text=True)
                window = mapped.stdout.strip()
                if window.isdecimal() and subprocess.run(['import', '-window', window, 'null:'], timeout=5).returncode == 0:
                    break
                if app.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f'No drawable {theme} application window')
                time.sleep(.2)
            if probes:
                exercise_dashboard(window, Path(root), theme, Path(root), probe_sink=origins[0])
                return
            print(f'{theme}: listener ready, sending loopback traffic', flush=True)
            subprocess.run(['xdotool', 'mousemove', '--window', window, '125', '50'], check=True)
            uploaded = downloaded = 0
            for number, sock in enumerate(origins, 1):
                up, down = transfer(proxy, sock, number)
                uploaded += up
                downloaded += down
            # No exit probe ran: every completed connection must stay hatched
            # slate, never take its policy's colour on the measured exit dial.
            capture(window, out, theme, 'closed-exits', lambda p: p[7] > 8000 and max(p[:7]) < 1000, prefix=prefix)
            capture(window, out, theme, 'policy-wheel', lambda p: min(p) > 50, prefix=prefix)
            # Visit DNS between the ledgers so no previous frame can pass.
            daily = capture(window, out, theme, 'daily-traffic', lambda p: p[0] > 150 and p[3] > 30
                            and sum(n > 40 for n in p) >= 4, 180, prefix=prefix)
            sample = json.loads(ledger.read_bytes())
            expected = []
            if rollover:
                assert date.fromisoformat(sample['date']) == previous + timedelta(days=1)
                expected.append({'date': previous.isoformat(), 'uploaded': 0, 'downloaded': 0})
            expected.append({'date': sample['date'], 'uploaded': uploaded, 'downloaded': downloaded})
            assert sample['days'] == expected, (theme, sample['days'], expected)
            exercise_bars(window, out, theme, daily, previous, prefix)
            if rollover:
                return
            capture(window, out, theme, 'dns-matrix', lambda p: p[5] < 30 and sum(n >= 40 for n in p) == 7, 447)
            # Every policy must have a nonempty hit bar, not just a legend key.
            capture(window, out, theme, 'rule-distribution', lambda p: min(p) > 200, 269)
            # The two unambiguous claims get mint/violet strips, the relay
            # gets slate. All three must become slate on the measured map.
            def node_view(page, x, accept, rail=None):
                # The view can switch before the pointer leaves its tab. Check
                # data and the resting (not hover-tinted) plate in one frame.
                signal = 'e5df19' if theme == 'light' else 'd6d119'
                im = capture(window, out, theme, page, accept, rail,
                             ready=lambda frame: pixels(frame, (x - 10, 89, x + 10, 136), signal) > 400)
                assert pixels(im, (x - 10, 90, x + 10, 113), '161616', 48) > 18, f'{theme}: missing node icon at {x}'
                assert pixels(im, (x - 12, 115, x + 12, 133), '161616', 64) > 12, f'{theme}: missing node label at {x}'
                return im
            node_view('node-grid', 216, lambda p: min(p[4], p[5], p[7]) > 400 and p[2] < 100, 309)
            def select_view(x):
                subprocess.run(['xdotool', 'mousemove', '--window', window, str(x), '105', 'click', '1',
                                'mousemove', '--window', window, '125', '50'], check=True)
            select_view(280)
            node_view('node-map', 280, lambda p: p[7] > 1200 and max(p[:7]) < 100)
            select_view(164)
            node_view('node-list', 164, lambda p: min(p[4], p[5]) > 1000)
            # Tab into the unselected grid and activate it without moving the pointer.
            ink = '1e2027' if theme == 'light' else 'ecedef'
            focus = out / f'node-view-focus-{theme}.png'
            subprocess.run(['xdotool', 'windowfocus', '--sync', window], check=True, timeout=3)
            for _ in range(44):
                subprocess.run(['xdotool', 'key', 'Tab'], check=True)
                time.sleep(.08)
                subprocess.run(['import', '-window', window, focus], check=True, timeout=5)
                with Image.open(focus) as frame:
                    rgb = frame.convert('RGB')
                    # Two solid rows inside the plate, separate from its outer focus ring.
                    if any(pixels(rgb, (199, y, 233, y + 2), ink) == 68 for y in range(134, 137)):
                        break
            else:
                raise AssertionError(f'{theme}: node grid keyboard focus not visible')
            subprocess.run(['xdotool', 'key', 'Return'], check=True)
            grid = node_view('node-grid-return', 216, lambda p: 400 < min(p[4], p[5], p[7]) < 1000)
            print(f'{theme}: node grid, map and list switched with intact icons, labels and keyboard return', flush=True)
            # Select the wrapped relay, not the already selected first tile. The
            # corner marks must move and the heading in the second pane must change.
            def click_at(x, y):
                subprocess.run(['xdotool', 'mousemove', '--window', window, str(x), str(y), 'click', '1',
                                'mousemove', '--window', window, '125', '50'], check=True, timeout=4)
            reader = (870, 283, 1108, 315)
            old_title = grid.crop(reader).tobytes()
            click_at(345, 334)
            def selected_relay(im):
                return (pixels(im, (280, 270, 296, 286), ink, 20) > 22
                        and pixels(im, (140, 270, 155, 286), ink, 20) < 10
                        and pixels(im, reader, ink, 65) > 100 and im.crop(reader).tobytes() != old_title)
            capture(window, out, theme, 'node-selected', lambda p: min(p[4], p[5], p[7]) > 400, ready=selected_relay)
            print(f'{theme}: selected the wrapped relay and read a new heading in the right pane', flush=True)
            # Keep the real window at the minimum supported size. A padded,
            # mixed-case code matches the one unambiguous declared location.
            subprocess.run(['xdotool', 'windowsize', '--sync', window, '720', '520'], check=True, timeout=5)
            # Resizing X11 may crop a still-wide frame before the application reflows.
            # Check the dock, the second toolbar row and the five-column grid together.
            command = '33353d' if theme == 'light' else '2c2f3b'
            violet = PALETTES[theme].split()[5]
            def minimum_view(im):
                return (im.size == (720, 520) and pixels(im, (708, 510, 720, 520), command, 3) > 80
                        and pixels(im, (540, 142, 625, 183), ink, 55) > 25
                        and pixels(im, (365, 308, 470, 319), violet, 3) > 490)
            capture(window, out, theme, 'node-minimum', lambda p: min(p[4], p[5], p[7]) > 400, ready=minimum_view)
            click_at(575, 162)
            signal = 'e5df19' if theme == 'light' else 'd6d119'
            def sorted_view(im):
                return pixels(im, (530, 145, 615, 179), signal, 3) > 800
            capture(window, out, theme, 'node-sorted', lambda p: min(p[4], p[5], p[7]) > 400, ready=sorted_view)
            click_at(255, 162)
            subprocess.run(['xdotool', 'type', '--delay', '25', '  jP  '], check=True, timeout=4)
            capture(window, out, theme, 'node-filtered', lambda p: p[5] > 400 and p[4] < 100, ready=sorted_view)
            subprocess.run(['xdotool', 'key', 'ctrl+a', 'BackSpace'], check=True, timeout=4)
            capture(window, out, theme, 'node-cleared', lambda p: min(p[4], p[5], p[7]) > 400, ready=sorted_view)
            print(f'{theme}: 720x520 sorted grid, declared JP search and clear passed', flush=True)
        finally:
            app.terminate()
            app.wait(timeout=5)


if __name__ == '__main__':
    exercise(sys.argv[1], Path(sys.argv[2]), 'light', False, probes=True)
    for appearance in PALETTES:
        for rollover in (False, True):
            faulthandler.dump_traceback_later(90, exit=True)
            exercise(sys.argv[1], Path(sys.argv[2]), appearance, rollover)
            faulthandler.cancel_dump_traceback_later()
