"""Exercise the installed macOS or simulator app with closed, counted loopback connections."""
import contextlib
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time


def transfer(port, origin, index):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as client, client.makefile('rb') as stream:
        client.sendall(b'\x05\x01\x00')
        assert stream.read(2) == b'\x05\x00'
        client.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + struct.pack('!H', origin.getsockname()[1]))
        response = stream.read(4)
        assert response[:3] == b'\x05\x00\x00'
        stream.read({1: 4, 4: 16}[response[3]] + 2)
        with origin.accept()[0] as peer, peer.makefile('rb') as incoming:
            peer.settimeout(5)
            client.sendall(b'local' * 64)
            assert incoming.read(320) == b'local' * 64
            body = b'x' * (1024 * index)
            peer.sendall(body)
            assert stream.read(len(body)) == body


def observe(app, log, pattern):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and app.poll() is None:
        matched = re.search(pattern, log.read_text(errors='replace'))
        if matched:
            return matched
        time.sleep(0.1)
    raise AssertionError(f'No confirmed native reading: {pattern}')


def run(binary, output, theme, appearance):
    policies = ['节点选择', '流媒体', '自动选择', 'AI 服务', 'Apple', '漏网之鱼', '直连']
    simulator = binary == '--simulator'
    bundle = 'io.routeforge.clashnext'
    temp = None
    if simulator:
        device = appearance
        container = subprocess.check_output(['xcrun', 'simctl', 'get_app_container', device, bundle, 'data'], text=True).strip()
        temp = Path(container) / 'tmp'
    with tempfile.TemporaryDirectory(dir=temp) as directory, contextlib.ExitStack() as stack:
        origins = []
        for _ in policies:
            sock = stack.enter_context(socket.socket())
            sock.bind(('127.0.0.1', 0))
            sock.listen()
            sock.settimeout(5)
            origins.append(sock)
        groups = ''.join(f'  - {{name: "{p}", type: select, proxies: [DIRECT, REJECT]}}\n' for p in policies)
        rules = ''.join(f'  - "DST-PORT,{s.getsockname()[1]},{p}"\n' for s, p in zip(origins, policies))
        profile = Path(directory) / 'loopback.yaml'
        profile.write_text('mode: rule\nallow-lan: false\nproxy-groups:\n' + groups + 'rules:\n' + rules + '  - MATCH,REJECT\n')
        log = Path(directory) / 'listener.log'
        if simulator:
            command = ['xcrun', 'simctl', 'launch', '--terminate-running-process', '--console', device, bundle,
                       '--review-page', 'home', '--start-local-runtime']
            env = dict(os.environ, SIMCTL_CHILD_CN_LOOPBACK_PROFILE=str(profile))
        else:
            command = [binary, '-client.appearance', appearance, '--review-page', 'traffic', '--start-local-runtime']
            env = dict(os.environ, CN_LOOPBACK_PROFILE=str(profile))
        with log.open('wb') as handle:
            app = subprocess.Popen(command, env=env, stdout=handle, stderr=handle)
            try:
                port = int(observe(app, log, r'CN_PORT (\d+)').group(1))
                observe(app, log, 'CN_REVIEW_READY ' + theme.capitalize())
                for i, origin in enumerate(origins, 1):
                    transfer(port, origin, i)
                observe(app, log, r'CN_POLICY_SERIES (\d+)')
                if simulator:
                    # SwiftUI signals the new count before the next frame is composited.
                    time.sleep(0.4)
                    subprocess.run(['xcrun', 'simctl', 'io', device, 'screenshot', Path(output) / f'home-live-{theme}.png'], check=True)
                else:
                    window = subprocess.check_output(['swift', '.github/scripts/app-window.swift', str(app.pid)], text=True).strip()
                    subprocess.run(['screencapture', '-x', '-o', '-l', window, Path(output) / f'traffic-live-{theme}.png'], check=True)
            finally:
                if simulator:
                    subprocess.run(['xcrun', 'simctl', 'terminate', device, bundle], timeout=10)
                else:
                    app.terminate()
                app.wait(timeout=10)


if __name__ == '__main__':
    run(*sys.argv[1:])
