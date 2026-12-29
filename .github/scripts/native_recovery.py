"""Check an explicit restart into the default native engine after the bridge drill."""
import json
import os
from pathlib import Path
import platform
import queue
import runpy
from statistics import median
import threading
import psutil
import socket
import subprocess
import tempfile
import time


SOAK_SECONDS = int(os.environ.get('CLASHNEXT_SOAK_SECONDS', '0'))
if SOAK_SECONDS and (os.environ['GITHUB_EVENT_NAME'] != 'workflow_dispatch'
                     or SOAK_SECONDS not in (120, 600, 1800)):
    raise ValueError('Native soak requires a supported workflow_dispatch duration')


def report(text):
    print(text, flush=True)
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
        print(text, file=summary)


def stats(control):
    state = control(op='stats')
    assert state['ok'] and state['engine'] == 'rust-native', state
    return state


def check_trace(control, target, expected):
    trace = control(op='trace', target=target, port=443, network='tcp')
    assert trace['status'] == 'ok' and trace['rule_step']['rule_index'] == expected, (target, trace)


def check_rules(control):
    check_trace(control, 'n00000.example.org', 0)
    check_trace(control, 'n99999.example.org', 99_999)
    check_trace(control, 'unmatched.example.org', 100_000)


def resources(process):
    return process.num_handles() if os.name == 'nt' else process.num_fds()


def peak_rss(process):
    if os.name == 'nt':
        return process.memory_info().peak_wset
    status = Path(f'/proc/{process.pid}/status').read_text().splitlines()
    return int(next(s for s in status if s.startswith('VmHWM:')).split()[1]) * 1024


def short_check(process, control):
    started = time.monotonic()
    samples, counts = [], []
    for _ in range(5):
        stats(control)
        check_rules(control)
        time.sleep(0.25)
        samples.append(process.memory_info().rss)
        counts.append(resources(process))
    report(f"native restart: pid={process.pid} elapsed_s={time.monotonic() - started:.3f} "
           f"rss_bytes={samples} max_rss_bytes={max(samples)} "
           f"peak_rss_bytes={peak_rss(process)} resources={counts}")
    assert 0 < min(samples) and max(samples) < 32_000_000, 'native process RSS exceeds 32 MB'
    assert counts[-1] <= counts[0] + 2, 'control connection resources not released'


def wait_for_active(control, expected):
    deadline = time.monotonic() + 5
    while True:
        state = stats(control)['stats']
        if state['active_connections'] == expected:
            return state
        if time.monotonic() >= deadline:
            raise AssertionError(f'expected {expected} active connections: {state}')
        time.sleep(0.05)


def soak(process, control, port, initial, profile):
    peer = runpy.run_path(str(Path(__file__).with_name('vmess_singbox_peer.py')))
    loopback = peer['LOOPBACK']
    assert initial['active_connections'] == 0, initial
    time.sleep(0.25)
    cold = resources(process)
    # Compare idle snapshots after exercising the same socket and rule paths.
    with socket.create_server((loopback, 0)) as warmup:
        warmup.settimeout(5)
        peer['exercise_tcp'](port, warmup)
    check_rules(control)
    baseline = wait_for_active(control, 0)
    assert baseline['total_connections'] == baseline['direct_connections'] == 1, baseline
    assert min(baseline['bytes_uploaded'], baseline['bytes_downloaded']) >= 8, baseline
    time.sleep(0.25)
    idle_before = resources(process)
    report(f"native warmup: pid={process.pid} cold_resources={cold} idle_resources={idle_before} "
           f"active={baseline['active_connections']} direct={baseline['direct_connections']}")
    samples, counts = [], []
    original = profile.read_bytes()
    reloads = 0
    with socket.create_server((loopback, 0)) as echo, socket.create_connection((loopback, port), timeout=5) as client:
        echo.settimeout(5)
        reply, _, _ = peer['socks_request'](client, 1, peer['target'](echo.getsockname()[1]))
        assert reply == 0, f'loopback SOCKS5 CONNECT failed: {reply}'
        upstream, _ = echo.accept()
        with upstream:
            upstream.settimeout(5)
            started = time.monotonic()
            for i in range(SOAK_SECONDS // 2 + 1):
                time.sleep(max(0, started + 2 * i - time.monotonic()))
                if i and i % 30 == 0:
                    # Only the profile changes. Never overwrite a live memory mapping.
                    profile.write_bytes(b'allow-lan: true\n' + original)
                    assert control(op='reload')['ok'] is False, 'unsafe reload accepted'
                    check_rules(control)
                    profile.write_bytes(original)
                    assert control(op='set_mode', mode='direct')['ok']
                    assert control(op='reload')['ok'] and stats(control)['mode'] == 'rule'
                    reloads += 1
                # Keep one flow alive while cycling a second through the same proxy.
                payload = i.to_bytes(8, 'big')
                client.sendall(payload)
                assert peer['read_exact'](upstream, 8) == payload
                upstream.sendall(payload)
                assert peer['read_exact'](client, 8) == payload
                peer['exercise_tcp'](port, echo)
                check_rules(control)
                # Spread reads across the mapped domain index, excluding the loopback rule at 1.
                hit = 2 + (i * 7919) % 99_997
                check_trace(control, f'n{hit:05}.example.org', hit)
                state = wait_for_active(control, 1)
                elapsed = time.monotonic() - started
                samples.append(process.memory_info().rss)
                counts.append(resources(process))
                print(f"pid={process.pid} sample={i + 1} elapsed_s={elapsed:.3f} rule_hit={hit} "
                      f"active={state['active_connections']} total={state['total_connections']} "
                      f"rss_bytes={samples[-1]} resources={counts[-1]}", flush=True)
                assert elapsed <= 2 * i + 30, 'native soak fell behind schedule'

    final = wait_for_active(control, 0)
    time.sleep(0.25)
    idle_after = resources(process)
    peak = peak_rss(process)
    n = len(samples)
    first, last = median(samples[:5]), median(samples[-5:])
    delta = {key: final[key] - baseline[key] for key in
             ('total_connections', 'direct_connections', 'bytes_uploaded', 'bytes_downloaded')}
    report(f"native soak: pid={process.pid} requested_s={SOAK_SECONDS} active_elapsed_s={elapsed:.3f} "
           f"samples={n} traces={4 * n + 3 * reloads} reloads={reloads} rejected_reloads={reloads} "
           f"direct={delta['direct_connections']} "
           f"active={baseline['active_connections']}/{state['active_connections']}/{final['active_connections']} "
           f"upload_bytes={delta['bytes_uploaded']} download_bytes={delta['bytes_downloaded']} "
           f"max_rss_bytes={max(samples)} peak_rss_bytes={peak} "
           f"first5_median_rss_bytes={first} last5_median_rss_bytes={last} median_delta_bytes={last - first:+d} "
           f"active_resources_first_max_last={counts[0]}/{max(counts)}/{counts[-1]} "
           f"idle_resources_before_after={idle_before}/{idle_after}")
    assert delta['total_connections'] == delta['direct_connections'] == n + 1, delta
    assert min(delta['bytes_uploaded'], delta['bytes_downloaded']) >= 16 * n, delta
    assert counts[-1] <= counts[0] + 2, 'active resource count grew during soak'
    assert 0 < min(samples) and max(max(samples), peak) < 32_000_000, 'native soak RSS exceeds 32 MB'
    assert idle_after <= idle_before + 2, 'SOCKS5 or control connection resources not released'


with tempfile.TemporaryDirectory(prefix='cn-native-restart-') as temp:
    cn = os.environ['CLASHNEXT_TEST_CN']
    root = Path(temp)
    source, profile, index = root / 'source.yaml', root / 'runtime.yaml', root / 'rules.cnrb'
    profile.write_text('mode: rule\nrules:\n  - MATCH,REJECT\n')
    with source.open('w') as stream:
        stream.write('mode: rule\nrules:\n')
        for i in range(100_000):
            if SOAK_SECONDS and i == 1:
                stream.write('  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve\n')
            else:
                stream.write(f'  - DOMAIN,n{i:05}.example.org,DIRECT\n')
        stream.write('  - MATCH,REJECT\n')
    result = json.loads(subprocess.check_output([
        cn, 'rules', 'compile', '--profile', source, '--output', index], timeout=120))
    assert result['rule_count'] == 100_001 and result['total_bytes'] == index.stat().st_size
    # Use a fresh process, with no engine flags, so the compiler heap is excluded.
    command = [cn, 'proxy', 'serve', '--sandbox-loopback', '--profile', profile,
               '--cnrb', index, '--listen', '127.0.0.1:0', '--control', '127.0.0.1:0']
    with subprocess.Popen(command, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL) as proc:
        try:
            line = queue.Queue(maxsize=1)
            threading.Thread(target=lambda: line.put(proc.stdout.readline()), daemon=True).start()
            ready = json.loads(line.get(timeout=30))
            host, port = ready['control'].rsplit(':', 1)
            assert host == '127.0.0.1' and ready['listening'].startswith('127.0.0.1:')
            def control(**command):
                with socket.create_connection((host, int(port)), timeout=5) as sock:
                    sock.sendall(json.dumps(command).encode() + b'\n')
                    with sock.makefile('rb') as reader:
                        return json.loads(reader.readline())

            process = psutil.Process(proc.pid)
            initial = stats(control)
            report(f"{platform.system()} release cn proxy serve: pid={proc.pid} engine={initial['engine']} "
                   f"started_unix_s={process.create_time():.3f} rules={result['rule_count']} "
                   f"cnrb_bytes={result['total_bytes']} cnrb_payload_sha256={result['sha256']} "
                   f"resource_kind={'handles' if os.name == 'nt' else 'fds'} "
                   f"peak_source={'peak_wset' if os.name == 'nt' else 'VmHWM'} sha={os.environ['GITHUB_SHA']}\n")
            if SOAK_SECONDS:
                soak(process, control, int(ready['listening'].rsplit(':', 1)[1]), initial['stats'], profile)
            else:
                short_check(process, control)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
