"""Check an explicit restart into the default native engine after the bridge drill."""
import json
import os
from pathlib import Path
import platform
import queue
import threading
import psutil
import socket
import subprocess
import tempfile
import time


with tempfile.TemporaryDirectory(prefix='cn-native-restart-') as temp:
    cn = os.environ['CLASHNEXT_TEST_CN']
    root = Path(temp)
    source, profile, index = root / 'source.yaml', root / 'runtime.yaml', root / 'rules.cnrb'
    profile.write_text('mode: rule\nrules:\n  - MATCH,REJECT\n')
    with source.open('w') as stream:
        stream.write('mode: rule\nrules:\n')
        for i in range(100_000):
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
            samples, resources = [], []
            for _ in range(5):
                state = control(op='stats')
                assert state['ok'] and state['engine'] == 'rust-native'
                for target, expected in [('n00000.example.org', 0), ('n99999.example.org', 99999),
                                         ('unmatched.example.org', 100000)]:
                    trace = control(op='trace', target=target, port=443, network='tcp')
                    assert trace['status'] == 'ok' and trace['rule_step']['rule_index'] == expected, target
                time.sleep(0.25)
                samples.append(process.memory_info().rss)
                resources.append(process.num_handles() if os.name == 'nt' else process.num_fds())
            if os.name == 'nt':
                peak = process.memory_info().peak_wset
            else:
                status = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak = int(next(s for s in status if s.startswith('VmHWM:')).split()[1]) * 1024
            report = (f"{platform.system()} native restart: engine={state['engine']} rules={result['rule_count']} "
                      f"cnrb_bytes={index.stat().st_size} rss_bytes={samples} max_rss_bytes={max(samples)} "
                      f"peak_rss_bytes={peak} resources={resources} sha={os.environ['GITHUB_SHA']}")
            print(report, flush=True)
            with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
                print(report, file=summary)
            assert 0 < min(samples) and max(samples) < 32_000_000, 'native process RSS exceeds 32 MB'
            assert resources[-1] <= resources[0] + 2, 'control connection resources not released'
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
