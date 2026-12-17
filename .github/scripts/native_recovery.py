"""Check an explicit restart into the default native engine after the bridge drill."""
import json
import os
from pathlib import Path
import select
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
            assert select.select([proc.stdout], [], [], 30)[0], 'native startup timeout'
            ready = json.loads(proc.stdout.readline())
            host, port = ready['control'].rsplit(':', 1)
            assert host == '127.0.0.1' and ready['listening'].startswith('127.0.0.1:')
            samples = []
            for _ in range(5):
                with socket.create_connection((host, int(port)), timeout=5) as sock:
                    sock.sendall(b'{"op":"stats"}\n')
                    with sock.makefile('rb') as reader:
                        state = json.loads(reader.readline())
                assert state['ok'] and state['engine'] == 'rust-native'
                time.sleep(0.25)
                status = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                samples.append(int(next(s for s in status if s.startswith('VmRSS:')).split()[1]) * 1024)
            report = (f"Linux native restart: engine={state['engine']} rules={result['rule_count']} "
                      f"cnrb_bytes={index.stat().st_size} rss_bytes={samples} max_rss_bytes={max(samples)}")
            print(report, flush=True)
            with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
                print(report, file=summary)
            assert 0 < min(samples) and max(samples) < 32_000_000, 'Linux RSS exceeds 32 MB'
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
