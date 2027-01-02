"""Check Store runtime artifacts on their native build runners, never by filename alone."""
import hashlib
import mmap
from pathlib import Path
import subprocess
import sys


BLOCKED = (b'BridgeSupervisor', b'cannot resolve bridge executable', b'cannot start bridge executable')
ABI = (b'cn_runtime_open', b'cn_runtime_close', b'cn_profile_inspect_json', b'cn_sub_artifact_json',
       b'cn_profile_conversion_json', b'cn_tun_measurements_json', b'cn_tun_network_json')


def check(kind, path):
    with path.open('rb') as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as binary:
        if len(binary) < 4096:
            raise ValueError('missing compiled payload')
        for marker in BLOCKED:
            if binary.find(marker) >= 0:
                raise ValueError(f'unexpected external engine code in {kind}')
        if kind == 'archive':
            if binary[:8] != b'!<arch>\n' or any(binary.find(symbol) < 0 for symbol in ABI):
                raise ValueError('incomplete native library surface')
        elif kind in ('ohos', 'linux'):
            if binary[:4] != b'\x7fELF':
                raise ValueError('not an ELF image')
            if kind == 'ohos' and any(binary.find(symbol) < 0 for symbol in ABI):
                raise ValueError('missing N-API library entry')
        elif kind == 'windows':
            if binary[:2] != b'MZ':
                raise ValueError('not a Windows executable')
        else:
            raise ValueError('unknown surface')
        digest = hashlib.sha256(binary).hexdigest()
    if kind == 'windows':
        for args in (['proxy', 'serve'], ['doctor']):
            data = subprocess.check_output([str(path.resolve()), *args, '--help'], timeout=15)
            if b'rust-native' not in data or any(t in data for t in (b'--engine-bin', b'mihomo', b'sing-box', b'xray')):
                raise ValueError('Store executable exposes an unexpected engine selection')
    print(f'STORE_SURFACE {kind} {path.name} bridge_markers=0 sha256={digest}', flush=True)


if __name__ == '__main__':
    check(sys.argv[1], Path(sys.argv[2]))
