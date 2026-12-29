"""Audit both optimized CLI editions before the second build replaces the first."""
import hashlib
import mmap
import os
from pathlib import Path
import subprocess
import sys


windows = os.name == 'nt'
cn = Path('target/release', 'cn.exe' if windows else 'cn').resolve()
recovery = Path(__file__).with_name('native_recovery.py')

# Direct goes last: the optional soak step uses this exact executable.
for edition in ('store', 'direct'):
    direct = edition == 'direct'
    link_map = Path(os.environ['RUNNER_TEMP']) / f'release-{edition}.map'
    map_arg = f'/MAP:{link_map}' if windows else f'-Wl,-Map,{link_map}'
    args = ['cargo', '+stable', 'rustc', '--locked', '--release', '-p', 'cn', '--bin', 'cn']
    if direct:
        args.extend(['--features', 'direct_edition'])
    subprocess.run([*args, '--', '-C', f'link-arg={map_arg}'], check=True)

    # Inspect linker output rather than trying to read names from a stripped binary.
    with link_map.open('rb') as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as symbols:
        assert symbols.find(b'ProxyRuntime') >= 0, f'No runtime symbols in {link_map.name}'
        bridge = symbols.find(b'BridgeSupervisor') >= 0
        assert bridge == direct, f'{edition} release: BridgeSupervisor={bridge}'
    with cn.open('rb') as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as binary:
        for marker in (b'cannot resolve bridge executable', b'cannot start bridge executable'):
            assert (binary.find(marker) >= 0) == direct, (edition, marker)
        digest = hashlib.sha256(binary).hexdigest()

    for command in (['proxy', 'serve'], ['doctor']):
        help_text = subprocess.check_output([cn, *command, '--help'], timeout=15)
        assert b'rust-native' in help_text, (edition, command)
        for option in (b'--engine-bin', b'mihomo', b'sing-box', b'xray'):
            assert (option in help_text) == direct, (edition, command, option)
        if command[0] == 'proxy':
            assert (b'--tail-control' in help_text) == direct, edition
    print(f'{edition} release CLI: ProxyRuntime=yes BridgeSupervisor={"yes" if bridge else "no"} '
          f'worker markers and options verified sha256={digest}', flush=True)
    subprocess.run([sys.executable, '-I', recovery], check=True,
                   env={**os.environ, 'CLASHNEXT_TEST_CN': str(cn)})
