"""Collect the two synthetic app-private receipts from the disposable emulator."""
import os
import re
import subprocess

from preference_return import HOSTS, verify


def receive(notes, package):
    assert os.environ.get('GITHUB_ACTIONS') == 'true' and package.endswith('.debug')
    for host in HOSTS:
        matches = [m[1].lower() for line in notes
                   if (m := re.search(rf'ClashNextVPN: preference return {host}: ([a-fA-F0-9]{{64}})$', line))]
        assert len(matches) == 1
        path = f'files/return-{host}.cns'
        raw = subprocess.check_output(['adb', '-e', 'exec-out', 'run-as', package, 'cat', path], timeout=15)
        subprocess.run(['adb', '-e', 'shell', 'run-as', package, 'rm', path], check=True, timeout=15)
        verify('target/debug/cn', 'ANDROID', host, raw, matches[0])
