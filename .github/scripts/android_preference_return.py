"""Check synthetic Android MediaStore exports with a separately linked host CLI."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def receive(notes, package):
    assert os.environ.get('GITHUB_ACTIONS') == 'true' and package.endswith('.debug')
    cli = Path('target/debug/cn').resolve(strict=True)
    examples = json.loads(Path('fixtures/client-contract/backup/preferences.json').read_bytes())
    for host in ('Windows', 'Linux'):
        original = examples['samples'][host]
        expected = original['selected']['dns.ipv6']
        matches = [m[1].lower() for line in notes
                   if (m := re.search(rf'ClashNextVPN: preference return {host}: ([a-fA-F0-9]{{64}})$', line))]
        assert len(matches) == 1
        path = f'files/return-{host}.cns'
        raw = subprocess.check_output(['adb', '-e', 'exec-out', 'run-as', package, 'cat', path], timeout=15)
        assert 61 < len(raw) <= 512 and raw.startswith(b'CNS1\x01')
        digest = hashlib.sha256(raw).hexdigest()
        assert digest == matches[0] and digest != original['vault_sha256']
        subprocess.run(['adb', '-e', 'shell', 'run-as', package, 'rm', path], check=True, timeout=15)
        with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as root:
            folder = Path(root)
            source = folder / 'receiver.yaml'
            local = folder / 'pins.json'
            checkpoint = folder / 'receiver.yaml.sync.json'
            vault = folder / 'returned.cns'
            profile = b"mode: rule\nrules: ['MATCH,REJECT']\n"
            source.write_bytes(profile)
            checkpoint.write_bytes(b'private-desktop-checkpoint')
            initial = {'mode': 'global', 'mixed-port': 7312, 'ipv6': not expected, 'dns.ipv6': not expected}
            local.write_text(json.dumps(initial))
            vault.write_bytes(raw)

            def pull(keys, revision=None, *, wrong=False, reject=False):
                args = [cli, 'sync', 'preferences', 'pull', '--profile', source, '--settings-file', local, '--select', keys]
                args.extend(['--expect-revision', revision] if revision else ['--preview'])
                args.extend(['file', '--target', vault])
                env = {'PATH': os.environ['PATH'], 'HOME': root,
                       'CN_SYNC_PASSWORD': 'incorrect' if wrong else examples['test_password']}
                result = subprocess.run(args, cwd=root, env=env, capture_output=True, timeout=15)
                if reject:
                    assert result.returncode != 0 and not result.stdout
                    return
                assert result.returncode == 0
                reply = json.loads(result.stdout)
                assert reply['applied'] is False and reply['vault_sha256'] == digest
                return reply

            pull('mode', wrong=True, reject=True)
            pull('ipv6', reject=True)
            full = pull('mode,dns.ipv6')
            assert full['selected'] == {'mode': 'direct', 'dns.ipv6': expected}
            preview = pull('dns.ipv6')
            assert preview['status'] == 'preview' and preview['changed'] and preview['selected'] == {'dns.ipv6': expected}
            pull('mode', preview['revision'], reject=True)
            assert json.loads(local.read_bytes()) == initial
            assert pull('dns.ipv6', preview['revision'])['status'] == 'saved'
            assert json.loads(local.read_bytes()) == {**initial, 'dns.ipv6': expected}
            same = pull('dns.ipv6')
            assert not same['changed'] and pull('dns.ipv6', same['revision'])['status'] == 'unchanged'
            assert source.read_bytes() == profile and checkpoint.read_bytes() == b'private-desktop-checkpoint'
            assert not (folder / 'receiver.yaml.bak').exists() and vault.read_bytes() == raw
            print('CNS1_ANDROID_RETURN_OK', host, digest, 'DNS only, no replay, local state preserved', flush=True)
