"""Verify native preference returns in a separate desktop CLI process, using public fixtures only."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


HOSTS = ('Windows', 'Linux')
FIXTURE = Path(__file__).resolve().parents[2] / 'fixtures/client-contract/backup/preferences.json'


def verify(cli, platform, host, raw, digest):
    assert os.environ['GITHUB_ACTIONS'] == 'true' and host in HOSTS
    examples = json.loads(FIXTURE.read_bytes())
    original = examples['samples'][host]
    expected = original['selected']['dns.ipv6']
    assert 61 < len(raw) <= 512 and raw.startswith(b'CNS1\x01')
    assert hashlib.sha256(raw).hexdigest() == digest and digest != original['vault_sha256']
    cli = Path(cli).resolve(strict=True)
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
        env = {name: os.environ[name] for name in ('PATH', 'SystemRoot') if name in os.environ}
        env.update(HOME=root, USERPROFILE=root, TMP=root, TEMP=root)

        def pull(keys, revision=None, *, wrong=False, reject=False):
            args = [cli, 'sync', 'preferences', 'pull', '--profile', source, '--settings-file', local, '--select', keys]
            args.extend(['--expect-revision', revision] if revision else ['--preview'])
            args.extend(['file', '--target', vault])
            env['CN_SYNC_PASSWORD'] = 'incorrect' if wrong else examples['test_password']
            result = subprocess.run(args, cwd=root, env=env, capture_output=True, timeout=15)
            if reject:
                assert result.returncode != 0 and not result.stdout
                return
            assert result.returncode == 0, (platform, host, keys, result.returncode)
            reply = json.loads(result.stdout)
            assert reply['applied'] is False and reply['vault_sha256'] == digest
            return reply

        pull('mode', wrong=True, reject=True)
        for key in ('ipv6', 'dns.enhanced-mode', 'dns.x-clashnext-exclude-simple-hostnames'):
            pull(key, reject=True)
        full = pull('mode,dns.ipv6')
        assert full['selected'] == {'mode': 'direct', 'dns.ipv6': expected}
        preview = pull('dns.ipv6')
        assert preview['status'] == 'preview' and preview['changed'] and preview['selected'] == {'dns.ipv6': expected}
        assert preview['before'] == {'dns.ipv6': not expected} and preview['sources'] == {'dns.ipv6': 'local'}
        pull('mode', preview['revision'], reject=True)
        assert json.loads(local.read_bytes()) == initial
        assert pull('dns.ipv6', preview['revision'])['status'] == 'saved'
        saved = {**initial, 'dns.ipv6': expected}
        assert json.loads(local.read_bytes()) == saved
        pull('dns.ipv6', preview['revision'], reject=True)
        same = pull('dns.ipv6')
        assert not same['changed'] and pull('dns.ipv6', same['revision'])['status'] == 'unchanged'
        assert json.loads(local.read_bytes()) == saved
        assert source.read_bytes() == profile and checkpoint.read_bytes() == b'private-desktop-checkpoint'
        assert not (folder / 'receiver.yaml.bak').exists() and vault.read_bytes() == raw
        print(f'CNS1_{platform}_RETURN_OK', host, digest, 'DNS only, no replay, local state preserved', flush=True)


def receive_pair(platform, cli, folder):
    if platform in ('MACOS', 'iPhone', 'iPad'):
        manifest = json.loads((folder / 'manifest.json').read_bytes())
        entries = [(a['suggestedHumanReadableName'], a['exportedFileName'])
                   for test in manifest for a in test['attachments']]
    else:
        entries = [(p.name, p.name) for p in folder.iterdir()]
    for host in HOSTS:
        matches = [(name, match[1]) for label, name in entries
                   if (match := re.fullmatch(rf'return-{host}-([0-9a-f]{{64}})(?:_.*|\.cns)', label))]
        assert len(matches) == 1, (platform, host, len(matches))
        name, digest = matches[0]
        assert Path(name).name == name
        path = folder / name
        assert not path.is_symlink() and path.is_file() and path.stat().st_size <= 512
        raw = path.read_bytes()
        path.unlink()
        verify(cli, platform, host, raw, digest)


if __name__ == '__main__':
    platform, cli, directory = sys.argv[1:]
    receive_pair(platform, cli, Path(directory))
