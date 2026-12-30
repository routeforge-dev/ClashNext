"""Exchange synthetic, selected CNS1 preferences only within one desktop CI run."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


HOST = os.environ['RUNNER_OS']
PROJECTIONS = {
    'Windows': {'mode': 'global', 'ipv6': False, 'dns.ipv6': True},
    'Linux': {'mode': 'rule', 'ipv6': True, 'dns.ipv6': False},
}
PEER = {'Windows': 'Linux', 'Linux': 'Windows'}[HOST]
CLI = Path('target/debug', 'cn.exe' if HOST == 'Windows' else 'cn').resolve(strict=True)
TEMP = Path(os.environ['RUNNER_TEMP'])
KEY = 'public-fixture-' + os.environ['GITHUB_SHA'][:12]
SOURCE = b"mode: rule\nrules: ['MATCH,REJECT']\n"


def sha(vault):
    data = vault.read_bytes()
    assert data.startswith(b'CNS1\x01') and 61 < len(data) <= 512
    return hashlib.sha256(data).hexdigest()


def exchange(folder, direction, vault, selection, token=None, *, ok=True, key=KEY):
    args = [CLI, 'sync', 'preferences', direction, '--profile', 'source.yaml',
            '--settings-file', 'local.json', '--select', ','.join(selection)]
    args.extend(['--expect-revision', token] if token else ['--preview'])
    args.extend(['file', '--target', vault])
    proc = subprocess.run(args, cwd=folder, env={**os.environ, 'CN_SYNC_PASSWORD': key},
                          capture_output=True, timeout=15)
    assert (proc.returncode == 0) == ok, f'{direction} failed the expected result check'
    for data in (proc.stdout, proc.stderr):
        assert key.encode() not in data and b'private-local' not in data and b'127.0.0.1:1055' not in data
    if not ok:
        assert not proc.stdout
        return None
    report = json.loads(proc.stdout)
    assert report['applied'] is False
    return report


def produce(folder):
    selected = PROJECTIONS[HOST]
    vault = TEMP / f'{HOST}.cns'
    preview = exchange(folder, 'push', vault, selected)
    assert preview['status'] == 'preview' and preview['changed'] and not vault.exists()
    assert preview['selected'] == selected and preview['before'] == {}
    sent = exchange(folder, 'push', vault, selected, preview['revision'])
    assert sent['status'] == 'pushed' and sent['vault_sha256'] == sha(vault)
    exchange(folder, 'push', vault, selected, preview['revision'], ok=False)
    assert sent['vault_sha256'] == sha(vault)
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf8') as out:
        print('digest=' + sha(vault), file=out)
    print('CNS1_PREFERENCE_PRODUCED', HOST, sha(vault))


def consume(folder, original):
    incoming = TEMP / 'received-preferences'
    vault = incoming / f'{PEER}.cns'
    assert list(incoming.iterdir()) == [vault] and not vault.is_symlink()
    expected = os.environ['PEER_SHA256']
    assert len(expected) == 64 and sha(vault) == expected
    settings = folder / 'local.json'
    keys = ['mode', 'dns.ipv6']
    selected = {key: PROJECTIONS[PEER][key] for key in keys}
    exchange(folder, 'pull', vault, keys, ok=False, key='wrong')
    exchange(folder, 'pull', vault, ['dns.enhanced-mode'], ok=False)
    full = exchange(folder, 'pull', vault, PROJECTIONS[PEER])
    assert full['selected'] == PROJECTIONS[PEER]
    review = exchange(folder, 'pull', vault, keys)
    assert review['status'] == 'preview' and review['changed'] and review['selected'] == selected
    exchange(folder, 'pull', vault, ['mode'], review['revision'], ok=False)
    assert json.loads(settings.read_bytes()) == original
    edit = {**original, 'mixed-port': 8182}
    settings.write_text(json.dumps(edit), encoding='utf8')
    exchange(folder, 'pull', vault, keys, review['revision'], ok=False)
    assert json.loads(settings.read_bytes()) == edit
    fresh = exchange(folder, 'pull', vault, keys)
    applied = exchange(folder, 'pull', vault, keys, fresh['revision'])
    assert applied['status'] == 'saved' and applied['vault_sha256'] == expected
    assert json.loads(settings.read_bytes()) == {**edit, **selected}
    again = exchange(folder, 'pull', vault, keys)
    assert not again['changed'] and exchange(folder, 'pull', vault, keys, again['revision'])['status'] == 'unchanged'
    assert sha(vault) == expected
    print('CNS1_PREFERENCE_PEER_ACCEPTED', PEER, HOST, expected, 'subset, local edit, no replay')


def main():
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        profile = folder / 'source.yaml'
        profile.write_bytes(SOURCE)
        baseline = folder / 'source.yaml.sync.json'
        baseline.write_bytes(b'private-local')
        settings = folder / 'local.json'
        original = {**PROJECTIONS[HOST], 'mixed-port': 7911, 'dns.listen': '127.0.0.1:1055', 'tun.mtu': 1400}
        settings.write_text(json.dumps(original), encoding='utf8')
        if sys.argv[1:] == ['produce']:
            produce(folder)
            assert json.loads(settings.read_bytes()) == original
        else:
            assert sys.argv[1:] == ['consume']
            consume(folder, original)
        assert profile.read_bytes() == SOURCE and baseline.read_bytes() == b'private-local'
        assert not (folder / 'source.yaml.bak').exists()


if __name__ == '__main__':
    main()
