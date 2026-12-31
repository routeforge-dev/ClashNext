"""Two independent CLI clients against disposable Apache DAV and Versity S3 on loopback."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time


CN = Path('target/debug/cn').resolve(strict=True)
BUCKET = 'device-backups'
SOURCE = b"mode: rule\nrules: ['MATCH,REJECT']\n"
KEYS = 'mode,dns.ipv6'


def provision(root):
    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=root, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=15)
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-keyout', 'issuer.key',
            '-out', 'issuer.pem', '-subj', '/CN=Isolated storage test CA', '-addext', 'basicConstraints=critical,CA:TRUE')
    openssl('x509', '-in', 'issuer.pem', '-outform', 'der', '-out', 'issuer.der')
    openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'server.key', '-out', 'server.csr',
            '-subj', '/CN=localhost')
    (root / 'leaf.ext').write_text('subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n')
    openssl('x509', '-req', '-in', 'server.csr', '-CA', 'issuer.pem', '-CAkey', 'issuer.key', '-CAcreateserial',
            '-days', '1', '-extfile', 'leaf.ext', '-out', 'server.pem')


@contextlib.contextmanager
def provider(root, kind, port, user, password):
    endpoint = f'127.0.0.1:{port}'
    env = {'PATH': os.environ['PATH'], 'HOME': str(root), 'TMPDIR': str(root)}
    if kind == 'webdav':
        try:
            subprocess.run(['htpasswd', '-ciB', root / 'users', user], input=(password + '\n').encode(),
                           capture_output=True, check=True, timeout=10)
        except subprocess.SubprocessError:
            raise AssertionError('webdav: could not provision temporary account') from None
        modules = ('mpm_event', 'authn_core', 'authz_core', 'authz_user', 'auth_basic',
                   'authn_file', 'socache_shmcb', 'ssl', 'dav', 'dav_fs')
        loads = '\n'.join(f'LoadModule {name}_module /usr/lib/apache2/modules/mod_{name}.so' for name in modules)
        config = root / 'dav.conf'
        config.write_text(f'''ServerRoot "{root}"
{loads}
Listen {endpoint}
ServerName 127.0.0.1
DefaultRuntimeDir "{root}"
PidFile "{root}/dav.pid"
ErrorLog "{root}/dav-errors"
User #{os.getuid()}
Group #{os.getgid()}
SSLEngine on
SSLCertificateFile "{root}/server.pem"
SSLCertificateKeyFile "{root}/server.key"
DavLockDB "{root}/locks"
DocumentRoot "{root}/objects"
<Directory "{root}/objects">
    Dav On
    Options None
    AllowOverride None
    AuthType Basic
    AuthName "Temporary DAV"
    AuthUserFile "{root}/users"
    Require valid-user
</Directory>
''')
        args = ['/usr/sbin/apache2', '-X', '-f', config]
    else:
        env.update(ROOT_ACCESS_KEY_ID=user, ROOT_SECRET_ACCESS_KEY=password)
        gateway = Path(os.environ['RUNNER_TEMP'], 'versitygw').resolve(strict=True)
        # POSIX changes cwd to its bucket root before the HTTPS listener opens the files.
        args = [gateway, '--port', endpoint, '--cert', root / 'server.pem', '--key', root / 'server.key',
                'posix', root / 'objects']
    startup = root / 'startup'
    with startup.open('wb') as log:
        server = subprocess.Popen(args, cwd=root, stdout=log, stderr=log, env=env)
    try:
        ca = ssl.create_default_context(cafile=str(root / 'issuer.pem'))
        deadline = time.monotonic() + 12
        while True:
            if server.poll() is not None or time.monotonic() >= deadline:
                # Raw server output can contain account details. Report only known failure classes.
                errors = startup.read_bytes().lower()
                if kind == 'webdav' and (root / 'dav-errors').exists():
                    errors += (root / 'dav-errors').read_bytes().lower()
                reason = next((s for s in ('address already in use', 'permission denied', 'no such file',
                                            'syntax error', 'invalid command', 'xattr', 'certificate', 'tls')
                               if s.encode() in errors), 'unknown')
                raise AssertionError(f'{kind}: server not listening (exit={server.returncode}, {reason})')
            try:
                with socket.create_connection(('127.0.0.1', port), 1) as conn:
                    with ca.wrap_socket(conn, server_hostname='127.0.0.1'):
                        break
            except ConnectionRefusedError:
                time.sleep(.05)
        yield
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def exercise(root, kind):
    print('Independent storage:', kind, 'starting', flush=True)
    provision(root)
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    origin = f'https://127.0.0.1:{port}'
    remote = root / 'objects' / BUCKET
    remote.mkdir(parents=True)
    a, b = root / 'first', root / 'second'
    for folder in (a, b):
        folder.mkdir()
    user, old, fresh, vault = [secrets.token_hex(16) for _ in range(4)]
    secret = old

    def invoke(folder, op, *, keys=None, revision=None, reject=None, object_name=None, trusted=True):
        name = object_name or ('prefs.cns' if keys else 'profile.cns')
        args = [CN, 'sync']
        profile = ['--profile', 'work.yaml']
        if keys:
            if folder == b:
                profile = ['--profile', 'input/work.yaml', '--global-settings-file', 'defaults/global.json']
            settings = 'settings/local.json' if folder == b else 'local.json'
            args.extend(['preferences', op, *profile, '--settings-file', settings, '--select', keys])
            args.extend(['--expect-revision', revision] if revision else ['--preview'])
            args.append(kind)
        else:
            args.extend([kind, op, *profile])
        env = {'PATH': os.environ['PATH'], 'HOME': str(folder), 'CN_SYNC_PASSWORD': vault}
        if kind == 's3':
            args.extend(['--region', 'us-east-1', '--bucket', BUCKET, '--key', name, '--endpoint', origin, '--path-style'])
            env.update(AWS_ACCESS_KEY_ID=user, AWS_SECRET_ACCESS_KEY=secret)
        else:
            args.extend(['--username', user, '--target', f'{origin}/{BUCKET}/{name}'])
            env['CN_WEBDAV_PASSWORD'] = secret
        if trusted:
            args.extend(['--tls-ca-cert', root / 'issuer.der'])
        try:
            run = subprocess.run(args, cwd=folder, capture_output=True, env=env, timeout=35)
        except subprocess.TimeoutExpired:
            raise AssertionError(f'{kind}: {op} timed out') from None
        for value in (user, old, fresh, vault, 'private-device', 'Authorization:', 'Signature='):
            assert value.encode() not in run.stdout + run.stderr, 'credential or private data in CLI response'
        if reject:
            assert run.returncode != 0 and not run.stdout, f'{kind}: {op} did not reject {reject}'
            assert reject.encode() in run.stderr, f'{kind}: {op} expected {reject}'
            return
        if run.returncode:
            reason = next((v for v in ['unauthorized', 'sync I/O', 'strong ETag', 'conflict', 'object changed',
                                       'invalid', 'not exist', 'HTTP server returned'] if v.encode() in run.stderr), 'unexpected')
            raise AssertionError(f'{kind}: {name} {op} failed: {reason}')
        return json.loads(run.stdout)

    def apply(folder, op, keys=KEYS):
        plan = invoke(folder, op, keys=keys)
        assert plan['status'] == 'preview' and plan['changed'] and not plan['applied']
        reply = invoke(folder, op, keys=keys, revision=plan['revision'])
        assert reply['status'] == ('pushed' if op == 'push' else 'saved') and not reply['applied']
        assert reply['selected'] == plan['selected']
        return reply

    def encrypted(name):
        data = (remote / name).read_bytes()
        assert data.startswith(b'CNS1\x01') and 61 < len(data) <= 512
        assert all(v not in data for v in (SOURCE, b'private-device', b'dns.ipv6', vault.encode(), secret.encode()))
        return hashlib.sha256(data).hexdigest()

    source = a / 'work.yaml'
    local = b / 'settings' / 'local.json'
    local.parent.mkdir()
    sidecar = b / 'work.yaml.sync.json'
    source.write_bytes(SOURCE)
    left = {'mode': 'global', 'dns.ipv6': False, 'mixed-port': 7001, 'sniffer.skip-domain': ['private-device.test']}
    right = {'mode': 'rule', 'dns.ipv6': True, 'ipv6': True, 'mixed-port': 7201}
    (a / 'local.json').write_text(json.dumps(left))
    local.write_text(json.dumps(right))
    with provider(root, kind, port, user, secret):
        invoke(a, 'push', keys=KEYS, reject='sync I/O', trusted=False)
        assert not (remote / 'prefs.cns').exists()
        assert invoke(a, 'push')['status'] == 'pushed'
        assert invoke(b, 'pull')['status'] == 'pulled' and (b / 'work.yaml').read_bytes() == SOURCE
        base = sidecar.read_bytes()
        original = encrypted('profile.cns')
        imported = b / 'input' / 'work.yaml'
        defaults = b / 'defaults' / 'global.json'
        for target in (imported, defaults):
            target.parent.mkdir()
        imported.write_bytes((b / 'work.yaml').read_bytes())
        defaults.write_text('{"ipv6":false}')
        sent = apply(a, 'push')
        first = encrypted('prefs.cns')
        assert first == sent['vault_sha256']
        # A separate destination prevents a profile-sidecar mismatch from
        # masquerading as the preferred type check.
        empty = root / 'unconfigured'
        empty.mkdir()
        invoke(empty, 'pull', object_name='prefs.cns', reject='invalid profile')
        assert not (empty / 'work.yaml').exists() and not (empty / 'work.yaml.sync.json').exists()
        invoke(b, 'pull', keys='mode', object_name='profile.cns', reject='invalid portable preferences')
        invoke(b, 'push', keys='mode', reject='selection changed')
        assert apply(b, 'pull', 'mode')['selected'] == {'mode': 'global'}
        assert json.loads(local.read_bytes()) == {**right, 'mode': 'global'}
        # Change one physical folder at a time, keeping paths, all input bytes,
        # remote ciphertext and the server's strong ETag identical.
        saved = {path: path.read_bytes() for path in (local, imported, defaults)}
        written = (remote / 'prefs.cns').stat().st_mtime_ns
        stale = invoke(b, 'pull', keys='dns.ipv6')
        pending_push = invoke(b, 'push', keys=KEYS)
        assert stale['changed'] and pending_push['changed']
        for path, contents in saved.items():
            archived = b / ('detached-' + path.parent.name)
            path.parent.rename(archived)
            path.parent.mkdir()
            path.write_bytes(contents)
            invoke(b, 'push', keys=KEYS, revision=pending_push['revision'], reject='review changed')
            invoke(b, 'pull', keys='dns.ipv6', revision=stale['revision'], reject='review changed')
            assert (archived / path.name).read_bytes() == contents
            assert all(file.read_bytes() == before for file, before in saved.items())
            assert encrypted('prefs.cns') == first and (remote / 'prefs.cns').stat().st_mtime_ns == written
            assert sidecar.read_bytes() == base and encrypted('profile.cns') == original
            pull = invoke(b, 'pull', keys='dns.ipv6')
            push = invoke(b, 'push', keys=KEYS)
            assert pull['changed'] and push['changed']
            assert pull['revision'] != stale['revision'] and push['revision'] != pending_push['revision']
            stale, pending_push = pull, push
            print('Independent storage:', kind, path.parent.name,
                  'replaced directory refused both approvals, no local or remote write', flush=True)
        left['mode'] = 'direct'
        (a / 'local.json').write_text(json.dumps(left))
        updated = apply(a, 'push')
        assert updated['vault_sha256'] == encrypted('prefs.cns') != first
        invoke(b, 'pull', keys='dns.ipv6', revision=stale['revision'], reject='review changed')
        invoke(b, 'push', keys=KEYS, revision=pending_push['revision'], reject='review changed')
        assert encrypted('prefs.cns') == updated['vault_sha256']
        assert json.loads(local.read_bytes()) == {**right, 'mode': 'global'}
        assert apply(b, 'pull')['selected'] == {'mode': 'direct', 'dns.ipv6': False}
        assert json.loads(local.read_bytes()) == {**right, 'mode': 'direct', 'dns.ipv6': False}
        print('Independent storage:', kind, 'trusted TLS, profile separation, selective pull and stale review passed', flush=True)
    saved = local.read_bytes()
    invoke(b, 'pull', keys=KEYS, reject='sync I/O')
    assert local.read_bytes() == saved and sidecar.read_bytes() == base
    with provider(root, kind, port, user, fresh):
        invoke(b, 'push', keys=KEYS, reject='unauthorized sync request')
        assert local.read_bytes() == saved and sidecar.read_bytes() == base
        secret = fresh
        before = encrypted('prefs.cns')
        written = (remote / 'prefs.cns').stat().st_mtime_ns
        same = invoke(b, 'push', keys=KEYS)
        assert not same['changed'] and invoke(b, 'push', keys=KEYS, revision=same['revision'])['status'] == 'unchanged'
        assert encrypted('prefs.cns') == before and encrypted('profile.cns') == original
        assert (remote / 'prefs.cns').stat().st_mtime_ns == written
        assert invoke(b, 'status')['status'] == 'unchanged' and sidecar.read_bytes() == base
        assert (b / 'work.yaml').read_bytes() == source.read_bytes() == SOURCE
        assert imported.read_bytes() == SOURCE and defaults.read_text() == '{"ipv6":false}'
        assert not imported.with_name('work.yaml.sync.json').exists()
        assert not imported.with_name('work.yaml.bak').exists()
        assert not (b / 'work.yaml.bak').exists()
        print('Independent storage:', kind, 'outage, denied access, reauthorization, no duplicate write and checkpoint isolation passed', flush=True)


if __name__ == '__main__':
    assert os.environ.get('GITHUB_ACTIONS') == 'true' and os.geteuid() != 0
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as directory:
        exercise(Path(directory), os.environ['STORAGE_PROVIDER'])
