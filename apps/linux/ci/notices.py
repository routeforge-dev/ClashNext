"""Third-party notices for the packaged Linux graph or the CI edition matrix."""
from pathlib import Path
import hashlib
import json
import re
import subprocess
import sys

from license_expression import Licensing


def cargo(*args):
    return subprocess.check_output(['cargo', '+stable', *args], text=True)


def graph(*args):
    linked = cargo('tree', '--locked', '--prefix', 'none', '-e', 'normal,build', *args)
    versions = set(re.findall(r'^([\w-]+) v(\S+)(?: |$)', linked, re.MULTILINE))
    if not versions:
        sys.exit('Empty dependency graph')
    return versions


def catalogue(targets):
    flags = [flag for target in sorted(targets) for flag in ('--filter-platform', target)]
    metadata = json.loads(cargo('metadata', '--locked', '--format-version', '1', *flags))
    return sorted(metadata['packages'], key=lambda package: package['id'])


def write_notices(output, packages, versions):
    licensing = Licensing()
    remaining = versions.copy()
    with output.open('w', encoding='utf-8') as notices:
        for package in packages:
            name, version = package['name'], package['version']
            if (name, version) not in versions:
                continue
            remaining.discard((name, version))
            if name in {'aws-lc-rs', 'aws-lc-sys', 'aws-lc-fips-sys'}:
                sys.exit(f'Unexpected crypto provider: {name}')
            root = Path(package['manifest_path']).parent
            license_id = package['license'] or ''
            if 'GPL' in license_id.upper():
                # Evaluate AND/OR license choices with GNU licenses excluded.
                expr = licensing.parse(license_id.replace('/', ' OR '))
                choices = {s: licensing.FALSE if 'GPL' in str(s).upper() else licensing.TRUE
                           for s in expr.symbols}
                if expr.subs(choices, simplify=True) != licensing.TRUE:
                    sys.exit(f'Incompatible license: {name} {license_id}')
            texts = {p for p in root.iterdir() if p.is_file() and
                     p.name.upper().startswith(('LICENSE', 'LICENCE', 'COPYING', 'NOTICE'))}
            if package['license_file']:
                texts.add(root / package['license_file'])
            for dirname in ('licenses', 'LICENSES'):
                if (root / dirname).is_dir():
                    texts.update(p for p in (root / dirname).iterdir() if p.is_file())
            if not license_id and not texts:
                sys.exit(f'Missing license: {name}')
            print(f'{name} {version} | {license_id or "see license file"}', file=notices)
            for path in sorted(texts):
                print(path.name, path.read_text(encoding='utf-8', errors='replace'), sep='\n', file=notices)
            print(file=notices)
    if remaining:
        sys.exit(f'Missing license metadata for {sorted(remaining)}')


def editions(output):
    # Query each real feature set independently. Unifying the entire workspace's
    # features would include Direct dependencies in Store reports.
    targets = [
        ('linux-cli', 'x86_64-unknown-linux-gnu', 'cn', '', True),
        ('windows-cli', 'x86_64-pc-windows-msvc', 'cn', '', True),
        ('macos', 'aarch64-apple-darwin', 'cn-ffi', 'native_scripts', True),
        ('macos-intel', 'x86_64-apple-darwin', 'cn-ffi', 'native_scripts', True),
        ('ios', 'aarch64-apple-ios', 'cn-ffi', 'native_scripts', False),
        ('android', 'aarch64-linux-android', 'cn-ffi', 'native_scripts', False),
        ('android-x64', 'x86_64-linux-android', 'cn-ffi', 'native_scripts', False),
        ('harmonyos', 'aarch64-unknown-linux-ohos', 'cn-ffi', 'store_edition', False),
    ]
    output.mkdir(parents=True, exist_ok=True)
    packages = catalogue({row[1] for row in targets})
    inventory = {}
    combined = set()
    for label, target, package, features, both in targets:
        for edition in (('store', 'direct') if both else ('store',)):
            args = ['--target', target, '-p', package]
            if edition == 'direct':
                args.extend(['--no-default-features', '--features', 'direct_edition'])
            elif features:
                if features == 'store_edition':
                    args.append('--no-default-features')
                args.extend(['--features', features])
            versions = graph(*args)
            names = {name for name, _ in versions}
            if not {package, 'cn-dataplane', 'cn-ir', 'ring'} <= names:
                sys.exit(f'Incomplete {label} {edition} graph')
            if ('cn-script' in names) != (package == 'cn' or 'native_scripts' in args):
                sys.exit(f'Unexpected script runtime in {label} {edition}')
            combined.update(versions)
            inventory[f'{label}-{edition}'] = {'target': target, 'arguments': args,
                'packages': [f'{name} {version}' for name, version in sorted(versions)]}
            print(f'EDITION_GRAPH {label} {edition} packages={len(versions)}')
    notices = output / 'THIRD_PARTY.txt'
    write_notices(notices, packages, combined)
    report = {'graphs': inventory, 'unique_packages': len(combined),
              'lock_sha256': hashlib.sha256(Path('Cargo.lock').read_bytes()).hexdigest(),
              'notices_sha256': hashlib.sha256(notices.read_bytes()).hexdigest()}
    (output / 'graphs.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'EDITION_NOTICES graphs={len(inventory)} unique={len(combined)} missing=0')


if __name__ == '__main__':
    if sys.argv[1] == '--editions':
        editions(Path(sys.argv[2]))
    else:
        write_notices(Path(sys.argv[1]), catalogue({'x86_64-unknown-linux-gnu'}), graph())
