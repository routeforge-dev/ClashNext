#!/usr/bin/env python3
"""Select the required CI jobs a pull request affects, from the exact GitHub checkout."""

import json
import os
from pathlib import Path
import re
import subprocess

TARGETS = ('android', 'apple', 'workspace', 'cli', 'wireguard')
SCRIPTS = '.github/scripts/'
WORKFLOWS = '.github/workflows/'
# Built only by workflows that filter on their own paths, or by none.
UNREQUIRED = (
    'apps/harmonyos/', 'apps/linux/', 'apps/windows/', 'docs/', 'README', '.gitignore',
    'tools/render-app-icons.py',
    WORKFLOWS + 'harmonyos', WORKFLOWS + 'linux-client.yml', WORKFLOWS + 'windows-client.yml',
    WORKFLOWS + 'private-review.yml', WORKFLOWS + 'test-prerelease.yml',
    SCRIPTS + 'review_guard_test.py', SCRIPTS + 'test_prerelease.py',
)
# First match wins. Anything unlisted, including shared crates, vendored code, fixtures,
# sample profiles and the workspace manifest, affects every target.
OWNERS = (
    ((SCRIPTS + 'ci_scope.py',), TARGETS),
    ((SCRIPTS + 'store_surface.py',), ('android', 'apple')),
    (('bins/cn/', 'tools/tail-control/'), ('workspace', 'cli', 'wireguard')),
    (('apps/shared/fonts/', SCRIPTS + 'preference_return.py'), ('android', 'apple')),
    (('apps/android/', SCRIPTS + 'android_', WORKFLOWS + 'android.yml'), ('android',)),
    (('apps/apple/', SCRIPTS + 'app-window.swift', SCRIPTS + 'apple-series.py', SCRIPTS + 'asc_provision.py', WORKFLOWS + 'apple'),
     ('apple',)),
    ((WORKFLOWS + 'cn-ir.yml',), ('workspace',)),
    ((SCRIPTS + 'controlled_tail_helper.py',), ('cli', 'wireguard')),
    ((WORKFLOWS + 'wireguard-interop.yml', SCRIPTS + 'awg_', SCRIPTS + 'direct_scope_netns.py',
      SCRIPTS + 'tail_kernel_cli.py', SCRIPTS + 'wg_proxy.py'), ('wireguard',)),
    # The remaining scripts are protocol peers and harnesses of the desktop CLI jobs.
    ((WORKFLOWS + 'desktop-cli.yml', SCRIPTS), ('cli',)),
)


def targets(paths):
    affected = set()
    for path in paths:
        if path == 'apps/linux/ci/notices.py':
            affected.add('workspace')
        elif not path.startswith(UNREQUIRED):
            affected.update(next((names for prefixes, names in OWNERS if path.startswith(prefixes)), TARGETS))
    return affected


def git(*args):
    return subprocess.check_output(['git', *args])


def changed_paths(payload, head):
    if not re.fullmatch(r'[0-9a-f]{40}', head) or git('rev-parse', 'HEAD').strip().decode() != head:
        raise ValueError('unexpected checkout SHA')
    # GitHub tests a merge commit; its first parent is the exact base used for the build.
    base = payload['pull_request']['base']['sha']
    if not re.fullmatch(r'[0-9a-f]{40}', base) or git('rev-parse', 'HEAD^1').strip().decode() != base:
        raise ValueError('PR checkout does not match the event base')
    paths = git('diff', '--name-only', '--no-renames', '-z', base, head, '--')
    return [os.fsdecode(path) for path in paths.split(b'\0') if path]


def main():
    try:
        payload = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
        selected = targets(changed_paths(payload, os.environ['GITHUB_SHA']))
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError):
        print('::warning::Could not determine the changed files; running required CI jobs')
        selected = set(TARGETS)
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        for name in TARGETS:
            print(f'{name}={str(name in selected).lower()}', file=output)
    print('Affected required CI:', ', '.join(sorted(selected)) or 'none')


if __name__ == '__main__':
    main()
