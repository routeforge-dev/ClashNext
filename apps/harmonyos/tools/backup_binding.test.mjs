import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { BackupDocuments } from '../entry/src/main/ets/BackupDocuments.ts';
import { ProfileSession } from '../entry/src/main/ets/SourceEdit.ts';

// Node supplies the host N-API environment only. The registration table, C
// callbacks, Rust store library and review transaction are the application code.
const core = createRequire(import.meta.url)(process.env.CN_HOST_BINDING);
const fixture = JSON.parse(readFileSync(new URL('../../../fixtures/client-contract/backup/desktop.json', import.meta.url), 'utf8'));
const bytes = text => new TextEncoder().encode(text).buffer;
const digest = data => createHash('sha256').update(new Uint8Array(data)).digest('hex');
const key = bytes(fixture.test_password);

for (const host of ['Windows', 'Linux']) {
  test(`CN36 N-API ${host}: authenticated import, recheck, offline adoption and undo`, async t => {
    const sample = fixture.samples[host];
    const vault = Uint8Array.from(sample.vault).buffer;
    const folder = mkdtempSync(join(tmpdir(), 'cn-document-'));
    t.after(() => rmSync(folder, { recursive: true, force: true }));
    const path = join(folder, 'selected.cns');
    writeFileSync(path, new Uint8Array(vault), { flag: 'wx', mode: 0o600 });
    const read = () => Uint8Array.from(readFileSync(path)).buffer;
    const revision = async () => digest(read());
    assert.equal(await revision(), sample.vault_sha256);
    assert.throws(() => core.profileBackup(true, read(), bytes('wrong')), /Backup unavailable/);
    const damaged = new Uint8Array(read());
    damaged[damaged.length - 1] ^= 1;
    assert.throws(() => core.profileBackup(true, damaged.buffer, key), /Backup unavailable/);
    const source = core.profileBackup(true, read(), key);
    assert.deepEqual(new Uint8Array(source), new Uint8Array(bytes(sample.profile_utf8)));
    const report = JSON.parse(core.inspect(source));
    assert.equal(report.profile_id, sample.profile_sha256);
    assert.equal(report.counts.rules, 3);
    const preview = JSON.parse(core.selectionPreview(source, bytes('{}')));
    assert.equal(preview.mode, 'rule');
    assert.equal(preview.takeover.proxy_listening, false);
    assert.equal(preview.takeover.tun_active, false);
    const docs = new BackupDocuments();
    const prior = bytes("rules: ['MATCH,REJECT']\n");
    const original = { session: new ProfileSession(prior, false), scope: digest(prior), slot: '', temporary: false };
    const restored = { session: new ProfileSession(source, false), scope: digest(bytes(path)), slot: '', temporary: true };
    let current = original;
    const publish = next => { current = next; };
    const ready = () => current === original;
    const first = docs.review(restored, await revision(), digest);
    const replaced = core.profileBackup(false, source, key);
    assert.notEqual(digest(replaced), sample.vault_sha256);
    writeFileSync(path, new Uint8Array(replaced));
    await assert.rejects(docs.confirm(first, original, ready, revision, digest, publish), /changed file/);
    assert.equal(current, original);
    const second = docs.review(restored, await revision(), digest);
    await docs.confirm(second, original, ready, revision, digest, publish);
    assert.equal(current, restored);
    rmSync(path);
    const undo = docs.undo(current.session, digest);
    await docs.confirm(undo, current, () => current === restored, revision, digest, publish);
    assert.equal(current, original);
    assert.equal(docs.canUndo(current.session), false);
  });
}

test('CN36 N-API rejects invalid lengths and device-specific profile exports', () => {
  const yaml = bytes("rules: ['MATCH,REJECT']\n");
  const maxKey = bytes('界'.repeat(341) + 'x');
  const encoded = core.profileBackup(false, yaml, maxKey);
  assert.deepEqual(new Uint8Array(core.profileBackup(true, encoded, maxKey)), new Uint8Array(yaml));
  assert.throws(() => core.profileBackup(false, yaml, new ArrayBuffer(1025)), /Invalid backup input/);
  assert.throws(() => core.profileBackup(true, new ArrayBuffer(61), key), /Invalid backup size/);
  assert.throws(() => core.profileBackup(true, new ArrayBuffer(8388608 + 62), key), /Invalid backup size/);
  assert.throws(() => core.profileBackup(false, bytes('secret: test-only\n'), key), /Backup unavailable/);
  const bound = bytes('proxies: [{name: local, type: http, server: node.test, port: 80, routing-mark: 0}]\n');
  assert.throws(() => core.profileBackup(false, bound, key), /Backup unavailable/);
});
