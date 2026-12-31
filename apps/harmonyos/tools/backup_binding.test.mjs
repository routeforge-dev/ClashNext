import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { closeSync, cpSync, existsSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync,
  readdirSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { BackupDocuments, PreferenceDocuments } from '../entry/src/main/ets/BackupDocuments.ts';
import { guardStatus, kernelGuard } from '../entry/src/main/ets/ConnectionState.ts';
import { DnsSettings, preferenceSelection, PreferenceState } from '../entry/src/main/ets/DnsSettings.ts';
import { ProfileSession } from '../entry/src/main/ets/SourceEdit.ts';

// Node supplies the host N-API environment only. The registration table, C
// callbacks, Rust store library and review transaction are the application code.
const core = createRequire(import.meta.url)(process.env.CN_HOST_BINDING);
const fixture = JSON.parse(readFileSync(new URL('../../../fixtures/client-contract/backup/desktop.json', import.meta.url), 'utf8'));
const bytes = text => new TextEncoder().encode(text).buffer;
const digest = data => createHash('sha256').update(new Uint8Array(data)).digest('hex');
const key = bytes(fixture.test_password);

// This host test owns only a prepared Rust TUN handle, never a system VPN or a packet descriptor.
test('CN26-37-39-HARMONYOS host N-API: preview, prepared TUN guard readback and release without device takeover', () => {
  const profile = bytes("mode: rule\ndns: {enable: true, nameserver: ['192.0.2.53']}\nrules: ['MATCH,REJECT']\n");
  const pins = bytes('{}');
  const preview = JSON.parse(core.selectionPreview(profile, pins));
  assert.equal(preview.origin, 'live_runtime');
  assert.equal(preview.takeover.tun_active, false);
  assert.equal(preview.takeover.proxy_listening, false);
  assert.deepEqual([preview.takeover.kill_switch, preview.takeover.kill_switch_tripped], [false, false]);
  assert.equal(kernelGuard(preview.takeover), undefined);
  assert.throws(() => core.snapshot(), /Native result unavailable/);
  core.prepare(profile, pins, 1500);
  try {
    const sample = JSON.parse(core.snapshot());
    assert.equal(sample.status, 'ok');
    assert.equal(sample.origin, 'live_runtime');
    assert.equal(sample.takeover.tun_active, true);
    assert.equal(sample.takeover.dns_enabled, true);
    assert.deepEqual([sample.takeover.kill_switch, sample.takeover.kill_switch_tripped], [false, false]);
    const guard = kernelGuard(sample.takeover);
    assert.equal(guard, 'off');
    const preparing = { session: 'host', phase: '正在连接', sampled: sample.sampled_unix_ms, guard };
    assert.equal(guardStatus(preparing, preparing.phase, '', preparing.sampled), '无有效采样');
  } finally {
    core.stop();
  }
  assert.throws(() => core.snapshot(), /Native result unavailable/);
});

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

function preferenceReceiver(local, yaml) {
  const hash = text => digest(bytes(text));
  const dir = dirname(local);
  const state = () => new PreferenceState(existsSync(local) ? readFileSync(local, 'utf8') : undefined,
    hash, core.settingsFolder(dir));
  const preview = value => value.preview(yaml, bytes, (source, settings) => core.settingsProfile(source, settings));
  const current = () => true;
  const save = pending => {
    let replaced = false;
    pending.before.settings.save(pending.candidate, preview, current,
      () => state().checked(replaced ? pending.after : pending.before.revision), text => {
        core.publishPreferences(dir, pending.before.folder, bytes(text), pending.restoreMissing);
        replaced = true;
      }, pending.preview);
    return true;
  };
  return { hash, state, preview, current, save };
}

test('CN36 N-API settings folder: first save, exact copy, stale undo, restored directory and no redirected write', async t => {
  const root = mkdtempSync(join(tmpdir(), 'cn-preference-dir-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, 'settings');
  const old = join(root, 'old');
  mkdirSync(dir);
  const path = join(dir, 'dns-settings.json');
  const { hash, state, preview, current, save } = preferenceReceiver(path, bytes("rules: ['MATCH,REJECT']\n"));
  const id = core.settingsFolder(dir);
  const stat = lstatSync(dir, { bigint: true });
  assert.equal(id, `${stat.dev}:${stat.ino}`);
  const docs = new PreferenceDocuments();
  const keys = () => ['mode'];
  const begin = () => docs.review(state(), keys(), '{"mode":"global"}', 'file', preview, hash);
  const apply = pending => docs.confirm(pending, keys, current, async () => 'file', save);
  const swap = () => { renameSync(dir, old); cpSync(old, dir, { recursive: true }); };
  const restore = () => { rmSync(dir, { recursive: true }); renameSync(old, dir); };
  for (const prior of [undefined, '{"ipv6":false}']) {
    if (prior !== undefined) writeFileSync(path, prior);
    const stale = begin();
    swap();
    await assert.rejects(apply(stale), /stale settings/);
    assert.throws(() => core.publishPreferences(dir, id, bytes('{"mode":"global"}'), false), /stale settings/);
    assert.deepEqual(readdirSync(dir), prior === undefined ? [] : ['dns-settings.json']);
    if (prior !== undefined) assert.equal(readFileSync(path, 'utf8'), prior);
    restore();
    await apply(begin());
    const result = readFileSync(path, 'utf8');
    assert.equal(JSON.parse(result).mode, 'global');
    const undo = docs.undo(state(), preview, hash);
    swap();
    await assert.rejects(apply(undo), /stale settings/);
    assert.throws(() => docs.undo(state(), preview, hash), /stale settings/);
    assert.equal(readFileSync(path, 'utf8'), result);
    assert.ok(docs.canUndo());
    restore();
    await apply(docs.undo(state(), preview, hash));
    assert.equal(docs.canUndo(), false);
    if (prior === undefined) assert.equal(existsSync(path), false);
    else assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), JSON.parse(prior));
  }
  renameSync(dir, old);
  symlinkSync(old, dir);
  assert.throws(() => core.settingsFolder(dir), /stale settings/);
  assert.throws(() => core.publishPreferences(dir, id, bytes('{}'), true), /stale settings/);
  assert.throws(() => core.publishPreferences(old, id, bytes('{"mode":"global"}'), true), /Invalid preference/);
  assert.equal(readFileSync(path, 'utf8'), '{"ipv6":false}');
});

const desktopPrefs = JSON.parse(readFileSync(new URL('../../../fixtures/client-contract/backup/preferences.json', import.meta.url), 'utf8'));
for (const [host, peer] of [['Windows', 'Linux'], ['Linux', 'Windows']]) {
  test(`CN36 N-API preferences ${host}: reject swapped vault, apply AAAA only and undo offline`, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'cn-desktop-prefs-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const local = join(dir, 'dns-settings.json');
    const media = join(dir, 'desktop.cns');
    const sample = desktopPrefs.samples[host];
    const aaaa = sample.selected['dns.ipv6'];
    assert.equal(sample.selected.ipv6, !aaaa);
    const prior = { mode: 'direct', ipv6: aaaa, 'mixed-port': 7901 };
    writeFileSync(local, JSON.stringify(prior));
    const { hash, state, preview, current, save } = preferenceReceiver(local, bytes("rules: ['MATCH,REJECT']\n"));
    const docs = new PreferenceDocuments();
    const keys = () => ['dns.ipv6'];
    const read = () => Uint8Array.from(readFileSync(media)).buffer;
    const revision = async () => digest(read());
    const review = async () => {
      const vault = read();
      assert.equal(digest(vault), sample.vault_sha256);
      const patch = core.preferencesBackup(true, vault, bytes(preferenceSelection(keys())), bytes(desktopPrefs.test_password));
      return docs.review(state(), keys(), new TextDecoder().decode(patch), digest(vault), preview, hash);
    };
    writeFileSync(media, Uint8Array.from(sample.vault));
    const stale = await review();
    writeFileSync(media, Uint8Array.from(desktopPrefs.samples[peer].vault));
    await assert.rejects(docs.confirm(stale, keys, current, revision, save), /changed preference review/);
    assert.deepEqual(JSON.parse(readFileSync(local, 'utf8')), prior);
    assert.equal(docs.canUndo(), false);
    writeFileSync(media, Uint8Array.from(sample.vault));
    await docs.confirm(await review(), keys, current, revision, save);
    assert.deepEqual(JSON.parse(readFileSync(local, 'utf8')), { ...prior, 'dns.ipv6': aaaa });
    assert.equal(await revision(), sample.vault_sha256);
    rmSync(media);
    const selected = ['mode', 'dns.ipv6'];
    const vault = core.preferencesBackup(false, bytes(state().settings.preferences(selected)),
      bytes(preferenceSelection(selected)), bytes(desktopPrefs.test_password));
    writeFileSync(media, new Uint8Array(vault), { flag: 'wx', mode: 0o600 });
    const returned = read();
    assert.equal(digest(returned), digest(vault));
    assert.notEqual(digest(returned), sample.vault_sha256);
    assert.equal(docs.canUndo(), true);
    if (process.env.CN_PREFERENCE_RETURNS) {
      const name = `return-${host}-${digest(returned)}.cns`;
      writeFileSync(join(process.env.CN_PREFERENCE_RETURNS, name), new Uint8Array(returned), { flag: 'wx', mode: 0o600 });
    }
    rmSync(media);
    await docs.confirm(docs.undo(state(), preview, hash), keys, current, revision, save);
    assert.deepEqual(JSON.parse(readFileSync(local, 'utf8')), prior);
    assert.equal(docs.canUndo(), false);
  });
}

test('CN39 N-API: five explicit overrides, mode-only import, ciphertext recheck and offline undo', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'cn-preferences-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const media = join(dir, 'preferences.cns');
  const local = join(dir, 'dns-settings.json');
  const portable = { mode: 'global', ipv6: false, 'dns.ipv6': false, 'dns.enhanced-mode': 'redir-host',
    'dns.x-clashnext-exclude-simple-hostnames': false };
  const fields = Object.keys(portable);
  const sender = DnsSettings.parse(JSON.stringify({ ...portable, 'mixed-port': 8090, 'tun.mtu': 1400,
    'dns.nameserver': ['https://example.invalid/dns-query'] }));
  const selected = bytes(preferenceSelection(fields));
  const projection = bytes(sender.preferences(fields));
  const decode = data => JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data));
  assert.deepEqual(decode(projection), portable);
  const password = bytes('界'.repeat(341) + 'x');
  const vault = core.preferencesBackup(false, projection, selected, password);
  assert.ok(vault.byteLength > 61 && vault.byteLength <= 512);
  assert.equal(Buffer.from(vault).subarray(0, 4).toString(), 'CNS1');
  writeFileSync(media, new Uint8Array(vault), { flag: 'wx', mode: 0o600 });
  const read = () => Uint8Array.from(readFileSync(media)).buffer;
  const identity = async () => {
    const fd = openSync(media, 'r');
    try {
      const stat = fstatSync(fd, { bigint: true });
      const id = core.documentIdentity(fd);
      assert.equal(id, `${stat.dev}:${stat.ino}`);
      return `${id}:${digest(readFileSync(fd))}`;
    } finally { closeSync(fd); }
  };
  assert.deepEqual(decode(core.preferencesBackup(true, read(), selected, password)), portable);
  assert.throws(() => core.preferencesBackup(true, read(), selected, bytes('wrong')), /Preferences unavailable/);
  assert.throws(() => core.profileBackup(true, read(), password), /Backup unavailable/);
  const yaml = bytes("mode: rule\nrules: ['MATCH,REJECT']\n");
  const rawBackup = core.profileBackup(false, yaml, password);
  assert.throws(() => core.preferencesBackup(true, rawBackup, selected, password), /Preferences unavailable/);
  const prior = { 'mixed-port': 7891, ipv6: true, 'dns.ipv6': true };
  writeFileSync(local, JSON.stringify(prior));
  const { hash, state, preview, current, save } = preferenceReceiver(local, yaml);
  const docs = new PreferenceDocuments();
  const keys = () => ['mode'];
  const review = async () => {
    const patch = core.preferencesBackup(true, read(), bytes(preferenceSelection(keys())), password);
    assert.deepEqual(decode(patch), { mode: 'global' });
    return docs.review(state(), keys(), new TextDecoder().decode(patch), await identity(), preview, hash);
  };
  const first = await review();
  assert.equal(first.preview.routing, 'global');
  const replacement = core.preferencesBackup(false, projection, selected, password);
  assert.notEqual(digest(replacement), digest(vault));
  writeFileSync(media, new Uint8Array(replacement));
  await assert.rejects(docs.confirm(first, keys, current, identity, save), /changed preference review/);
  assert.deepEqual(JSON.parse(readFileSync(local, 'utf8')), prior);
  const second = await review();
  const pinned = openSync(media, 'r');
  try {
    const original = core.documentIdentity(pinned);
    writeFileSync(media + '.other', new Uint8Array(replacement));
    renameSync(media + '.other', media);
    assert.equal(core.documentIdentity(pinned), original);
    assert.equal(digest(readFileSync(pinned)), digest(read()));
  } finally { closeSync(pinned); }
  await assert.rejects(docs.confirm(second, keys, current, identity, save), /changed preference review/);
  await docs.confirm(await review(), keys, current, identity, save);
  assert.deepEqual(JSON.parse(readFileSync(local, 'utf8')), { ...prior, mode: 'global' });
  assert.equal(digest(read()), digest(replacement));
  rmSync(media);
  new Uint8Array(password).fill(0);
  const undo = docs.undo(state(), preview, hash);
  assert.equal(undo.preview.routing, 'rule');
  await docs.confirm(undo, keys, current, identity, save);
  assert.deepEqual(JSON.parse(readFileSync(local, 'utf8')), prior);
  assert.equal(docs.canUndo(), false);
});

test('CN39-HARMONYOS cloud N-API: WebDAV and S3 reject plaintext endpoints and bounded invalid buffers', () => {
  for (const provider of ['webdav', 's3']) {
    const storage = { action: 'push', provider, endpoint: 'http://127.0.0.1', region: 'test-1', bucket: 'objects',
      key: 'selected.cns', path_style: true, username: 'example', secret: 'service-only', password: 'vault-only' };
    const request = bytes(JSON.stringify({ storage, selection: ['ipv6'], local: '{"ipv6":false}', context: digest(bytes('{}')) }));
    assert.deepEqual(JSON.parse(core.syncPreferences(request)), { error: 'invalid sync endpoint or option' });
    assert.throws(() => core.syncPreferences(request, request), /Invalid preference request/);
  }
  for (const input of [new ArrayBuffer(0), new ArrayBuffer(65537), 'not bytes']) {
    assert.throws(() => core.syncPreferences(input), /Invalid preference request/);
  }
  assert.throws(() => core.syncPreferences(bytes('{}')), /Native result unavailable/);
});

test('CN39 N-API: reject closed, non-file and non-integral document handles', () => {
  const fd = openSync(tmpdir(), 'r');
  try {
    for (const value of [fd, fd + 0.5, fd + 2 ** 32, -1, NaN, String(fd)]) {
      assert.throws(() => core.documentIdentity(value), /Invalid document handle/);
    }
  } finally { closeSync(fd); }
  assert.throws(() => core.documentIdentity(fd), /Invalid document handle/);
});

test('CN39 N-API: invalid selection, absent values, byte limits and invalid UTF-8 fail closed', () => {
  const input = bytes('{"mode":"rule","mixed-port":7890}');
  const selection = bytes('["mode"]');
  for (const invalid of [[], ['mode', 'mode'], ['ipv6'], ['mode', 'mixed-port'], [false], 'mode']) {
    assert.throws(() => core.preferencesBackup(false, input, bytes(JSON.stringify(invalid)), key), /Preferences unavailable/);
  }
  for (const bad of [new ArrayBuffer(0), new ArrayBuffer(1025), Uint8Array.of(0xed, 0xa0, 0x80).buffer]) {
    assert.throws(() => core.preferencesBackup(false, input, selection, bad), /Invalid preference input/);
  }
  assert.throws(() => core.preferencesBackup(false, input, new ArrayBuffer(513), key), /Invalid preference input/);
  assert.throws(() => core.preferencesBackup(false, new ArrayBuffer(65537), selection, key), /Invalid preference input/);
  assert.throws(() => core.preferencesBackup(true, new ArrayBuffer(65621), selection, key), /Invalid preference input/);
  assert.throws(() => core.preferencesBackup(false, input, selection, selection), /Invalid preference input/);
});
