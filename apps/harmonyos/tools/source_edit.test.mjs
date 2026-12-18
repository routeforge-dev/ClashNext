import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SourceEdit, ProfileSession, EDIT_LIMIT, verifiedLaunch, Selections, selectionScope,
  checkedSelection, SELECTION_LIMIT, unpackImport } from '../entry/src/main/ets/SourceEdit.ts';
import { checkedRouting, DnsSettings, DNS_LIMIT } from '../entry/src/main/ets/DnsSettings.ts';
import { queryDns } from '../entry/src/main/ets/DnsQuery.ts';

const bytes = text => new TextEncoder().encode(text).buffer;
const base = bytes('mode: rule');
const next = bytes('mode: global');
const compare = () => JSON.stringify({ schema_version: 2, origin: 'offline_profile', status: 'ok',
  old_mode: 'rule', new_mode: 'global', rules: { old_count: 2, new_count: 3 } });
const unexpected = () => assert.fail('unexpected cache access');

const digest = data => createHash('sha256').update(new Uint8Array(data)).digest('hex');
const offline = () => true;
const saved = data => JSON.stringify({ status: 'saved', revision: digest(data) });

test('live DNS preserves both families, multiple answers, zero TTL and an existing mapping', async () => {
  const input = { name: 'example.test', type: 'A' };
  const report = { type: 'A', source: 'nameserver_policy', status: 'ok', addresses: ['192.0.2.1', '192.0.2.2'],
    ttl: 0, fake_ip: '198.18.0.2', elapsed_ms: 17 };
  const answer = await queryDns(input, async (name, kind) => {
    assert.equal(name, input.name);
    assert.equal(kind, 1);
    return JSON.stringify(report);
  });
  assert.equal(answer, 'A / 域名策略 / 17 ms\n192.0.2.1\n192.0.2.2\nTTL / 0 秒\nFake-IP / 198.18.0.2');
  const aaaa = { ...input, type: 'AAAA' };
  const ipv6 = { ...report, type: 'AAAA', source: 'local', addresses: ['2001:db8::3'], ttl: null, fake_ip: null };
  assert.match(await queryDns(aaaa, async (_, kind) => {
    assert.equal(kind, 28);
    return JSON.stringify(ipv6);
  }), /2001:db8::3\nTTL \/ 未提供\nFake-IP \/ 暂无映射/);
  assert.match(await queryDns(aaaa, async () => JSON.stringify({ ...ipv6, status: 'no_records', addresses: [] })),
    /没有 AAAA 记录/);
  assert.match(await queryDns(aaaa, async () => JSON.stringify({ ...ipv6, status: 'blocked', source: 'aaaa_disabled',
    addresses: [] })), /已关闭 AAAA 解析/);
  for (const bad of [report, { ...ipv6, status: 'no_records' }, { ...ipv6, addresses: [] },
    { ...ipv6, ttl: -1 }, { ...ipv6, elapsed_ms: null }, { ...ipv6, source: 'system' }]) {
    await assert.rejects(queryDns(aaaa, async () => JSON.stringify(bad)));
  }
});

test('Fake-IP reverse uses only the live pool; a missing entry is not a lookup error', async () => {
  const input = { name: '198.18.0.2', type: 'reverse' };
  const hit = { status: 'ok', source: 'fake_ip_pool', domain: 'example.test' };
  assert.match(await queryDns(input, async (ip, kind) => {
    assert.equal(ip, input.name);
    assert.equal(kind, 12);
    return JSON.stringify(hit);
  }), /example\.test/);
  assert.match(await queryDns(input, async () => JSON.stringify({ ...hit, domain: null })), /没有此 Fake-IP/);
  for (const bad of [{ ...hit, source: 'upstream' }, { ...hit, domain: undefined }, { ...hit, domain: '' }]) {
    await assert.rejects(queryDns(input, async () => JSON.stringify(bad)), /invalid Fake-IP reply/);
  }
});

test('DNS rejects malformed commands without a lookup and keeps failures distinct', async () => {
  const input = { name: 'example.test', type: 'A' };
  for (const invalid of [{ ...input, type: 'PTR' }, { ...input, name: '' }, { ...input, name: 'a\0b' },
    { ...input, name: 'a'.repeat(256) }, { ...input, upstream: '192.0.2.2' }]) {
    await assert.rejects(queryDns(invalid, unexpected), /invalid DNS request/);
  }
  for (const [status, message] of [['invalid_query', /有效的域名/], ['dns_unavailable', /不可用/],
    ['timeout', /超时/], ['resolution_failed', /解析失败/]]) {
    assert.match(await queryDns(input, async () => JSON.stringify({ status })), message);
  }
  await assert.rejects(queryDns(input, async () => { throw Error('closed session'); }), /closed session/);
});

test('VPN startup consumes exactly the reviewed bytes and fails closed on stale input', () => {
  const expected = digest(base);
  const snapshot = base.slice(0);
  assert.equal(verifiedLaunch(snapshot, expected, digest), snapshot);
  assert.throws(() => verifiedLaunch(next, expected, digest), /stale launch/);
  for (const invalid of ['', 'x', '0'.repeat(63), 'f'.repeat(65)]) {
    assert.throws(() => verifiedLaunch(base, invalid, unexpected), /stale launch/);
  }
});

const sourceHash = text => digest(bytes(text));
const sourceA = selectionScope('document', 'file://picker/a', sourceHash);
const sourceB = selectionScope('document', 'file://picker/b', sourceHash);
const decodePins = data => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
const selections = (scope, data = bytes('{}')) => new Selections(scope, data, decodePins);

test('document identity survives edited bytes and restart; copies and equal documents do not share selections', t => {
  const dir = mkdtempSync(join(tmpdir(), 'clashnext-selection-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const copy = selectionScope('copy', 'a', sourceHash);
  const managed = selectionScope('copy', '', sourceHash);
  const legacy = unpackImport(base, sourceHash, decodePins);
  assert.equal(new Set([sourceA, sourceB, copy, managed, legacy.scope]).size, 5);
  assert.equal(legacy.data, base);
  assert.throws(() => selectionScope('copy', '../escape', sourceHash));
  assert.throws(() => selections('../elsewhere'));
  assert.throws(() => unpackImport(bytes('\0short'), sourceHash, decodePins));
  const path = scope => join(dir, scope + '.json');
  const read = scope => {
    const data = readFileSync(path(scope));
    return selections(scope, data.buffer.slice(data.byteOffset, data.byteOffset + data.length));
  };
  const commit = (original, data) => {
    const target = path(original.scope);
    return original.save(selections(original.scope, data), offline, () => read(original.scope), candidate => {
      writeFileSync(target + '.tmp', new Uint8Array(candidate), { mode: 0o600 });
      renameSync(target + '.tmp', target);
    });
  };
  for (const scope of [sourceA, sourceB, copy]) writeFileSync(path(scope), '{}');
  const a = read(sourceA);
  const pinned = commit(a, a.pin('出口', '香港', bytes));
  commit(pinned, pinned.pin('media', 'Japan', bytes));
  const b = read(sourceB);
  commit(b, b.pin('出口', 'Tokyo', bytes));
  for (const profile of [base, next]) {
    const cached = Buffer.concat([Buffer.from('\0' + sourceA), Buffer.from(profile)]);
    const reopened = unpackImport(Uint8Array.from(cached).buffer, sourceHash, decodePins);
    assert.deepEqual(reopened.data, profile);
    assert.equal(reopened.scope, selectionScope('document', 'file://picker/a', sourceHash));
    assert.deepEqual(JSON.parse(decodePins(read(reopened.scope).launch())), { 出口: '香港', media: 'Japan' });
  }
  assert.deepEqual(JSON.parse(decodePins(read(copy).launch())), {});
  assert.throws(() => commit(pinned, bytes('{}')), /stale/);
  assert.equal(read(sourceA).member('media'), 'Japan');
  commit(read(sourceA), bytes('{}'));
  assert.equal(read(sourceB).member('出口'), 'Tokyo');
  assert.equal(decodePins(read(sourceA).launch()), '{}');
});

test('launch rejects changed selection bytes, missing members, automatic groups and unexpected DIRECT', () => {
  const saved = selections(sourceA, bytes('{"route":"node"}'));
  const expected = digest(saved.launch());
  assert.throws(() => verifiedLaunch(bytes('{}'), expected, digest), /stale launch/);
  const group = { name: 'route', kind: 'select', now: 'node', all: ['DIRECT', 'node'] };
  saved.verify({ route: group });
  for (const changed of [undefined, { ...group, kind: 'fallback' }, { ...group, now: 'DIRECT' },
    { ...group, name: 'other' }, { ...group, all: ['DIRECT'] }]) {
    assert.throws(() => saved.verify({ route: changed }), /not applied/);
  }
  const switched = { ...group, now: 'DIRECT' };
  checkedSelection(switched, 'route', 'DIRECT');
  assert.equal(saved.member('route'), 'node');
  assert.throws(() => checkedSelection(group, 'route', 'DIRECT'), /not applied/);
});

test('broken records cannot launch or merge but can be explicitly reset at the reviewed revision', () => {
  const clean = selections(sourceA);
  const exact = '中'.repeat(Math.floor((SELECTION_LIMIT - 8) / 3));
  assert.equal(clean.pin('a', exact + 'xx', bytes).byteLength, SELECTION_LIMIT);
  assert.throws(() => clean.pin('a', exact + '中', bytes), /large/);
  for (const invalid of ['', 'null', '[]', '{"a":"old","a":"DIRECT"}', '{"a":null}', '{"a":42}',
    '{"a":""}', '{"":"x"}', '{"a":"https://secret.test"}', '{"a":"token=secret"}',
    '{"a":"' + exact + '中"}']) {
    const damaged = selections(sourceA, bytes(invalid));
    assert.throws(() => damaged.launch(), /invalid/);
    assert.throws(() => damaged.pin('other', 'new', bytes), /invalid/);
    let disk = damaged;
    damaged.save(clean, offline, () => disk, value => { disk = selections(sourceA, value); });
    assert.equal(decodePins(disk.launch()), '{}');
  }
  assert.throws(() => selections(sourceA, Uint8Array.of(255).buffer).launch(), /invalid/);
});

test('selection confirmation rejects session changes, stale writes, and a mismatching readback', () => {
  const first = selections(sourceA);
  const pin = selections(sourceA, first.pin('route', 'node', bytes));
  assert.throws(() => first.save(pin, () => false, unexpected, unexpected), /stale/);
  assert.throws(() => first.save(selections(sourceB), offline, unexpected, unexpected), /stale/);
  assert.throws(() => first.save(pin, offline, () => selections(sourceB), unexpected), /stale/);
  let disk = first;
  assert.throws(() => first.save(pin, offline, () => disk, () => {
    disk = selections(sourceA, bytes('{"route":"other"}'));
  }), /readback/);
  assert.equal(disk.member('route'), 'other');
  assert.throws(() => first.save(pin, offline, () => disk, unexpected), /stale/);
});

test('cancel and create leave an external session without overwrite authority', () => {
  const imported = new ProfileSession(base, false);
  assert.equal(imported.save(base, false, unexpected, unexpected), imported);
  assert.throws(() => imported.save(base, true, () => false, unexpected), /invalid save/);
  assert.equal(imported.save(base, true, offline, (data, expected) => {
    assert.equal(expected, '');
    assert.equal(data, base);
    return saved(data);
  }), imported);
  assert.equal(imported.managed(), false);
  for (const session of [imported, new ProfileSession(next, false)]) {
    assert.throws(() => session.save(session.data, true, offline, (_, expected) => {
      assert.equal(expected, '');
      return '{"status":"conflict"}';
    }), /save failed/);
    assert.equal(session.managed(), false);
  }
});

test('reopen binds exact bytes; conflicts preserve the reviewed edit and successful edits advance expected', () => {
  assert.throws(() => ProfileSession.reopen(base, digest, () => next, offline), /stale copy/);
  assert.throws(() => ProfileSession.reopen(base, digest, () => base, () => false), /stale copy/);
  assert.throws(() => ProfileSession.reopen(base, () => 'F'.repeat(64), unexpected, offline), /stale copy/);
  const opened = ProfileSession.reopen(base, digest, () => base.slice(0), offline);
  assert.equal(opened.managed(), true);
  assert.throws(() => opened.save(base.slice(0), true, offline, unexpected), /invalid save/);
  const edit = new SourceEdit(opened.data, false);
  edit.preview(next, compare);
  let current = opened;
  const confirm = write => edit.resolve(true, true, current.data, () => base, data => {
    current = current.save(data, true, offline, write);
  });
  for (const status of ['conflict', 'busy', 'invalid', 'io', 'saved']) {
    assert.throws(() => confirm((data, expected) => {
      assert.equal(expected, digest(base));
      assert.equal(data, next);
      return JSON.stringify({ status, revision: 'bad' });
    }), /save failed/);
    assert.equal(current, opened);
  }
  confirm(saved);
  assert.equal(current.data, next);
  current.save(base, true, offline, (data, expected) => {
    assert.equal(expected, digest(next));
    return saved(data);
  });
});

test('sample sessions and their edited descendants cannot create managed copies', () => {
  const sample = new ProfileSession(base, true);
  assert.throws(() => sample.save(base, true, offline, unexpected), /invalid save/);
  const edit = new SourceEdit(sample.data, sample.sample);
  edit.preview(next, compare);
  edit.resolve(true, true, base, unexpected, (data, cache) => {
    const derived = new ProfileSession(data, !cache);
    assert.throws(() => derived.save(data, true, offline, unexpected), /invalid save/);
  });
});

const decode = data => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);

const servers = 'https://1.1.1.1/dns-query\n9.9.9.9';
const runtimeReply = { status: 'ok', format: 0, profile: '# 运行配置\ndns: { ipv6: false }',
  effective: { mode: 'rule', 'dns.ipv6': false } };
const advancedCases = [
  ['hosts', 'test.invalid = 127.0.0.1\nother.invalid = ::1', { 'test.invalid': '127.0.0.1', 'other.invalid': '::1' }],
  ['dns.direct-nameserver', servers, servers.split('\n')],
  ['dns.default-nameserver', '1.1.1.1', ['1.1.1.1']],
  ['dns.nameserver-policy', '+.example.org = 9.9.9.9', { '+.example.org': '9.9.9.9' }],
  ['dns.fake-ip-range', '198.18.0.1/16', '198.18.0.1/16'],
  ['dns.fake-ip-range6', 'fd00::/64', 'fd00::/64'],
  ['dns.fake-ip-filter', '*.lan\nlocalhost', ['*.lan', 'localhost']],
  ['dns.listen', '[::1]:1053', '[::1]:1053'],
  ['dns.x-clashnext-exclude-simple-hostnames', 'false', false],
  ['dns.enable', 'false', false],
  ['dns.enhanced-mode', 'redir-host', 'redir-host']
];
const inheritedDns = Object.fromEntries(advancedCases.map(([key]) => [key, { source: 'inherited' }]));
const report = {
  status: 'ok', applied: false, revision: digest(base),
  settings: { ...inheritedDns, mode: { source: 'inherited', value: 'rule' }, 'dns.ipv6': { source: 'local', value: false } }
};
const preview = settings => settings.preview(base, bytes, () => JSON.stringify(report));

test('local DNS retains false, omits inherited keys and clears upstreams independently', () => {
  for (const [mode, expected] of [['follow', {}], ['on', { 'dns.ipv6': true }], ['off', { 'dns.ipv6': false }]]) {
    const settings = new DnsSettings(mode, servers);
    assert.deepEqual(JSON.parse(settings.json()), { ...expected, 'dns.nameserver': servers.split('\n') });
    assert.deepEqual(DnsSettings.parse(settings.json()), settings);
    assert.deepEqual(JSON.parse(new DnsSettings(mode, '').json()), expected);
  }
  for (const bad of ['{', '[]', 'null', '{"dns.ipv6":"false"}', '{"dns.ipv6":true,"dns.ipv6":false}',
    '{"dns.nameserver":[]}', '{"dns.nameserver":[42]}', '{"dns.nameserver":[""]}', '{"unknown":1}',
    '{"mode":"rule","mode":"global"}', '{"mode":"follow"}', '{"mode":false}', '{"mode":null}', '{"mode":"auto"}']) {
    assert.throws(() => DnsSettings.parse(bad));
  }
});

test('advanced edits persist only the selected key; inheritance restores the prior sparse map', () => {
  const prior = { ipv6: false, 'dns.ipv6': false, 'dns.nameserver': servers.split('\n'), 'log-level': 'warning' };
  const original = DnsSettings.parse(JSON.stringify(prior));
  for (const [key, draft, value] of advancedCases) {
    let stored = original.json();
    const read = () => DnsSettings.parse(stored);
    const replace = text => { stored = text; };
    const candidate = original.withAdvanced(key, draft);
    const local = { source: 'local' };
    if (typeof value === 'boolean' || key === 'dns.enhanced-mode') local.value = value;
    const validate = settings => settings.preview(base, bytes, (profile, options) => {
      assert.equal(profile, base);
      assert.deepEqual(JSON.parse(decode(options)), { ...prior, [key]: value });
      return JSON.stringify({ ...report, settings: { ...report.settings, [key]: local } });
    });
    assert.throws(() => original.save(candidate, preview, offline, read, unexpected), /invalid DNS/);
    original.save(candidate, validate, offline, read, replace);
    const saved = read();
    assert.equal(saved.advancedDraft(key), draft);
    assert.deepEqual(JSON.parse(stored), { ...prior, [key]: value });
    const clear = saved.withAdvanced(key);
    assert.throws(() => saved.save(clear, preview, offline, () => original, unexpected), /stale/);
    saved.save(clear, preview, offline, read, replace);
    assert.equal(read().advancedDraft(key), undefined);
    assert.deepEqual(JSON.parse(stored), prior);
  }
});

test('advanced DNS rejects malformed drafts, duplicate domains and non-loopback listeners', () => {
  const settings = new DnsSettings();
  for (const key of ['hosts', 'dns.nameserver-policy']) {
    for (const text of ['example.org', '=127.0.0.1', 'test=', 'test=a\ntest=b', '__proto__=x']) {
      assert.throws(() => settings.withAdvanced(key, text));
    }
    assert.throws(() => DnsSettings.parse(`{"${key}":{"test":"a","test":"b"}}`));
    assert.throws(() => DnsSettings.parse(`{"${key}":{"test":["a"]}}`));
  }
  for (const [key, text] of [['dns.enable', 'off'], ['dns.enhanced-mode', 'auto'], ['dns.listen', '0.0.0.0:53'],
    ['dns.listen', '[::]:53'], ['dns.listen', '127.0.0.1:0'], ['dns.listen', '127.0.0.1:65536'],
    ['dns.fake-ip-range', 'fd00::/64'], ['dns.fake-ip-range6', 'fd00::/129'], ['dns.direct-nameserver', 'a\n\nb'],
    ['dns.default-nameserver', ''], ['dns.fake-ip-filter', 'a b'], ['mode', 'rule']]) {
    assert.throws(() => settings.withAdvanced(key, text));
  }
});

test('disabled DNS still submits both domain spellings for shared validation before replacing settings', () => {
  const original = DnsSettings.parse('{"dns.enable":false}');
  const candidate = original.withAdvanced('hosts', 'Test=a\ntest.=b');
  const validate = settings => settings.preview(base, bytes, (profile, options) => {
    assert.deepEqual(JSON.parse(decode(options)), { 'dns.enable': false, hosts: { Test: 'a', 'test.': 'b' } });
    return '{"status":"invalid"}';
  });
  assert.throws(() => original.save(candidate, validate, offline, () => original, unexpected), /invalid settings report/);
});

test('private resolver addresses are not prefilled and survive unrelated edits and runtime composition', () => {
  const secret = 'https://user:password@example.org/private?token=test';
  const prior = { 'dns.nameserver': [secret], 'dns.direct-nameserver': [secret],
    'dns.nameserver-policy': { 'test.invalid': secret } };
  const saved = DnsSettings.parse(JSON.stringify(prior));
  assert.equal(saved.upstreamDraft(), '');
  assert.equal(saved.advancedDraft('dns.direct-nameserver'), '');
  assert.equal(saved.advancedDraft('dns.nameserver-policy'), '');
  saved.withAdvanced('dns.listen', '127.0.0.1:1053').compose(base, bytes, (profile, options) => {
    assert.equal(profile, base);
    assert.deepEqual(JSON.parse(decode(options)), { ...prior, 'dns.listen': '127.0.0.1:1053' });
    return JSON.stringify(runtimeReply);
  });
});

test('changing DNS leaves outbound, routing mode and unrelated lists intact', () => {
  const original = { mode: 'rule', ipv6: false, 'dns.ipv6': true, 'dns.fake-ip-filter': ['lan.test'] };
  const settings = DnsSettings.parse(JSON.stringify(original));
  const edited = settings.edit('off', '');
  assert.deepEqual(JSON.parse(edited.json()), { ...original, 'dns.ipv6': false });
  assert.deepEqual(JSON.parse(edited.edit('follow', '', 'follow').json()),
    { mode: 'rule', 'dns.fake-ip-filter': ['lan.test'] });
});

test('routing pin survives restart and source switch; inheritance removes only mode', t => {
  const dir = mkdtempSync(join(tmpdir(), 'clashnext-mode-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'dns-settings.json');
  const source = join(dir, 'profile.yaml');
  writeFileSync(source, new Uint8Array(base));
  const prior = { ipv6: false, 'dns.ipv6': false, 'dns.nameserver': servers.split('\n'), 'mixed-port': 7891,
    'dns.fake-ip-filter': ['lan.test'], hosts: { 'test.invalid': '127.0.0.1' } };
  writeFileSync(path, JSON.stringify(prior));
  const read = () => DnsSettings.parse(readFileSync(path, 'utf8'));
  const replace = text => {
    writeFileSync(path + '.tmp', text);
    renameSync(path + '.tmp', path);
  };
  const original = read();
  const pin = original.withRouting('rule');
  const entries = { ...report.settings, hosts: { source: 'local' }, 'dns.fake-ip-filter': { source: 'local' } };
  const unpinned = settings => settings.preview(base, bytes, () => JSON.stringify({ ...report, settings: entries }));
  const pinned = settings => settings.preview(base, bytes, () => JSON.stringify({ ...report,
    revision: digest(bytes('pinned')), settings: { ...entries, mode: { source: 'local', value: 'rule' } } }));
  const reviewed = pinned(pin);
  assert.equal(reviewed.routing, unpinned(original).routing);
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), prior);
  original.save(pin, pinned, offline, read, replace, reviewed);
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), { ...prior, mode: 'rule' });
  assert.deepEqual(readFileSync(source), Buffer.from(base));
  const reopened = read();
  assert.equal(reopened.routing, 'rule');
  assert.equal(reopened.compose(next, bytes, (profile, settings) => {
    assert.equal(profile, next);
    assert.deepEqual(JSON.parse(decode(settings)), { ...prior, mode: 'rule' });
    return JSON.stringify(runtimeReply);
  }).routing, 'rule');
  const inherited = settings => settings.preview(next, bytes, () => JSON.stringify({ ...report,
    revision: digest(next), settings: { ...entries, mode: { source: 'inherited', value: 'global' } } }));
  const clear = reopened.withRouting('follow');
  assert.equal(reopened.save(clear, inherited, offline, read, replace, inherited(clear)).routing, 'global');
  assert.equal(read().routing, 'follow');
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), prior);
  assert.deepEqual(next, bytes('mode: global'));
  assert.equal(DnsSettings.parse('{"mode":"direct"}').withRouting('follow').json(), '{}');
});

test('reviewed mode rejects changed source, concurrent changes, VPN races and unconfirmed writes', () => {
  const original = DnsSettings.parse('{"mode":"direct","dns.ipv6":false}');
  const inherited = original.withRouting('follow');
  const reviewed = preview(inherited);
  const changed = value => value.preview(next, bytes, () => JSON.stringify({ ...report, revision: digest(next) }));
  assert.throws(() => original.save(inherited, changed, offline, () => original, unexpected, reviewed), /stale/);
  for (const current of [original.withRouting('global'), original.edit('on', ''), new DnsSettings()]) {
    assert.throws(() => original.save(inherited, preview, offline, () => current, unexpected, reviewed), /stale/);
  }
  let checks = 0;
  assert.throws(() => original.save(inherited, preview, () => ++checks === 1, () => original, unexpected, reviewed), /stale/);
  let writes = 0;
  assert.throws(() => original.save(inherited, preview, offline, () => original, () => writes++, reviewed), /readback/);
  assert.equal(writes, 1);
  assert.equal(original.routing, 'direct');
});

test('mode preview requires provenance and revision, and launch requires exact live readback', () => {
  const original = new DnsSettings('off');
  const candidate = original.withRouting('global');
  let writes = 0;
  for (const entry of [{ source: 'inherited', value: 'global' }, { source: 'local', value: 'direct' },
    { source: 'local', value: 'auto' }, { source: 'local' }, undefined]) {
    const invalid = { ...report, settings: { ...report.settings, mode: entry } };
    assert.throws(() => original.save(candidate, value => value.preview(base, bytes, () => JSON.stringify(invalid)),
      offline, () => original, () => writes++));
  }
  assert.equal(writes, 0);
  for (const change of [{ applied: true }, { revision: 'bad' }, { status: 'invalid' }]) {
    assert.throws(() => original.preview(base, bytes, () => JSON.stringify({ ...report, ...change })), /invalid/);
  }
  for (const mode of [undefined, null, false, 'auto', 'follow', 'direct']) {
    assert.throws(() => checkedRouting(mode, 'global'), /routing/);
    assert.throws(() => candidate.compose(base, bytes, () => JSON.stringify({ ...runtimeReply,
      effective: { ...runtimeReply.effective, mode } })), /routing/);
  }
  assert.equal(checkedRouting('global', 'global'), 'global');
});

test('runtime digest binds the composed UTF-8 output without changing the managed source or save identity', () => {
  const session = ProfileSession.reopen(base, digest, () => base, offline);
  const settings = new DnsSettings('off', servers);
  const result = settings.compose(session.data, bytes, (source, options) => {
    assert.equal(source, base);
    assert.equal(decode(options), settings.json());
    return JSON.stringify(runtimeReply);
  });
  assert.equal(result.ipv6, false);
  assert.equal(decode(result.bytes), runtimeReply.profile);
  assert.equal(verifiedLaunch(result.bytes, digest(result.bytes), digest), result.bytes);
  assert.throws(() => verifiedLaunch(result.bytes, digest(base), digest), /stale launch/);
  assert.throws(() => verifiedLaunch(base, digest(result.bytes), digest), /stale launch/);
  assert.equal(session.data, base);
  session.save(next, true, offline, (data, revision) => {
    assert.equal(revision, digest(base));
    return saved(data);
  });
});

test('runtime rejects malformed native results and oversized or invalid upstreams', () => {
  const candidate = new DnsSettings('off', servers);
  for (const reply of ['{', null, 'null', ...[{ status: 'invalid' }, { format: 1 }, { profile: ' ' },
    { effective: {} }, { effective: { 'dns.ipv6': true } }].map(change => JSON.stringify({ ...runtimeReply, ...change }))]) {
    assert.throws(() => candidate.compose(base, bytes, () => reply));
  }
  for (const bad of ['a b', '1.1.1.1\n\n9.9.9.9', '界'.repeat(DNS_LIMIT / 2)]) {
    assert.throws(() => new DnsSettings('follow', bad).compose(base, bytes, unexpected), /DNS/);
  }
});

test('only an offline validated edit replaces the current preferences, once', () => {
  const original = new DnsSettings('off', servers);
  const candidate = new DnsSettings('off');
  const writes = [];
  const replace = text => writes.push(text);
  for (const bad of ['{', 'null', '{"status":"invalid"}', JSON.stringify({ ...report, settings: {} }),
    JSON.stringify({ ...report, settings: { ...report.settings, 'dns.ipv6': { source: 'local', value: true } } })]) {
    assert.throws(() => original.save(candidate, value => value.preview(base, bytes, () => bad),
      offline, () => original, replace));
  }
  let checks = 0;
  assert.throws(() => original.save(candidate, unexpected, () => false, unexpected, replace), /VPN busy/);
  assert.throws(() => original.save(candidate, preview, () => ++checks === 1, () => original, replace), /stale/);
  assert.throws(() => original.save(candidate, preview, offline, () => new DnsSettings(), replace), /stale/);
  assert.throws(() => original.save(candidate, preview, offline, () => original, () => { throw Error('io'); }), /io/);
  assert.equal(original.upstreams, servers);
  assert.deepEqual(writes, []);
  const read = () => writes.length ? DnsSettings.parse(writes.at(-1)) : original;
  assert.equal(original.save(candidate, preview, offline, read, replace).ipv6, false);
  assert.deepEqual(writes, ['{"dns.ipv6":false}']);
});

const page = (fields, total = fields.length, next = null) => JSON.stringify({ fields, total, next });
const rule = i => ({ path: `rule.${i}`, kind: 'rule' });

test('field pages are bounded, sanitized and tied to the current draft and revision', () => {
  const edit = new SourceEdit(base, false);
  const text = 'rules:\n' + '  - MATCH,DIRECT\n'.repeat(33);
  const first = page(Array.from({ length: 32 }, (_, i) => rule(i)), 33, 32);
  const last = page([{ ...rule(32), label: 'private', value: 'private' }], 33);
  const load = (offset, json) => edit.page(text, offset, bytes, decode, (draft, start) => {
    assert.deepEqual(draft, bytes(text));
    assert.equal(start, offset);
    return json;
  });
  assert.equal(load(0, first).next, 32);
  assert.deepEqual(load(32, last).fields, [{ ...rule(32), label: '第 33 条规则' }]);
  const stale = (draft, key) => assert.throws(() => edit.patch(draft, key, 'MATCH,REJECT', bytes, decode, unexpected), /stale page/);
  stale(text, 'rule.0');
  stale(text + '# changed', 'rule.32');
  edit.invalidate();
  stale(text, 'rule.32');
  assert.throws(() => edit.page(text, 0, bytes, decode, () => {
    load(32, last);
    return first;
  }), /stale page/);
  assert.throws(() => edit.patch(text, 'rule.32', 'MATCH,REJECT', bytes, decode, () => {
    edit.invalidate();
    return '{}';
  }), /stale page/);
  for (const bad of [page([rule(0)], 33, 1), page([rule(0)], 1, 1), page([rule(0), rule(0)]),
    page([rule('01')]), page([rule(262144)]), page([{ path: 'node.0.password', kind: 'server' }]),
    page([{ path: 'dns.enable', kind: 'port' }]), page([rule(0)], 0.5), '{']) {
    assert.throws(() => load(0, bad));
  }
  assert.throws(() => edit.page('\ud800', 0, bytes, decode, unexpected), /encoding/);
  assert.throws(() => edit.page(text, -1, bytes, decode, unexpected), /invalid page/);
});

test('nested values replace one UTF-8 span, preserving manual changes and rejecting invalid input', () => {
  const edit = new SourceEdit(base, true);
  for (const [path, kind, old, value, bad] of [
    ['dns.enable', 'bool', 'true', 'false', 'yes'], ['dns.ipv6', 'bool', 'false', 'true', '1'],
    ['dns.enhanced-mode', 'dns-mode', 'fake-ip', 'redir-host', 'auto'],
    ['node.0.port', 'port', '8443', '443', '65536'],
    ['node.0.server', 'server', 'long.example.invalid', 'edge.example.invalid', '\ud800'],
    ['group.0.member.0', 'member', '自动选择🌍', '香港节点', '界'.repeat(342)],
    ['rule.0', 'rule', 'DOMAIN-SUFFIX,example.invalid,REJECT', 'MATCH,DIRECT', 'MATCH,DIRECT\nsecret: x']
  ]) {
    const prefix = '\uFEFF# 手改 🌍\r\n  - "';
    const suffix = '" # keep\r\n';
    const text = prefix + old + suffix;
    const start = bytes(prefix).byteLength;
    edit.page(text, 0, bytes, decode, () => page([{ path, kind }]));
    assert.throws(() => edit.patch(text, path, bad, bytes, decode, unexpected), /invalid/);
    assert.throws(() => edit.patch(text, path, value, bytes, decode, () => JSON.stringify({
      start: 1, end: start + bytes(old).byteLength, replacement: value })));
    const result = edit.patch(text, path, value, bytes, decode, (draft, key, scalar) => {
      assert.deepEqual(draft, bytes(text));
      assert.equal(decode(key), path);
      assert.equal(decode(scalar), value);
      return JSON.stringify({ start, end: start + bytes(old).byteLength, replacement: value });
    });
    assert.equal(result, prefix + value + suffix);
    assert.throws(() => edit.patch(text, path, value, bytes, decode, unexpected), /stale page/);
  }
});

test('draft invalidation during comparison or final cache check prevents publication', () => {
  const edit = new SourceEdit(base, false);
  assert.throws(() => edit.preview(next, () => {
    edit.invalidate();
    return compare();
  }), /stale edit/);
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
  edit.preview(next, compare);
  assert.throws(() => edit.resolve(true, true, base, () => {
    edit.invalidate();
    return base;
  }, unexpected), /stale edit/);
});

test('field edits patch the latest UTF-8 snapshot only, invalidating any preview', () => {
  const edit = new SourceEdit(base, true);
  let text = '\uFEFF# 手改 🌍\r\nmode: "rule" # keep\r\nmixed-port: 7890\r\nallow-lan: false\r\nipv6: false\r\nlog-level: info\r\ndns:\r\n  ipv6: false';
  for (const [key, old, value] of [['mode', 'rule', 'global'], ['mixed-port', '7890', '65535'],
    ['allow-lan', 'false', 'true'], ['ipv6', 'false', 'true'], ['log-level', 'info', 'warning']]) {
    edit.preview(bytes(text), compare);
    const index = text.indexOf(old, text.indexOf(`${key}:`));
    const start = bytes(text.slice(0, index)).byteLength;
    const updated = edit.patch(text, key, value, bytes, decode, (draft, field, scalar) => {
      assert.deepEqual(draft, bytes(text));
      assert.equal(decode(field), key);
      assert.equal(decode(scalar), value);
      return JSON.stringify({ start, end: start + old.length, replacement: value });
    });
    assert.equal(updated, text.slice(0, index) + value + text.slice(index + old.length));
    assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
    text = updated;
  }
  edit.preview(bytes(text), compare);
  edit.resolve(true, true, base, unexpected, (data, save) => {
    assert.equal(save, false);
    assert.deepEqual(data, bytes(text));
  });
});

test('malformed patches, invalid encoding and overflow leave no publishable draft', () => {
  const edit = new SourceEdit(base, false);
  const patch = (text, result) => edit.patch(text, 'mode', 'global', bytes, decode, () => result);
  for (const [start, end, replacement = 'global'] of [[-1, 10], [6.5, 10], ['6', 10], [6, 6],
    [10, 6], [6, 11], [6, 10, 'direct'], [1, 4]]) {
    edit.preview(next, compare);
    assert.throws(() => patch('mode: rule', JSON.stringify({ start, end, replacement })));
    assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
  }
  assert.throws(() => patch('mode: rule', '{'));
  assert.throws(() => patch('界', '{"start":1,"end":3,"replacement":"global"}'));
  assert.throws(() => patch('\ud800', '{}'), /encoding/);
  assert.throws(() => patch('mode: rule'.padEnd(EDIT_LIMIT), '{"start":6,"end":10,"replacement":"global"}'), /size/);
  for (const value of ['0', '01', '+1', '65536', '1.5']) {
    assert.throws(() => edit.patch('mixed-port: 1', 'mixed-port', value, bytes, decode, unexpected), /invalid field/);
  }
  edit.preview(next, compare);
  edit.invalidate();
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
});

test('review shows only known scalar changes and rejects unsafe values', () => {
  const edit = new SourceEdit(base, false);
  const review = changes => edit.preview(next, () => JSON.stringify({ ...JSON.parse(compare()), setting_changes: changes }));
  assert.equal(review({ 'dns.ipv6': ['false', 'true'], 'dns.enhanced-mode': ['fake-ip', 'redir-host'] }),
    '模式 rule → global · 规则 2 → 3\ndns.ipv6  false → true\ndns.enhanced-mode  fake-ip → redir-host');
  assert.throws(() => review({ 'dns.enhanced-mode': ['fake-ip', 'unexpected'] }));
  assert.equal(review({ 'log-level': ['info', 'warning'], ipv6: ['false', 'true'], secret: ['a', 'b'],
    'mixed-port': ['7890', '8080'], 'allow-lan': ['false', 'true'] }),
    '模式 rule → global · 规则 2 → 3\nmixed-port  7890 → 8080\nallow-lan  false → true\nipv6  false → true\nlog-level  info → warning');
  for (const changes of [{ ipv6: ['false'] }, { 'log-level': ['info', 'secret'] }, { 'mixed-port': [1, 2] }]) {
    assert.throws(() => review(changes), /invalid diff/);
    assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
  }
});

test('invalid or unchanged drafts never create an applicable replacement', () => {
  const edit = new SourceEdit(base, false);
  assert.throws(() => new SourceEdit(new ArrayBuffer(EDIT_LIMIT + 1), false), /size/);
  for (const data of [base.slice(0), bytes(''), bytes('界'.repeat(100000))]) {
    assert.throws(() => edit.preview(data, unexpected), /invalid draft/);
  }
  edit.preview(next, compare);
  assert.throws(() => edit.preview(next, () => compare().replace('offline_profile', 'other')), /invalid diff/);
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
});

test('discard never reads or publishes, even after reconnect', () => {
  const edit = new SourceEdit(base, false);
  assert.equal(edit.preview(next, compare), '模式 rule → global · 规则 2 → 3');
  edit.resolve(false, false, base, unexpected, unexpected);
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
});

test('confirmation rechecks session and cache; failed publication remains retryable', () => {
  const edit = new SourceEdit(base, false);
  edit.preview(next, compare);
  assert.throws(() => edit.resolve(true, false, base, unexpected, unexpected), /stale edit/);
  assert.throws(() => edit.resolve(true, true, next, unexpected, unexpected), /stale edit/);
  assert.throws(() => edit.resolve(true, true, base, () => next, unexpected), /stale edit/);
  assert.throws(() => edit.resolve(true, true, base, () => base, () => { throw Error('disk'); }), /disk/);
  const writes = [];
  edit.resolve(true, true, base, () => base.slice(0), (data, save) => writes.push([data, save]));
  assert.deepEqual(writes, [[next, true]]);
  assert.deepEqual(base, bytes('mode: rule'));
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
});

test('teaching samples stay in memory', () => {
  const edit = new SourceEdit(base, true);
  edit.preview(next, compare);
  const writes = [];
  edit.resolve(true, true, base, unexpected, (data, save) => writes.push([data, save]));
  assert.deepEqual(writes, [[next, false]]);
});
