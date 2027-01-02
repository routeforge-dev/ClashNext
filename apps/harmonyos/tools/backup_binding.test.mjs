import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer as createHttpServer } from 'node:http';
import { createConnection, createServer } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { closeSync, cpSync, existsSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync,
  readdirSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import test from 'node:test';
import { BackupDocuments, PreferenceDocuments } from '../entry/src/main/ets/BackupDocuments.ts';
import { guardStatus, kernelGuard } from '../entry/src/main/ets/ConnectionState.ts';
import { DnsSettings, dnsReading, dnsSummary, sniffSummary, preferenceSelection, PreferenceState } from '../entry/src/main/ets/DnsSettings.ts';
import { NetworkReview, guardOperation } from '../entry/src/main/ets/NetworkControls.ts';
import { Measurements } from '../entry/src/main/ets/Measurements.ts';
import { ProbeConsent, probeState, START_PROBES, STOP_PROBES } from '../entry/src/main/ets/HealthProbes.ts';
import { DnsLab } from '../entry/src/main/ets/DnsLab.ts';
import { headerFile, TunCapture, verifyCaptureLease } from '../entry/src/main/ets/TunCapture.ts';
import { ProfileSession, SourceEdit } from '../entry/src/main/ets/SourceEdit.ts';
import { NODE_SOURCES, NODE_TARGETS, NodeLists, NodeOptions, recipeFilename } from '../entry/src/main/ets/NodeLists.ts';
import { documentReply, documentRequest, ReviewedDocuments } from '../entry/src/main/ets/ReviewedDocuments.ts';

// Node supplies the host N-API environment only. The registration table, C
// callbacks, Rust store library and review transaction are the application code.
const core = createRequire(import.meta.url)(process.env.CN_HOST_BINDING);
const fixture = JSON.parse(readFileSync(new URL('../../../fixtures/client-contract/backup/desktop.json', import.meta.url), 'utf8'));
const bytes = text => new TextEncoder().encode(text).buffer;
const digest = data => createHash('sha256').update(new Uint8Array(data)).digest('hex');
const key = bytes(fixture.test_password);

const nodeInput = text => ({ text, bytes: Buffer.byteLength(text) });
const nodeCall = async (request, expected) => JSON.parse(core.nodeList(bytes(request), expected));
const nodeLink = 'http://user:local-only@node.example:8080#Zulu';

function nodeFolder(t) {
  const dir = mkdtempSync(join(tmpdir(), 'node-lists-'));
  const fd = openSync(dir, 'r');
  t.after(() => { closeSync(fd); rmSync(dir, { recursive: true, force: true }); });
  return { dir, fd };
}

// Drive the same picker, format, review and approval transitions as the ArkUI page.
// Use real files and the application binding; never print paths, tokens or wire data.
const ruleTemplate = JSON.stringify({ version: 1, artifact: { kind: 'rule-set', format: 'text', behavior: 'classical',
  rules: ['DOMAIN,private.test'] } });
const fullProfile = 'proxies: [{name: Edge, type: socks5, server: private.test, port: 1080, username: reader, password: local-only}]\n' +
  'proxy-groups: [{name: Main, type: select, proxies: [Edge]}]\nrules: ["DOMAIN,private.test,Main", "MATCH,DIRECT"]\n';

test('CN77-HARMONYOS N-API: exact private source ranges for comments, insertions, CRLF and final terminators', () => {
  const caption = '# private-note\n';
  const original = caption + fullProfile;
  const compare = (left, right) => {
    const before = bytes(left);
    const after = bytes(right);
    const summary = SourceEdit.describe(core.diff(before, after), before, after);
    assert.ok(!/private|local-only|reader|Edge|Main|MATCH|DIRECT|DOMAIN|\b[a-f0-9]{64}\b/.test(summary));
    return summary;
  };
  assert.ok(compare(original, original).startsWith('原文对照：一致，共 4 行\n'));
  for (const [text, total, first, oldSpan, newSpan] of [
    [original.replace('private-note', 'private-new'), 4, 1, 1, 1],
    [caption + caption + fullProfile, 5, 2, 0, 1],
    [fullProfile, 3, 1, 1, 0],
    [original + caption, 5, 5, 0, 1],
    [original.replace('\n', '\r\n'), 4, 1, 1, 1],
    [original.slice(0, -1), 4, 4, 1, 1],
    [original.replace('private-note', 'private-new').slice(0, -1), 4, 1, 4, 4]
  ]) {
    const summary = compare(original, text);
    assert.ok(summary.startsWith(`原文对照：4 行 → ${total} 行\n首处差异：第 ${first} 行\n原范围 ${oldSpan} 行 → 新范围 ${newSpan} 行`));
    assert.ok(summary.includes('规则数：2 → 2（未变）') && !summary.includes('一致'));
  }
  assert.ok(compare(original, original.replace('MATCH,DIRECT', 'MATCH,REJECT')).includes('规则数：2 → 2（内容改变）'));
  assert.ok(compare(original, original.replace('private.test', 'private.new')).includes('节点：新增 0 / 移除 0 / 修改 1'));
});

test('CN77-HARMONYOS N-API: paste, review, undo, field change, discard and stale confirmation preserve the saved copy', t => {
  const { dir } = nodeFolder(t);
  const path = join(dir, 'profile.yaml');
  const read = () => Uint8Array.from(readFileSync(path)).buffer;
  const decode = data => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
  const initial = 'mode: rule\r\n# private-note\r\n' + fullProfile;
  const changed = initial.replace('private-note', 'private-replacement');
  const other = initial.replace('private-note', 'private-external');
  const offline = () => true;
  const forbidden = () => assert.fail('unexpected publication or read');
  const before = bytes(initial);
  assert.ok(JSON.parse(core.saveProfile(dir, before, '')).status === 'saved');
  const session = ProfileSession.reopen(before, digest, read, offline);
  const compare = (a, b) => {
    assert.ok(JSON.parse(core.inspect(b)).status === 'ok');
    return core.diff(a, b);
  };
  const edit = new SourceEdit(session.data, false);
  edit.replaceDraft(initial, changed);
  const preview = edit.preview(bytes(changed), compare);
  assert.ok(preview.includes('首处差异：第 2 行') && !/private|local-only/.test(preview));
  assert.ok(edit.undoDraft(changed, true, before, read) === initial);
  assert.throws(() => edit.resolve(true, true, before, forbidden, forbidden), /stale edit/);
  assert.throws(() => edit.undoDraft(changed, true, before, forbidden), /stale undo/);
  edit.replaceDraft(initial, changed);
  const page = edit.page(changed, 0, bytes, decode, core.fields);
  assert.ok(page.fields.some(field => field.path === 'mode'));
  const patched = edit.patch(changed, 'mode', 'global', bytes, decode, core.patch);
  edit.replaceDraft(changed, patched);
  assert.ok(edit.preview(bytes(patched), compare).includes('路由模式：规则 → 全局'));
  assert.ok(edit.undoDraft(patched, true, before, read) === changed);
  assert.ok(digest(read()) === digest(before));
  edit.preview(bytes(changed), compare);
  edit.resolve(false, false, before, forbidden, forbidden);
  assert.ok(digest(read()) === digest(before));
  const stale = new SourceEdit(session.data, false);
  stale.replaceDraft(initial, changed);
  stale.preview(bytes(changed), compare);
  const publish = data => session.save(data, true, offline, (candidate, expected) => core.saveProfile(dir, candidate, expected));
  const external = bytes(other);
  assert.ok(JSON.parse(core.saveProfile(dir, external, digest(before))).status === 'saved');
  assert.throws(() => stale.undoDraft(changed, true, before, read), /stale source/);
  assert.throws(() => stale.resolve(true, true, before, read, publish), /stale source/);
  // Even a change between the last read and publication is rejected by the native store.
  assert.throws(() => publish(bytes(changed)), /save conflict/);
  assert.ok(digest(read()) === digest(external));
  const invalid = new SourceEdit(external, false);
  invalid.replaceDraft(other, 'rules: [');
  assert.throws(() => invalid.preview(bytes('rules: ['), core.diff), /invalid diff/);
  assert.throws(() => invalid.resolve(true, true, external, forbidden, forbidden), /stale edit/);
  assert.ok(invalid.undoDraft('rules: [', true, external, read) === other);
  assert.ok(digest(read()) === digest(external));
});

function documentSession(t, artifact, text) {
  const { dir, fd } = nodeFolder(t);
  const input = join(dir, 'private-source');
  const state = { now: 1000, views: [], outputs: [], reads: 0, conflicts: 0, blocked: 0 };
  const tool = new ReviewedDocuments(artifact, () => state.now, view => state.views.push(view));
  state.view = () => state.views.at(-1);
  state.tool = tool;
  state.replace = source => writeFileSync(input, source, { mode: 0o600 });
  state.replace(text);
  state.source = async () => pathToFileURL(input).href;
  state.folder = async () => pathToFileURL(dir).href;
  state.read = async (uri, template, from, to, expected) => {
    state.reads++;
    const source = readFileSync(new URL(uri), 'utf8');
    const request = bytes(documentRequest(source, template, from, to));
    const raw = template ? core.subArtifact(request, expected) : core.profileConversion(request, expected);
    if (!expected) assert.ok(!/document|reader|private\.test|local-only/.test(raw));
    const reply = documentReply(raw, template ? source : '');
    if (reply.status === 'conflict') state.conflicts++;
    return reply;
  };
  state.write = async (folder, name, document, size, expires) => {
    if (folder !== pathToFileURL(dir).href || Buffer.byteLength(document) !== size || expires <= state.now) {
      throw new Error('invalid private publication');
    }
    core.publishNodes(fd, name, bytes(document));
    const path = join(dir, name);
    const stored = readFileSync(path, 'utf8');
    try { core.publishNodes(fd, name, bytes('rejected')); } catch { state.blocked++; }
    if ((lstatSync(path).mode & 0o077) === 0 && stored === document && readFileSync(path, 'utf8') === stored) {
      state.outputs.push({ name, stored });
    }
  };
  t.after(() => {
    tool.cancel();
    assert.ok(!/file:|private-source|private\.test|reader|local-only|ClashNext-|[a-f0-9]{64}/.test(JSON.stringify(state.views)));
    assert.equal(state.blocked, state.outputs.length);
  });
  return state;
}

test('CN73 Harmony N-API: typed artifacts, redacted review, explicit approval and exclusive private files', async t => {
  const nodes = { from: 'uri-list', to: 'clash', inputs: ['socks5://reader:local-only@private.test:1080#Edge'] };
  for (const [artifact, kind, extension, marker] of [
    [JSON.parse(ruleTemplate).artifact, '规则集（文本）', '.txt', 'DOMAIN,private.test'],
    [{ kind: 'rule-set', behavior: 'domain', format: 'json', rules: ['private.test'] }, '规则集（JSON）', '.json', 'payload'],
    [{ kind: 'module', name: 'Local', rules: ['DOMAIN,private.test,REJECT'] }, '模块', '.sgmodule', '[Rule]'],
    [{ kind: 'subscription', selector: 'Main', nodes, rules: ['DOMAIN,private.test,Main'] }, 'Clash 订阅', '.yaml', 'local-only']
  ]) {
    const source = JSON.stringify({ version: 1, artifact }, null, 2) + '\r\n';
    const s = documentSession(t, true, source);
    await s.tool.preview(s.source, s.read);
    assert.ok(s.view().summary.startsWith(kind) && /规则 1 .* 字节/.test(s.view().summary));
    await s.tool.confirm(s.read, s.write);
    assert.equal(s.reads, 1);
    await s.tool.destination(s.folder);
    assert.ok(s.view().ready && !s.outputs.length);
    await s.tool.confirm(s.read, s.write);
    assert.ok(!s.view().ready && !s.view().summary && s.view().message.includes('已新建'));
    assert.ok(s.outputs.length === 1 && s.outputs[0].name.endsWith(extension) && s.outputs[0].stored.includes(marker));
    await s.tool.confirm(s.read, s.write);
    assert.equal(s.reads, 2);
  }
});

test('CN75 Harmony N-API: standalone Clash, sing-box and Surge inputs preserve groups and routing', async t => {
  const surge = '[Proxy]\nEdge = socks5, private.test, 1080\n[Proxy Group]\nMain = select, Edge\n' +
    '[Rule]\nDOMAIN,private.test,Main\nFINAL,DIRECT\n';
  let source = fullProfile;
  for (const [from, to] of [['clash', 'singbox'], ['singbox', 'clash'], ['surge', 'clash']]) {
    const s = documentSession(t, false, from === 'surge' ? surge : source);
    s.tool.format(true, from);
    s.tool.format(false, to);
    await s.tool.preview(s.source, s.read);
    assert.ok(/节点 \d+ .*策略组 1 .*规则 2 .* 字节/.test(s.view().summary));
    await s.tool.destination(s.folder);
    assert.ok(s.view().ready);
    await s.tool.confirm(s.read, s.write);
    assert.ok(s.view().message.includes('已新建'));
    assert.equal(s.outputs.length, 1);
    const output = s.outputs[0];
    source = output.stored;
    assert.ok(output.name.endsWith(to === 'singbox' ? '.json' : '.yaml') && source.includes('private.test'));
    if (to === 'singbox') assert.ok(output.stored.includes('local-only') && output.stored.includes('selector'));
    else assert.ok(output.stored.includes('proxy-groups') && output.stored.includes('MATCH,DIRECT'));
  }
});

test('CN73 CN75 Harmony N-API: refuse changed bytes, wrong versions, unsupported options and unsafe revisions', async t => {
  for (const artifact of [true, false]) {
    const text = artifact ? ruleTemplate : fullProfile;
    const s = documentSession(t, artifact, text);
    if (!artifact) s.tool.format(false, 'clash');
    await s.tool.preview(s.source, s.read);
    await s.tool.destination(s.folder);
    s.replace(text + '\n');
    await s.tool.confirm(s.read, s.write);
    assert.ok(s.conflicts === 1 && !s.view().ready && s.view().message.includes('失效'));
    const method = artifact ? core.subArtifact : core.profileConversion;
    for (const revision of ['1', 'G'.repeat(64), 'a'.repeat(63) + '\0']) {
      assert.throws(() => method(bytes('{}'), revision), /Invalid offline document request/);
    }
    assert.throws(() => method(new ArrayBuffer(0), ''), /Invalid offline document request/);
    assert.throws(() => method(new ArrayBuffer(16 * 1024 * 1024 + 1), ''), /Invalid offline document request/);
    if (artifact) {
      s.replace(JSON.stringify({ version: 2, artifact: JSON.parse(text).artifact }));
      await s.tool.preview(s.source, s.read);
      assert.ok(!s.view().summary && s.view().message.includes('模板无效'));
    } else {
      s.tool.format(true, 'surge');
      s.replace('[General]\nhttp-listen = 127.0.0.1:7890\n[Rule]\nFINAL,DIRECT\n');
      await s.tool.preview(s.source, s.read);
      assert.ok(!s.view().summary && s.view().message.includes('Surge 来源选项'));
      s.tool.format(true, 'clash');
      s.replace('rule-providers:\n  lan: {type: file, behavior: ipcidr, format: text, path: ./rules/lan.txt}\n' +
        'rules: ["RULE-SET,lan,DIRECT", "MATCH,REJECT"]\n');
      await s.tool.preview(s.source, s.read);
      assert.ok(!s.view().summary && s.view().message.includes('提供方'));
    }
    await s.tool.destination(s.folder);
    await s.tool.confirm(s.read, s.write);
    assert.equal(s.outputs.length, 0);
  }
});

test('CN73 CN75 Harmony controller: cancellation, edits, timeout and late picker or render cannot publish', async t => {
  const s = documentSession(t, false, fullProfile);
  s.tool.format(false, 'clash');
  const preview = () => s.tool.preview(s.source, s.read);
  const ready = async () => {
    await preview();
    await s.tool.destination(s.folder);
    assert.ok(s.view().ready);
  };
  await preview();
  await s.tool.destination(async () => '');
  assert.ok(!s.view().summary && !s.view().ready);
  await s.tool.confirm(s.read, s.write);
  await ready();
  s.tool.format(false, 'singbox');
  s.tool.format(false, 'clash');
  await s.tool.confirm(s.read, s.write);
  await ready();
  s.now += 120000;
  await s.tool.confirm(s.read, s.write);
  assert.ok(s.view().message.includes('失效'));
  await preview();
  const lateFolder = s.tool.destination(s.folder);
  assert.ok(s.tool.inPicker());
  s.tool.cancel();
  await lateFolder;
  assert.ok(!s.view().ready && !s.view().summary);
  await ready();
  const rendering = s.tool.confirm(s.read, s.write);
  s.tool.cancel();
  await rendering;
  await ready();
  const expired = s.tool.confirm(s.read, s.write);
  s.now += 120000;
  await expired;
  assert.ok(s.view().message.includes('失效'));
  assert.equal(s.outputs.length, 0);
});

test('CN37-C Harmony N-API: redacted merge, exact review, sorted sing-box export and Clash readback', async t => {
  const { dir, fd } = nodeFolder(t);
  const lists = new NodeLists();
  const options = Object.assign(new NodeOptions(), { to: 'singbox', filter: '^(Alpha|Zulu|Skip)$', exclude: '^Skip$',
    sort: true, deduplicate: true, name: 'merged' });
  const first = nodeLink + '\r\nhttp://skip.example:8888#Skip\r\n';
  const second = Buffer.from(nodeLink + '\nhttp://a.example:8080#Alpha\nhttp://other.example:8888#Other').toString('base64');
  lists.add(nodeInput(first));
  lists.add(nodeInput(second));
  let request, revision, size;
  const review = async (raw, expected) => {
    const reply = await nodeCall(raw, expected);
    if (!expected) {
      request = raw;
      const inputs = JSON.parse(raw).inputs;
      assert.ok(inputs[0] === first && inputs[1] === second);
      assert.equal(reply.status, 'preview');
      assert.ok(!/document|local-only|node\.example|Zulu/.test(JSON.stringify(reply)));
      revision = reply.revision;
      size = reply.bytes;
    } else {
      assert.ok(expected === revision && raw === request);
      assert.equal(reply.status, 'rendered');
    }
    return reply;
  };
  assert.equal(await lists.preview(options, review), '');
  assert.equal(lists.summary(), `来源 2 / 节点 2 / 已过滤 2 / 已去重 1 / ${size} 字节`);
  assert.ok(revision === digest(bytes(request)));
  assert.deepEqual(await nodeCall(request + ' ', revision), { status: 'conflict' });
  const exportResult = await lists.confirm(options, async () => dir, review, async (folder, name, text, length) => {
    assert.equal(folder, dir);
    assert.equal(name, 'merged.json');
    assert.equal(Buffer.byteLength(text), length);
    core.publishNodes(fd, name, bytes(text));
  });
  assert.match(exportResult, /已导出/);
  assert.equal(lists.summary(), '');
  const rendered = readFileSync(join(dir, 'merged.json'), 'utf8');
  assert.equal(Buffer.byteLength(rendered), size);
  assert.deepEqual(JSON.parse(rendered).outbounds.map(node => node.tag), ['Alpha', 'Zulu']);
  assert.ok(rendered.includes('local-only'));
  const back = JSON.stringify({ from: 'singbox', to: 'clash', inputs: [rendered] });
  const check = await nodeCall(back, '');
  assert.equal(check.nodes, 2);
  const clash = await nodeCall(back, check.revision);
  assert.ok(clash.document.includes('node.example') && clash.document.includes('local-only'));
  const again = await nodeCall(JSON.stringify({ from: 'clash', to: 'singbox', inputs: [clash.document] }), '');
  assert.equal(again.nodes, 2);
  const surge = await nodeCall(JSON.stringify({ from: 'surge-list', to: 'clash', inputs: ['Web = http, web.example, 8080'] }), '');
  assert.equal(surge.nodes, 1);
  const mixed = await nodeCall(JSON.stringify({ from: 'auto', to: 'clash', inputs: [rendered, 'Web = http, web.example, 8080'] }), '');
  assert.equal(mixed.nodes, 3);
  assert.equal(mixed.document, undefined);
});

// All file data, wire text, paths and revisions stay out of assertion diffs.
test('CN69-71-HARMONYOS N-API: manual dialects, strict parsing, mixed auto and all output choices', async () => {
  const qx = 'http=q.test:8080,tag=HK-One';
  const loon = 'JP-Two=shadowsocks,l.test,443,aes-128-gcm,"local-only"';
  const inputs = new Map([
    ['Quantumult X', qx], ['Loon', loon], ['URI 列表（含 Base64）', 'http://u.test:8080#Uri'],
    ['Clash', 'proxies: [{name: ClashNode, type: http, server: c.test, port: 8080}]'],
    ['Surge 节点列表', 'SurgeNode=http,s.test,8080'],
    ['sing-box', '{"outbounds":[{"type":"http","tag":"SingNode","server":"b.test","server_port":8080}]}']
  ]);
  const source = label => NODE_SOURCES.find(entry => entry.value === label).code;
  assert.deepEqual([source('Quantumult X'), source('Loon'), source('逐文件自动识别')], ['qx', 'loon', 'auto']);
  for (const [label, input] of inputs) {
    const lists = new NodeLists();
    lists.add(nodeInput(input));
    const options = Object.assign(new NodeOptions(), { from: source(label) });
    assert.ok(!await lists.preview(options, nodeCall) && lists.summary().includes('来源 1 / 节点 1 /'));
    if (label === 'Quantumult X' || label === 'Loon') {
      lists.add(nodeInput('\n' + (input === qx ? loon : qx)));
      const issue = await lists.preview(options, nodeCall);
      assert.ok(issue.includes('列表 2 / 第 2 行') && !/\.test|local-only/.test(issue) && !lists.summary());
    }
  }
  const mixed = new NodeLists();
  for (const input of inputs.values()) mixed.add(nodeInput(input));
  const options = Object.assign(new NodeOptions(), { from: source('逐文件自动识别') });
  assert.ok(!await mixed.preview(options, nodeCall) && mixed.summary().includes('来源 6 / 节点 6 /'));
  const list = new NodeLists();
  list.add(nodeInput(qx));
  options.from = source('Quantumult X');
  assert.deepEqual(new Set(NODE_TARGETS.map(item => item.code)), new Set(['clash', 'singbox', 'uri-list', 'surge-list',
    'surge-mac', 'loon', 'qx', 'surfboard', 'egern', 'shadowrocket', 'stash', 'mihomo', 'json', 'v2ray']));
  for (const target of NODE_TARGETS) {
    options.to = target.code;
    assert.ok(!await list.preview(options, nodeCall) && list.summary().includes('节点 1 /'), target.code);
  }
});

test('CN69-71-HARMONYOS N-API: private replay, distinct aliases, credentials, flags and separate receipts', async t => {
  const { dir, fd } = nodeFolder(t);
  const first = new NodeOptions();
  for (const op of ['remove', 'keep', 'deduplicate', 'flag', 'flag']) first.addStep(op);
  first.steps[0].endpointValid = 2;
  first.steps[1].regions = 'hk， JP';
  first.steps[1].endpointValid = 1;
  first.steps[2].keepLast = true;
  assert.ok(!first.recipeIssue());
  const name = recipeFilename('Regions');
  const saved = first.recipeDocument();
  core.publishNodes(fd, name, bytes(saved));
  const options = Object.assign(new NodeOptions(), { from: 'qx', to: 'singbox' });
  assert.ok(!options.loadRecipe(readFileSync(join(dir, name), 'utf8')) && options.useRecipe);
  const lists = new NodeLists();
  const row = (tag, pass) => `http=edge.test:8080,username=reader,password=${pass},tag=${tag}`;
  lists.add(nodeInput([row('HK-First', 'private-a'), row('HK-Last', 'private-a'), row('HK-Other', 'private-b'),
    'http=jp.test:8080,tag=JP-Edge', 'http=bad_host.test:8080,tag=JP-Invalid',
    'http=ambiguous.test:8080,tag=HK-JP', 'http=else.test:8080,tag=SG-East'].join('\n')));
  const call = async (raw, revision) => {
    const report = await nodeCall(raw, revision);
    assert.ok(JSON.stringify(JSON.parse(raw).recipe) === saved);
    if (!revision) assert.ok(!/document|\.test|private-|reader|HK-|JP-/.test(JSON.stringify(report)));
    return report;
  };
  assert.ok(!await lists.preview(options, call));
  assert.ok(lists.summary().includes('来源 1 / 节点 3 / 已过滤 3 / 已去重 1 /'));
  assert.deepEqual(lists.stepSummary(), [
    '1 / 移除匹配　7 → 6　增 0 / 删 1 / 改 0', '2 / 保留匹配　6 → 4　增 0 / 删 2 / 改 0',
    '3 / 按配置去重　4 → 3　增 0 / 删 1 / 改 0', '4 / 地区旗帜　3 → 3　增 0 / 删 0 / 改 3',
    '5 / 地区旗帜　3 → 3　增 0 / 删 0 / 改 0'
  ]);
  const write = async (_, filename, text) => core.publishNodes(fd, filename, bytes(text));
  assert.ok((await lists.confirm(options, async () => dir, call, write)).includes('已导出'));
  const output = () => JSON.parse(readFileSync(join(dir, options.name + options.suffix()), 'utf8')).outbounds;
  const tagged = output();
  const hk = String.fromCodePoint(0x1f1ed, 0x1f1f0);
  const jp = String.fromCodePoint(0x1f1ef, 0x1f1f5);
  assert.ok(tagged.map(n => n.tag).join('|') === `${hk} HK-Last|${hk} HK-Other|${jp} JP-Edge`);
  assert.ok(tagged[0].password === 'private-a' && tagged[1].password === 'private-b');
  options.steps[2].keepLast = false;
  options.steps[4].remove = true;
  options.name = 'original';
  assert.ok(!await lists.preview(options, nodeCall));
  assert.ok(lists.stepSummary()[4].includes('改 3'));
  assert.ok((await lists.confirm(options, async () => dir, nodeCall, write)).includes('已导出'));
  assert.ok(output().map(n => n.tag).join('|') === 'HK-First|HK-Other|JP-Edge');
});

test('CN69-71-HARMONYOS N-API: receipt misclassification and edits revoke approval even with identical output', async () => {
  const lists = new NodeLists();
  lists.add(nodeInput('http=a.test:8080,tag=HK-A\nhttp=a.test:8080,tag=HK-B'));
  const options = Object.assign(new NodeOptions(), { from: 'qx' });
  for (const op of ['keep', 'flag', 'deduplicate']) options.addStep(op);
  const [keep, flag, dedup] = options.steps;
  Object.assign(keep, { regions: 'hk', endpointValid: 1 });
  const issue = await lists.preview(options, async (raw, revision) => {
    const reply = await nodeCall(raw, revision);
    return { ...reply, filtered: reply.duplicates, duplicates: 0 };
  });
  assert.ok(issue.includes('重新预览') && !lists.summary());
  let picks = 0, writes = 0;
  const pick = async () => { picks++; return 'chosen'; };
  const write = async () => { writes++; };
  for (const edit of [() => { keep.regions = 'HK'; }, () => { keep.endpointValid = 0; }, () => { flag.remove = true; },
    () => { dedup.keepLast = true; }, () => { options.from = 'auto'; }]) {
    assert.ok(!await lists.preview(options, nodeCall));
    edit();
    assert.ok((await lists.confirm(options, pick, nodeCall, write)).includes('失效'));
    assert.ok(!lists.summary() && !lists.stepSummary().length);
  }
  assert.equal(picks, 0);
  assert.ok(!await lists.preview(options, nodeCall));
  const stale = await lists.confirm(options, pick, async (raw, revision) => {
    const result = await nodeCall(raw, revision);
    keep.regions = 'hk';
    return result;
  }, write);
  assert.ok(stale.includes('失效') && picks === 1 && writes === 0);
});
test('Harmony N-API: private recipe replay, ordered receipts and exclusive creation', async t => {
  const { dir, fd } = nodeFolder(t);
  const options = new NodeOptions();
  for (const op of ['remove', 'keep', 'set', 'prefix', 'suffix', 'rename', 'sort', 'priority']) options.addStep(op);
  const [remove, keep, set, prefix, suffix, rename, sort, priority] = options.steps;
  remove.source = '2';
  Object.assign(keep, { name: '^(Alpha|Zulu)$', minPort: '8080', maxPort: '8081', source: '1', ipv6: 2, tls: 2 });
  Object.assign(set, { protocols: 'SS, SOCKS5', udp: 1, setUdp: 2, setTfo: 1 });
  prefix.text = 'Private-';
  suffix.text = '-end';
  rename.pattern = '^Private-';
  rename.text = '$1-';
  sort.sortKey = 2;
  priority.patterns = ['Zulu', 'Alpha'];
  const name = recipeFilename('Work');
  assert.ok(!options.recipeIssue());
  const saved = options.recipeDocument();
  core.publishNodes(fd, name, bytes(saved));
  assert.throws(() => core.publishNodes(fd, name, bytes('{}')), /Cannot create/);
  assert.throws(() => recipeFilename('../invalid'), /invalid recipe name/);
  const replay = new NodeOptions();
  let local = '';
  try {
    const path = join(dir, name);
    if ((lstatSync(path).mode & 0o077) === 0) local = readFileSync(path, 'utf8');
  } catch { assert.fail('private recipe read failed'); }
  assert.ok(local === saved && !replay.loadRecipe(local));
  Object.assign(replay, { from: 'auto', to: 'singbox', sort: true });
  const lists = new NodeLists();
  lists.add(nodeInput('http://z.test:8081#Zulu\nhttp://a.test:8080#Alpha'));
  lists.add(nodeInput('Drop = http, d.test, 8082'));
  let reviewed, validRequest = false, privateReply = false, exact = false, rendered = false;
  const call = async (raw, revision) => {
    const result = await nodeCall(raw, revision);
    if (!revision) {
      reviewed = raw;
      const request = JSON.parse(raw);
      validRequest = request.sort === false && JSON.stringify(request.recipe) === saved &&
        request.recipe.steps[2].when.udp === true && request.recipe.steps[2].udp === false &&
        request.recipe.steps[2].tfo === true && request.recipe.steps[2].when.protocols.length === 2;
      privateReply = !/document|Private|Zulu|Alpha|\.test/.test(JSON.stringify(result));
    } else {
      exact = reviewed === raw && revision === digest(bytes(raw));
    }
    return result;
  };
  assert.ok(!await lists.preview(replay, call));
  assert.ok(validRequest && privateReply);
  const lines = lists.stepSummary();
  assert.ok(lines.length === 8 && lines[0].includes('3 → 2　增 0 / 删 1 / 改 0') &&
    lines[6].includes('排序') && lines[6].includes('改 2') && lines[7].includes('优先匹配') && lines[7].includes('改 2'));
  assert.ok(!/Private|Zulu|Alpha|\.test/.test(lines.join('') + lists.summary()));
  const output = await lists.confirm(replay, async () => dir, call, async (_, filename, text) => {
    const tags = JSON.parse(text).outbounds.map(node => node.tag);
    rendered = tags.join('|') === '$1-Zulu-end|$1-Alpha-end';
    core.publishNodes(fd, filename, bytes(text));
  });
  assert.ok(exact && rendered && output.includes('已导出') && !lists.stepSummary().length);
  replay.moveStep(7, 6);
  assert.ok(!await lists.preview(replay, nodeCall));
  assert.ok(lists.stepSummary()[6].includes('优先匹配') && lists.stepSummary()[6].includes('改 0'));
  let reordered = false;
  await lists.confirm(replay, async () => dir, nodeCall, async (_, filename, text) => {
    reordered = JSON.parse(text).outbounds[0].tag === '$1-Alpha-end';
  });
  assert.ok(reordered);
  replay.useRecipe = false;
  let original = false;
  assert.ok(!await lists.preview(replay, async (raw, revision) => {
    const request = JSON.parse(raw);
    original = request.recipe === undefined && request.sort === true;
    return nodeCall(raw, revision);
  }));
  assert.ok(original && !lists.stepSummary().length);
});

test('Harmony N-API: recipe errors and stale approvals are private and fail closed', async () => {
  const lists = new NodeLists();
  lists.add(nodeInput('http://a.test:8080#Alpha'));
  const options = new NodeOptions();
  options.addStep('prefix');
  options.steps[0].text = 'Private-';
  options.addStep('keep');
  const keep = options.steps[1];
  keep.minPort = '65536';
  assert.ok((await lists.preview(options, nodeCall)).includes('第 2 步 / 端口'));
  keep.minPort = '1';
  keep.name = '[Private';
  const error = await lists.preview(options, nodeCall);
  assert.ok(error.includes('第 2 步') && error.includes('正则') && !/Private|Alpha|\.test/.test(error));
  keep.name = '^absent$';
  assert.ok((await lists.preview(options, nodeCall)).includes('第 2 步 / 筛选后没有节点'));
  keep.name = 'Alpha';
  const saved = options.recipeDocument();
  for (const rejected of [saved.replace('"version":1', '"version":2'), saved.replace('"keep"', '"script"'),
    saved.replace('"op":', '"url":"file:///unused","op":'), '界'.repeat(22000)]) {
    assert.ok(!!options.loadRecipe(rejected) && options.recipeDocument() === saved);
  }
  let writes = 0;
  const write = async () => { writes++; };
  const preview = async () => assert.ok(!await lists.preview(options, nodeCall));
  for (const edit of [() => { keep.minPort = '2'; }, () => options.moveStep(0, 1), () => options.removeStep(0),
    () => { options.useRecipe = false; }, () => options.clearRecipe()]) {
    await preview();
    const result = await lists.confirm(options, async () => { edit(); return 'chosen'; }, nodeCall, write);
    assert.ok(result.includes('失效') && !lists.summary());
  }
  assert.ok(!options.loadRecipe(saved));
  await preview();
  const conflict = await lists.confirm(options, async () => 'chosen', async (raw, revision) =>
    nodeCall(raw.replace('"min_port":1', '"min_port":2'), revision), write);
  assert.ok(conflict.includes('失效') && writes === 0);
  options.clearRecipe();
  for (let i = 0; i < 33; i++) options.addStep('sort');
  assert.ok(options.steps.length === 32 && !options.recipeIssue());
  options.clearRecipe();
  for (let i = 0; i < 5; i++) {
    options.addStep('priority');
    options.steps[i].patterns = Array(16).fill('界'.repeat(300));
  }
  assert.ok((await lists.preview(options, nodeCall)).includes('64 KiB'));
});

test('CN37-C Harmony N-API: invalid input reports only location, regex errors and strict revision bounds', async () => {
  const lists = new NodeLists();
  const options = new NodeOptions();
  lists.add(nodeInput(nodeLink));
  lists.add(nodeInput('\nwrong://local-only@bad.example:80'));
  assert.equal(await lists.preview(options, nodeCall), '列表 2 / 第 2 行 / 链接格式错误或不支持。');
  assert.equal(lists.summary(), '');
  lists.remove(1);
  options.filter = '[local-only';
  assert.equal(await lists.preview(options, nodeCall), '包含或排除的正则表达式无效。');
  for (const invalid of ['0'.repeat(63), 'x'.repeat(64), '0'.repeat(65), '0'.repeat(63) + '\0']) {
    assert.throws(() => core.nodeList(bytes('{}'), invalid), /Invalid node list request/);
  }
  assert.throws(() => core.nodeList(new ArrayBuffer(0), ''), /Invalid node list request/);
  assert.throws(() => core.nodeList(new ArrayBuffer(16 * 1024 * 1024 + 1), ''), /Invalid node list request/);
});

test('CN37-C Harmony N-API: edits, reordering, dismissal and late replies revoke approval', async () => {
  const lists = new NodeLists();
  const options = new NodeOptions();
  lists.add(nodeInput(nodeLink));
  lists.add(nodeInput('http://b.example:8080#Beta'));
  let picked = 0, rendered = 0, published = 0;
  const convert = async (request, expected) => {
    if (expected) rendered++;
    return nodeCall(request, expected);
  };
  const pick = async () => { picked++; return 'chosen'; };
  const write = async () => { published++; };
  const preview = async () => assert.equal(await lists.preview(options, convert), '');
  const stale = async () => assert.match(await lists.confirm(options, pick, convert, write), /失效/);
  for (const edit of [() => lists.moveUp(1), () => lists.remove(1), () => lists.add(nodeInput('http://c.example:8080#C')),
    () => lists.cancel(), () => { options.sort = true; }, () => { options.exclude = 'no-match'; },
    () => { options.to = 'singbox'; }, () => { options.name = 'different'; }]) {
    await preview();
    edit();
    await stale();
  }
  await preview();
  assert.match(await lists.confirm(options, async () => '', convert, write), /取消/);
  await stale();
  await preview();
  assert.match(await lists.confirm(options, async () => { lists.cancel(); return 'late'; }, convert, write), /失效/);
  assert.deepEqual([picked, rendered, published], [0, 0, 0]);
  const pending = lists.preview(options, convert);
  lists.cancel();
  assert.match(await pending, /失效/);
  assert.equal(lists.summary(), '');
  await preview();
  const result = await lists.confirm(options, pick, async (raw, expected) => {
    const reply = await convert(raw, expected);
    lists.clear();
    return reply;
  }, write);
  assert.match(result, /失效/);
  assert.deepEqual([picked, rendered, published], [1, 1, 0]);
  assert.deepEqual(lists.sizes(), []);
});

test('CN37-C Harmony N-API: a second preview or a revision conflict cannot be exported', async () => {
  const lists = new NodeLists();
  lists.add(nodeInput(nodeLink));
  const options = new NodeOptions();
  let writes = 0;
  for (const run of [raw => nodeCall(raw, ''), (raw, expected) => nodeCall(raw + ' ', expected)]) {
    assert.equal(await lists.preview(options, nodeCall), '');
    const message = await lists.confirm(options, async () => 'chosen', run, async () => { writes++; });
    assert.match(message, /重新预览/);
    assert.equal(lists.summary(), '');
  }
  assert.equal(writes, 0);
});

test('CN37-C Harmony N-API: exclusive publication refuses the source, empty files, links and traversal', async t => {
  const { dir, fd } = nodeFolder(t);
  const source = join(dir, 'source.yaml');
  writeFileSync(source, nodeLink);
  writeFileSync(join(dir, 'empty.yaml'), '');
  symlinkSync(source, join(dir, 'link.yaml'));
  const lists = new NodeLists();
  lists.add(nodeInput(readFileSync(source, 'utf8')));
  const options = new NodeOptions();
  for (const base of ['source', 'empty', 'link']) {
    options.name = base;
    assert.equal(await lists.preview(options, nodeCall), '');
    const message = await lists.confirm(options, async () => dir, nodeCall, async (_, name, document) => {
      core.publishNodes(fd, name, bytes(document));
    });
    assert.match(message, /未确认/);
    assert.equal(lists.summary(), '');
  }
  assert.throws(() => core.publishNodes(fd, '../escape.yaml', bytes('nodes')), /Invalid node list destination/);
  assert.throws(() => core.publishNodes(fd, 'name\0.yaml', bytes('nodes')), /Invalid node list destination/);
  assert.ok(readFileSync(source, 'utf8') === nodeLink);
  assert.equal(lstatSync(join(dir, 'empty.yaml')).size, 0);
  assert.ok(lstatSync(join(dir, 'link.yaml')).isSymbolicLink());
});

// Decode the file read back from the chosen directory, independently of the app parser.
// Compare bytes with predicates so assertion failures never print a frame or raw JSON.
function checkLabPcap(file, address) {
  assert.equal(file.readUInt32LE(0), 0xa1b2c3d4);
  assert.equal(file.readUInt16LE(4), 2);
  assert.equal(file.readUInt16LE(6), 4);
  assert.equal(file.readUInt32LE(20), 101);
  const question = Buffer.from('\x07dns-lab\x04test\0\0\x01\0\x01', 'latin1');
  const client = 0xc0000202, resolver = 0xc0000235;
  let offset = 24, transaction;
  for (const response of [false, true]) {
    const length = file.readUInt32LE(offset + 8);
    assert.equal(file.readUInt32LE(offset + 12), length);
    assert.ok(length <= file.readUInt32LE(16));
    offset += 16;
    const ip = file.subarray(offset, offset + length);
    offset += length;
    assert.equal(ip.length, length);
    assert.equal(ip[0], 0x45);
    assert.equal(ip.readUInt16BE(2), length);
    assert.equal(ip[9], 17);
    assert.equal(ip.readUInt32BE(12), response ? resolver : client);
    assert.equal(ip.readUInt32BE(16), response ? client : resolver);
    assert.equal(ip.readUInt16BE(20), response ? 53 : 50000);
    assert.equal(ip.readUInt16BE(22), response ? 50000 : 53);
    assert.equal(ip.readUInt16BE(24), length - 20);
    const dns = ip.subarray(28);
    if (!response) transaction = dns.readUInt16BE(0);
    else assert.equal(dns.readUInt16BE(0), transaction);
    assert.equal(dns.readUInt16BE(2) & 0x800f, response ? 0x8000 : 0);
    assert.equal(dns.readUInt16BE(4), 1);
    assert.equal(dns.readUInt16BE(6), response ? 1 : 0);
    assert.ok(dns.subarray(12, 12 + question.length).equals(question));
    if (!response) continue;
    let answer = 12 + question.length;
    if (dns.readUInt16BE(answer) === 0xc00c) answer += 2;
    else {
      const name = question.subarray(0, -4);
      assert.ok(dns.subarray(answer, answer + name.length).equals(name));
      answer += name.length;
    }
    assert.equal(dns.readUInt16BE(answer), 1);
    assert.equal(dns.readUInt16BE(answer + 2), 1);
    assert.equal(dns.readUInt16BE(answer + 8), 4);
    assert.ok(dns.subarray(answer + 10, answer + 14).join('.') === address);
  }
  assert.equal(offset, file.length);
}

for (const [fakeIp, mode, address] of [[false, 'redir-host', '203.0.113.7'], [true, 'fake-ip', '198.18.0.1']]) {
  test(`CN37-DEF-39-HARMONYOS host N-API ${mode}: isolated DNS, opt-in PCAP RAW/101 pair and exclusive readback`, async t => {
    const { dir, fd } = nodeFolder(t);
    let view, captured, picks = 0;
    const lab = new DnsLab(value => { view = value; });
    lab.clear(fakeIp);
    const call = async (fake, capture) => {
      const text = core.dnsLab(fake, capture);
      captured = JSON.parse(text);
      return text;
    };
    const pick = async () => { picks++; return 'file://' + dir; };
    assert.throws(() => core.snapshot(), /Native result unavailable/);
    await lab.run(false, call);
    assert.equal(captured.status, 'ok');
    assert.equal(captured.mode, mode);
    assert.ok(captured.address === address);
    assert.equal(captured.packets, 0);
    assert.equal(Object.hasOwn(captured, 'pcap_hex'), false);
    assert.ok(view.summary.includes(address) && view.summary.includes('抓取 0 个包'));
    assert.equal(view.exportable, false);
    await lab.save(pick, assert.fail);
    assert.equal(picks, 0);
    await lab.run(true, call);
    assert.equal(captured.status, 'ok');
    assert.equal(captured.mode, mode);
    assert.ok(captured.address === address);
    assert.equal(captured.packets, 2);
    assert.ok(Number.isSafeInteger(captured.elapsed_us) && captured.elapsed_us >= 0);
    assert.ok(view.summary.includes(fakeIp ? 'Fake-IP' : 'Redir-Host') && view.summary.includes(address));
    assert.ok(view.summary.includes(`${captured.elapsed_us} µs`) && view.summary.includes('抓取 2 个包'));
    assert.ok(view.exportable && !view.testing && !JSON.stringify(view).includes(captured.pcap_hex));
    await lab.save(async () => '', assert.fail);
    assert.match(view.message, /已取消/);
    assert.deepEqual(readdirSync(dir), []);
    await lab.save(pick, async (folder, name, data) => {
      assert.ok(folder === 'file://' + dir && name.startsWith(`ClashNext-${mode}-`) && name.endsWith('.pcap'));
      core.publishNodes(fd, name, data);
    });
    assert.equal(picks, 1);
    assert.match(view.message, /已另存/);
    assert.equal(view.exportable, false);
    const [name] = readdirSync(dir);
    const file = readFileSync(join(dir, name));
    assert.ok(file.toString('hex') === captured.pcap_hex.toLowerCase());
    checkLabPcap(file, address);
    await lab.run(true, call);
    await lab.save(pick, async (_, __, data) => core.publishNodes(fd, name, data));
    assert.match(view.message, /未确认/);
    assert.ok(readFileSync(join(dir, name)).equals(file));
    lab.clear();
    assert.equal(view.summary, '');
    assert.throws(() => core.snapshot(), /Native result unavailable/);
  });
}

test('CN37-DEF-39-HARMONYOS host: cancel, stale picker, bad capture and failure disclosure guards', async () => {
  for (const args of [[false], [true, 1], ['false', false], [true, false, true]]) {
    assert.throws(() => core.dnsLab(...args), /Invalid DNS lab request/);
  }
  const capture = core.dnsLab(false, true);
  const raw = JSON.parse(capture);
  let view, writes = 0;
  const lab = new DnsLab(value => { view = value; });
  const pending = lab.run(true, async () => capture);
  assert.ok(view.testing);
  lab.clear(true);
  await lab.run(false, async (fake, record) => core.dnsLab(fake, record));
  await pending;
  assert.ok(view.summary.includes('Fake-IP') && !view.exportable);
  lab.clear(false);
  await lab.run(true, async () => capture);
  const saving = lab.save(async () => 'file:///cancelled', async () => { writes++; });
  assert.ok(view.saving);
  lab.clear();
  await saving;
  assert.equal(writes, 0);
  assert.ok(!view.summary && !view.exportable);
  for (const invalid of [{ status: 'failed', reason: 'private-reason' }, { ...raw, mode: 'fake-ip' },
    { ...raw, pcap_hex: raw.pcap_hex.slice(0, -2) }, { ...raw, packets: 1 }, { ...raw, address: 'private-reason' }]) {
    await lab.run(true, async () => JSON.stringify(invalid));
    assert.match(view.message, /失败/);
    assert.ok(!view.summary && !view.exportable && !JSON.stringify(view).includes('private-reason'));
  }
  await lab.run(false, async () => capture);
  assert.ok(!view.exportable && !view.summary);
});

// The application pump receives an ordinary, private AF_UNIX stream instead
// of a privileged device. The separate control socket and Rust engine are real.
async function packetChannel(t, source) {
  const { dir, fd } = nodeFolder(t);
  const path = join(dir, 'frames');
  const server = createServer({ pauseOnConnect: true });
  server.listen(path);
  await once(server, 'listening');
  const ready = once(server, 'connection');
  const host = createConnection(path);
  const [device] = await ready;
  const id = randomUUID();
  const profile = source ?? bytes("mode: rule\ndns: {enable: true, nameserver: ['192.0.2.53']}\nrules: ['MATCH,REJECT']\n");
  const open = session => {
    core.prepare(profile, bytes('{}'), 1500);
    assert.equal(core.bindTunCapture(dir, session), false);
    core.start(device._handle.fd);
    assert.equal(core.bindTunCapture(dir, session), true);
  };
  t.after(() => {
    core.stop();
    host.destroy();
    device.destroy();
    server.close();
  });
  open(id);
  const call = async (session, request) => core.tunCapture(dir, session, bytes(request));
  const command = request => JSON.parse(core.tunCapture(dir, id, bytes(JSON.stringify(request))));
  return { id, dir, fd, host, open, call, command };
}

const peer = '192.0.2.88';
const port = '42081';
const begin = page => page.begin(peer, port, 'udp', 'out');
const status = { op: 'status' };

// IPv4 UDP, no IP options. The reject rule means the test never needs an
// upstream. Only a fixed header may survive; original length includes body.
function frame() {
  const packet = Buffer.alloc(36);
  packet[0] = 0x45;
  packet.writeUInt16BE(packet.length, 2);
  packet[8] = 64;
  packet[9] = 17;
  packet.set([192, 0, 2, 1], 12);
  packet.set(peer.split('.').map(Number), 16);
  packet.writeUInt16BE(54321, 20);
  packet.writeUInt16BE(Number(port), 22);
  packet.writeUInt16BE(packet.length - 20, 24);
  packet.fill(0xdb, 28);
  let checksum = 0;
  for (let i = 0; i < 20; i += 2) checksum += packet.readUInt16BE(i);
  while (checksum > 65535) checksum = (checksum & 65535) + (checksum >>> 16);
  packet.writeUInt16BE(65535 - checksum, 10);
  return packet;
}

test('CN55-56-76-HARMONYOS host: private TUN guard review, conflict, DNS and sniffer readback', async t => {
  const profile = bytes("mode: rule\nsniffer: {enable: true}\ndns: {enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:5353']}\nrules: ['MATCH,REJECT']\n");
  const { id, dir, call, command } = await packetChannel(t, profile);
  const request = async (session, text) => core.tunNetwork(dir, session, bytes(text));
  const live = () => JSON.parse(core.snapshot()).takeover;
  const sample = live();
  assert.equal(dnsReading(sample.dns_enabled, sample.dns_mode), 'Fake-IP');
  assert.equal(sample.sniff_enabled, true);
  const inherited = new DnsSettings();
  const preview = settings => settings.preview(profile, bytes, (data, options) => core.settingsProfile(data, options));
  assert.match(dnsSummary('Fake-IP', inherited, preview(inherited)), /解析模式跟随配置.*\n下次连接：Fake-IP$/);
  const changed = inherited.withAdvanced('dns.enhanced-mode', 'redir-host').withOverride('sniffer.enable', 'false');
  const saved = preview(changed);
  assert.match(dnsSummary('Fake-IP', changed, saved), /已保存 Redir-Host.*\n下次连接：Redir-Host.*待重启/);
  assert.match(sniffSummary(sample.sniff_enabled, changed, saved), /已保存关闭.*下次连接：关.*待重启/);
  assert.equal(live().dns_mode, 'fake-ip');
  const wrongService = new NetworkReview(id, 'arm', call, Date.now);
  assert.equal(await wrongService.begin(), false);
  const review = () => new NetworkReview(id, guardOperation(kernelGuard(live())), request, Date.now);
  const stale = review();
  assert.ok(await stale.begin());
  let clock = 1;
  const expired = new NetworkReview(id, 'arm', request, () => clock);
  assert.ok(await expired.begin());
  clock += 30001;
  assert.equal(await expired.confirm(id), false);
  assert.equal(expired.guard, 'off');
  const cancelled = review();
  assert.ok(await cancelled.begin());
  cancelled.cancel();
  assert.equal(await cancelled.confirm(id), false);
  assert.equal(kernelGuard(live()), 'off');
  const arm = review();
  assert.ok(await arm.begin() && await arm.confirm(id));
  assert.equal(kernelGuard(live()), 'armed');
  const disarm = review();
  assert.ok(await disarm.begin() && await disarm.confirm(id));
  assert.equal(await stale.confirm(id), false);
  assert.equal(stale.guard, 'off');
  assert.equal(kernelGuard(live()), 'off');
  const ineligible = new NetworkReview(id, START_PROBES, request, Date.now);
  assert.ok(await ineligible.begin());
  assert.equal(await ineligible.confirm(id), false);
  assert.equal(ineligible.probes, false);
  assert.equal(command(status).status, 'idle');
  const current = JSON.parse(await request(id, JSON.stringify(status)));
  assert.ok(!core.snapshot().includes(current.revision));
  assert.deepEqual(readdirSync(dir).sort(), ['.tun-control', 'frames']);
});

test('CN55-56-76-HARMONYOS host: loopback automatic groups, revoke in-flight dial, no grant after reconnect', async t => {
  const listener = createServer();
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const peers = new Set();
  listener.on('connection', socket => {
    peers.add(socket);
    socket.once('close', () => peers.delete(socket));
  });
  t.after(() => { listener.close(); for (const peer of peers) peer.destroy(); });
  const port = listener.address().port;
  const source = bytes(`proxies:
  - {name: leaf, type: socks5, server: 127.0.0.1, port: ${port}}
proxy-groups:
  - {name: auto, type: url-test, proxies: [leaf], url: 'http://127.0.0.1:${port}/check', interval: 60}
dns: {enable: true, enhanced-mode: redir-host, nameserver: ['127.0.0.1:5353']}
rules: ['MATCH,auto']
`);
  const { id, dir, open } = await packetChannel(t, source);
  const channel = async (session, raw) => core.tunNetwork(dir, session, bytes(raw));
  const snapshot = () => JSON.parse(core.snapshot());
  const enabled = () => {
    const sample = snapshot();
    return probeState(sample.schema_version, sample.capabilities);
  };
  const probes = new ProbeConsent();
  probes.observe(id, enabled(), snapshot().groups.auto.kind === 'url-test');
  assert.equal(snapshot().takeover.dns_mode, 'redir-host');
  assert.equal(probes.enabled, false);
  const stale = new NetworkReview(id, START_PROBES, channel, Date.now);
  assert.ok(await stale.begin());
  for (const operation of ['arm', 'disarm']) {
    const change = new NetworkReview(id, operation, channel, Date.now);
    assert.ok(await change.begin() && await change.confirm(id));
  }
  assert.equal(await stale.confirm(id), false);
  assert.equal(stale.probes, false);
  assert.equal(enabled(), false);
  const start = new NetworkReview(id, START_PROBES, channel, Date.now);
  assert.ok(await start.begin());
  const grant = probes.begin();
  assert.ok(grant && probes.confirm(grant));
  const connected = once(listener, 'connection', { signal: AbortSignal.timeout(3000) });
  probes.submitted(START_PROBES);
  const accepted = await start.confirm(id);
  probes.observe(id, enabled(), true);
  probes.completed(accepted);
  assert.ok(accepted && !probes.message && probes.enabled && start.probes);
  assert.equal(await start.confirm(id), false);
  const [peer] = await connected;
  const [greeting] = await once(peer, 'data', { signal: AbortSignal.timeout(3000) });
  assert.equal(greeting[0], 5);
  const closed = once(peer, 'close', { signal: AbortSignal.timeout(3000) });
  const stop = new NetworkReview(id, STOP_PROBES, channel, Date.now);
  assert.ok(await stop.begin() && await stop.confirm(id));
  assert.equal(enabled(), false);
  await closed;
  const again = new NetworkReview(id, START_PROBES, channel, Date.now);
  assert.ok(await again.begin() && await again.confirm(id));
  const abandoned = new NetworkReview(id, 'arm', channel, Date.now);
  assert.ok(await abandoned.begin());
  core.stop();
  await assert.rejects(channel(id, JSON.stringify(status)), /No current TUN channel/);
  const other = randomUUID();
  open(other);
  assert.equal(await abandoned.confirm(other), false);
  await assert.rejects(channel(id, JSON.stringify(status)), /No current TUN channel/);
  assert.equal(enabled(), false);
  assert.equal(kernelGuard(snapshot().takeover), 'off');
});

async function awaitMeasurements(tests, view) {
  const deadline = AbortSignal.timeout(3000);
  while (view().phase === 'running') {
    await delay(10, undefined, { signal: deadline });
    await tests.refresh();
  }
}

test('CN59-60-HARMONYOS host N-API: consent expiry, cancel closes in-flight SOCKS and skips queue, private pages', async t => {
  const listener = createServer();
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  let reject = false;
  let connections = 0;
  const peers = new Set();
  listener.on('connection', socket => {
    peers.add(socket);
    connections++;
    socket.once('close', () => peers.delete(socket));
    if (reject) socket.once('data', () => socket.end(Buffer.from([5, 255])));
  });
  t.after(() => { listener.close(); for (const peer of peers) peer.destroy(); });
  const nodes = Array.from({ length: 9 }, (_, i) =>
    `  - {name: leaf${i}, type: socks5, server: 127.0.0.1, port: ${listener.address().port}}`);
  const source = bytes(`mode: global\nproxies:\n${nodes.join('\n')}\ndns: {enable: true, nameserver: ['127.0.0.1:5353']}\nrules: ['MATCH,REJECT']\n`);
  const { id, dir, command } = await packetChannel(t, source);
  const channel = async (session, text) => core.tunMeasurements(dir, session, bytes(text));
  await assert.rejects(channel(randomUUID(), JSON.stringify(status)), /No current TUN channel/);
  for (const size of [0, 4097]) {
    assert.throws(() => core.tunMeasurements(dir, id, new ArrayBuffer(size)), /Invalid TUN command/);
  }
  assert.throws(() => core.tunNetwork(dir, id, new ArrayBuffer(513)), /Invalid TUN command/);
  let view;
  let now = 0;
  const tests = new Measurements(channel, state => { view = state; }, () => id, () => now);
  await tests.attach(id);
  assert.equal(view.phase, 'idle');
  const review = () => tests.review('', true, 'http://127.0.0.1/check', '', '5000');
  const declined = review();
  assert.ok(declined);
  tests.dismiss(declined);
  await tests.confirm(declined);
  const expired = review();
  assert.ok(expired);
  now += 30001;
  await tests.confirm(expired);
  assert.equal(JSON.parse(await channel(id, JSON.stringify(status))).phase, 'idle');
  const connected = once(listener, 'connection', { signal: AbortSignal.timeout(3000) });
  await tests.confirm(review());
  assert.equal(view.phase, 'running');
  assert.equal(view.total, 9);
  const [peer] = await connected;
  const [greeting] = await once(peer, 'data', { signal: AbortSignal.timeout(3000) });
  assert.equal(greeting[0], 5);
  const closed = once(peer, 'close', { signal: AbortSignal.timeout(3000) });
  await tests.stop();
  await closed;
  assert.equal(view.phase, 'cancelled');
  assert.equal(view.completed, 0);
  await tests.previewReport();
  assert.ok(!view.report);
  assert.equal(command(status).status, 'idle');
  assert.equal(connections, 1);
  reject = true;
  await tests.confirm(review());
  await awaitMeasurements(tests, () => view);
  assert.equal(view.phase, 'complete');
  assert.equal(view.completed, 9);
  assert.equal(connections, 10);
  assert.deepEqual(view.rows.map(row => row.index), [0, 1, 2, 3, 4, 5, 6, 7]);
  await tests.refresh(8);
  assert.deepEqual(view.rows.map(row => row.index), [8]);
  assert.ok(view.rows[0].result !== 'ok' && view.rows[0].delay_ms === null && view.rows[0].handshake_ms === null);
  await tests.clear();
  assert.equal(view.phase, 'idle');
  assert.equal(view.rows.length, 0);
  const selected = tests.review('leaf1', false, 'http://127.0.0.1/check', '', '5000');
  await tests.confirm(selected);
  await awaitMeasurements(tests, () => view);
  assert.ok(view.phase === 'complete' && view.total === 1 && view.rows[0].name === 'leaf1');
  reject = false;
  await tests.confirm(tests.review('leaf1', false, 'http://127.0.0.1/check', '', '100'));
  await awaitMeasurements(tests, () => view);
  assert.ok(view.phase === 'complete' && view.rows[0].result === 'timeout');
  assert.ok(view.rows[0].delay_ms === null && view.rows[0].handshake_ms === null);
});

test('CN59-60-HARMONYOS host N-API: loopback GET and exit, allowlisted report, expiry and revocation before copy', async t => {
  const exit = '203.0.113.7';
  const requests = [];
  const server = createHttpServer((request, response) => {
    requests.push(request.method + ' ' + request.url);
    const body = request.url === '/exit' ? exit : '';
    response.writeHead(200, { 'Content-Length': body.length, Connection: 'close' });
    response.end(body);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const origin = `http://127.0.0.1:${server.address().port}`;
  const path = '/private?fixture=' + 'x'.repeat(550);
  const { dir, id, open } = await packetChannel(t);
  let current = id;
  let view;
  let now = 1;
  let extra = false;
  const channel = async (session, raw) => {
    const text = core.tunMeasurements(dir, session, bytes(raw));
    if (!extra || JSON.parse(raw).op !== 'report') return text;
    const response = JSON.parse(text);
    if (response.report) {
      response.report.samples[0].exit_ip = exit;
      response.report.url = origin + path;
      if (extra === 'invalid') response.report.samples[0].result = exit;
    }
    return JSON.stringify(response);
  };
  const tests = new Measurements(channel, state => { view = state; }, () => current, () => now);
  await tests.attach(id);
  const review = () => tests.review('DIRECT', false, origin + path, origin + '/exit', '5000');
  const stale = review();
  assert.ok(stale);
  current = randomUUID();
  await tests.confirm(stale);
  assert.equal(JSON.parse(await channel(id, JSON.stringify(status))).phase, 'idle');
  current = id;
  await tests.attach(id);
  await tests.confirm(review());
  await awaitMeasurements(tests, () => view);
  assert.equal(view.phase, 'complete');
  assert.ok(requests.length === 2 && requests[0] === 'GET ' + path && requests[1] === 'GET /exit');
  const [row] = view.rows;
  assert.ok(row.result === 'ok' && row.exit_observed && row.exit_ip === exit);
  assert.ok(Number.isSafeInteger(row.delay_ms) && Number.isSafeInteger(row.handshake_ms));
  const revision = JSON.parse(await channel(id, JSON.stringify(status))).revision;
  assert.ok(!core.snapshot().includes(revision));
  assert.ok(!JSON.stringify(view).includes(revision));
  extra = true;
  await tests.previewReport();
  const safe = view.report;
  const forbidden = [revision, id, 'url', origin, 'private', exit, 'exit_ip', 'name', 'DIRECT'];
  assert.ok(safe && forbidden.every(value => !safe.includes(value)));
  const report = JSON.parse(safe);
  assert.equal(report.kind, 'latency');
  assert.equal(report.samples[0].exit_observed, true);
  assert.equal(report.samples[0].delay_ms, row.delay_ms);
  const copies = [];
  const publish = async document => { copies.push(document); };
  const token = tests.reviewCopy();
  await tests.copy(token, publish);
  await tests.copy(token, publish);
  assert.ok(copies.length === 1 && copies[0] === safe);
  extra = 'invalid';
  await tests.previewReport();
  assert.ok(!view.report);
  extra = false;
  await tests.previewReport();
  const expired = tests.reviewCopy();
  assert.ok(expired);
  now += 30001;
  await tests.copy(expired, publish);
  assert.equal(copies.length, 1);
  await tests.previewReport();
  const revoked = tests.reviewCopy();
  assert.ok(revoked);
  assert.equal(JSON.parse(await channel(id, JSON.stringify({ op: 'clear', revision }))).phase, 'idle');
  await tests.copy(revoked, publish);
  assert.equal(copies.length, 1);
  assert.ok(!view.report);
  assert.deepEqual(readdirSync(dir).sort(), ['.tun-control', 'frames']);
  core.stop();
  current = randomUUID();
  open(current);
  await assert.rejects(channel(id, JSON.stringify(status)), /No current TUN channel/);
  await tests.attach(current);
  assert.equal(view.phase, 'idle');
});

test('CN37-F-HARMONYOS host N-API: private current TUN, consent, RAW headers, exclusive save and revoke', async t => {
  const { id, dir, fd, host, call, command, open } = await packetChannel(t);
  const path = join(dir, '.tun-control');
  assert.ok(lstatSync(path).isSocket() && (lstatSync(path).mode & 0o777) === 0o600);
  assert.equal(core.bindTunCapture(dir, randomUUID()), false);
  await assert.rejects(call(randomUUID(), JSON.stringify(status)), /No current TUN channel/);
  for (const data of [new ArrayBuffer(0), new ArrayBuffer(513), 'status']) {
    assert.throws(() => core.tunCapture(dir, id, data), /Invalid TUN command/);
  }
  const idle = command(status);
  assert.equal(idle.status, 'idle');
  let view;
  let now = 100;
  const page = new TunCapture(call, value => { view = value; }, () => now);
  assert.equal(begin(page), 0);
  await page.attach(id);
  assert.equal(view.phase, 'idle');
  const cancelled = begin(page);
  page.cancel(cancelled);
  await page.confirm(cancelled, id);
  const expired = begin(page);
  now += 30000;
  await page.confirm(expired, id);
  assert.ok(view.message.includes('过期'));
  await page.confirm(begin(page), randomUUID());
  assert.equal(command(status).status, 'idle');
  const accepted = begin(page);
  assert.ok(accepted && view.busy);
  await page.confirm(accepted, id);
  await page.confirm(accepted, id);
  assert.ok(view.phase === 'recording' && !view.busy && begin(page) === 0);
  const active = command(status);
  assert.ok(active.revision !== idle.revision && active.packets === 0);
  assert.equal(command({ op: 'stop', revision: idle.revision }).status, 'conflict');
  assert.equal(command({ op: 'export', revision: active.revision }).status, 'conflict');
  let forbidden = 0;
  const denied = async () => { forbidden++; return ''; };
  await page.save(denied, () => id, denied);
  assert.equal(forbidden, 0);
  const packet = frame();
  host.write(packet);
  for (let i = 0; i < 100 && !view.packets; i++) {
    await delay(10);
    await page.refresh();
  }
  assert.equal(view.packets, 1);
  await page.stop();
  assert.ok(view.phase === 'stopped' && view.packets === 1);
  const recording = command(status);
  const output = command({ op: 'export', revision: recording.revision });
  assert.equal(output.status, 'exported');
  const exposed = JSON.stringify(view) + core.snapshot();
  assert.ok(![active.revision, recording.revision, output.pcap_hex, 'pcap_hex'].some(value => exposed.includes(value)));
  assert.ok(![peer, port, id].some(value => JSON.stringify(view).includes(value)));
  const current = () => id;
  const choose = async () => 'file://' + dir;
  await page.save(async () => '', current, denied);
  assert.ok(view.message.includes('取消'));
  await page.save(choose, randomUUID, denied);
  assert.ok(view.message.includes('未确认'));
  assert.equal(forbidden, 0);
  let name, transferred, lease;
  await page.save(choose, current, async (folder, target, data, permit) => {
    lease = permit;
    verifyCaptureLease(await call(permit.session, JSON.stringify(status)), permit);
    assert.ok(folder === 'file://' + dir && /^ClashNext-TUN-\d+\.pcap$/.test(target));
    name = target;
    transferred = new Uint8Array(data);
    core.publishNodes(fd, name, data);
  });
  assert.ok(view.message.includes('已另存') && transferred.every(byte => byte === 0));
  const saved = readFileSync(join(dir, name));
  assert.ok(saved.toString('hex') === output.pcap_hex && saved.length === 68);
  assert.ok(saved.readUInt32LE(20) === 101 && saved.readUInt32LE(32) === 28 && saved.readUInt32LE(36) === packet.length);
  assert.ok(saved.subarray(40).equals(packet.subarray(0, 28)) && !saved.includes(packet.subarray(28)));
  assert.equal(lstatSync(join(dir, name)).mode & 0o777, 0o600);
  await page.save(choose, current, async (_, __, data) => core.publishNodes(fd, name, data));
  assert.ok(view.message.includes('未确认') && readFileSync(join(dir, name)).equals(saved));
  const extra = Buffer.concat([saved, packet.subarray(28)]);
  extra.writeUInt32LE(packet.length, 32);
  for (const hex of [saved.subarray(0, 66).toString('hex'), extra.toString('hex')]) {
    assert.throws(() => headerFile(JSON.stringify({ ...output, pcap_hex: hex }), 1));
  }
  await page.clear();
  assert.equal(view.phase, 'idle');
  assert.equal(command({ op: 'export', revision: recording.revision }).status, 'conflict');
  assert.throws(() => verifyCaptureLease(JSON.stringify(command(status)), lease));
  await page.save(denied, current, denied);
  await page.confirm(begin(page), id);
  host.write(packet);
  for (let i = 0; i < 100 && !view.packets; i++) {
    await delay(10);
    await page.refresh();
  }
  await page.stop();
  assert.ok(view.phase === 'stopped' && view.packets === 1);
  const pending = page.save(choose, current, denied);
  // Let the real export complete in native code but detach before its promise resumes.
  await Promise.resolve();
  await page.attach('');
  await pending;
  assert.ok(!view.phase && !view.busy && command(status).status === 'idle');
  assert.equal(forbidden, 0);
  await page.attach(id);
  const token = begin(page);
  const replacement = randomUUID();
  core.stop();
  assert.ok(!existsSync(path));
  open(replacement);
  await page.confirm(token, id);
  assert.ok(!view.phase && !view.busy);
  await page.attach(replacement);
  assert.equal(view.phase, 'idle');
  await assert.rejects(call(id, JSON.stringify(status)), /No current TUN channel/);
});

test('CN37-F-HARMONYOS host N-API: rejected filter, empty stop, stale review and late start cleanup', async t => {
  const { id, call, command } = await packetChannel(t);
  const idle = command(status);
  const grant = { op: 'start', revision: idle.revision, peer, port: Number(port), protocol: 'udp', direction: 'both' };
  for (const fields of [{ peer: 'example.test' }, { port: 0 }, { protocol: 'any' }, { direction: '*' }]) {
    assert.equal(command({ ...grant, ...fields }).status, 'invalid');
  }
  let view;
  const page = new TunCapture(call, value => { view = value; }, Date.now);
  await page.attach(id);
  const old = begin(page);
  assert.equal(command({ op: 'clear', revision: idle.revision }).status, 'idle');
  await page.confirm(old, id);
  assert.ok(!view.phase && !view.busy && command(status).status === 'idle');
  await page.refresh();
  await page.confirm(page.begin('2001:db8::1', '65535', 'tcp', 'in'), id);
  await page.stop();
  assert.ok(view.phase === 'stopped' && view.packets === 0);
  assert.equal(command({ op: 'export', revision: command(status).revision }).status, 'conflict');
  let picks = 0;
  await page.save(async () => { picks++; return ''; }, () => id, assert.fail);
  assert.equal(picks, 0);
  await page.clear();
  // The synchronous N-API exchange completed, but the UI has not yet received
  // its promise. Closing now must revoke just that returned recording.
  const late = page.confirm(begin(page), id);
  assert.equal(command(status).status, 'recording');
  await page.attach('');
  await late;
  assert.ok(!view.phase && !view.busy && command(status).status === 'idle');
  await page.attach(id);
  await page.confirm(begin(page), id);
  const refresh = page.refresh();
  await page.attach('');
  await refresh;
  assert.ok(!view.phase && command(status).status === 'idle');
});

function hostMemory(phase) {
  const rss = process.memoryUsage.rss();
  const peak = process.resourceUsage().maxRSS * 1024;
  assert.ok(rss > 0 && peak >= rss);
  console.log(`HOST_MEMORY linux-node-ohos-binding phase=${phase} rss_bytes=${rss} peak_rss_bytes=${peak}`);
}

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
  hostMemory('preview');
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
    hostMemory('prepared');
    const preparing = { session: 'host', phase: '正在连接', sampled: sample.sampled_unix_ms, guard };
    assert.equal(guardStatus(preparing, preparing.phase, '', preparing.sampled), '无有效采样');
  } finally {
    core.stop();
  }
  assert.throws(() => core.snapshot(), /Native result unavailable/);
  hostMemory('released');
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
