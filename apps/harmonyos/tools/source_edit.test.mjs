import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { registerHooks, stripTypeScriptTypes } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SourceEdit, ProfileSession, EDIT_LIMIT, verifiedLaunch, Selections, selectionScope,
  checkedSelection, SELECTION_LIMIT, unpackImport, editFailure, importModule, ModuleReview,
  readModules, RemoteModuleReview, reviewRewrites, RewriteReview } from '../entry/src/main/ets/SourceEdit.ts';
import { checkedRouting, DnsSettings, DNS_LIMIT, applyStatus, settingsFailure, SAVED_PENDING,
  SETTINGS_CONFLICT, OVERRIDES, LOG_LEVELS, checkedMtu, vpnObservation, vpnBlockMessage, launchFailure,
  stagedVpnBlock, preferenceSelection, PreferenceState } from '../entry/src/main/ets/DnsSettings.ts';
import { queryDns } from '../entry/src/main/ets/DnsQuery.ts';
import { validCaptureFilter } from '../entry/src/main/ets/TunCapture.ts';
import { cardDisplay, CardFrame, cardPolicy, GUARD_NOTICE, guardStatus, MAX_AGE, publicationPhase, releasePhase,
  vpnReply } from '../entry/src/main/ets/ConnectionState.ts';
import { CardRefresh } from '../entry/src/main/ets/widget/CardRefresh.ts';
import { SyncCredentials, SyncSlot, syncStatus } from '../entry/src/main/ets/SyncSlot.ts';
import { PreferenceCloud, SyncTarget } from '../entry/src/main/ets/PreferenceCloud.ts';
import { BackupDocuments, PreferenceDocuments } from '../entry/src/main/ets/BackupDocuments.ts';
import { certificateCurrent, LocalCertificate } from '../entry/src/main/ets/LocalCertificate.ts';
import { probeState, ProbeConsent, START_PROBES, STOP_PROBES } from '../entry/src/main/ets/HealthProbes.ts';
import { guardAction, guardOperation } from '../entry/src/main/ets/NetworkControls.ts';
import { NodeOptions, RECIPE_LABELS, RECIPE_OPS } from '../entry/src/main/ets/NodeLists.ts';
import { checkAddress, SubscriptionBody, SUBSCRIPTION_LIMIT, REFRESH_INTERVAL, Subscriptions } from '../entry/src/main/ets/Subscriptions.ts';
import { captureState, RequestInspector, requestDetail, requestReply, requestStatus,
  START_CAPTURE, STOP_CAPTURE } from '../entry/src/main/ets/RequestCapture.ts';
import { DailyWindow, DnsMatrix, TrafficChart, bytesLabel, speed, claimedRegion, exitState, hasEnhancements, historyNotice, hitRanking, matchesRule,
  pathLabel, ruleNumber, rulePolicies, successRate, trafficRing, DNS_ROUTES, lineMix, mapColor, pathColor,
  policyColor, protocolColor, protocolLabel, regionColor, routeSeries, dataPaint, terminalEnglish, terminalPaint } from '../entry/src/main/ets/DailyStats.ts';

test('CN37-F-HARMONYOS filter: one numeric unicast peer, strict port, transport and direction', () => {
  for (const peer of ['192.0.2.1', '::1', '2001:db8::a', '::ffff:192.0.2.1', '1:2:3:4:5:6:7:8']) {
    for (const direction of ['out', 'in', 'both']) {
      assert.ok(validCaptureFilter(peer, '1', 'udp', direction));
      assert.ok(validCaptureFilter(peer, '65535', 'tcp', direction));
    }
  }
  for (const peer of ['', '*', 'host.test', '0.0.0.0', '224.0.0.1', '255.255.255.255', '01.2.3.4', '1.2.3.256',
    '192.0.2.1/32', '::', 'ff02::1', '::1%eth0', '[::1]', '1:::1', '1::2::3', '1:2:3:4:5:6:7::8', '1:2:3:4']) {
    assert.ok(!validCaptureFilter(peer, '443', 'tcp', 'out'));
  }
  const peer = '192.0.2.1';
  for (const port of ['', '0', '-1', '01', '1.5', '65536', '1e2', '443 ', '80-81']) {
    assert.ok(!validCaptureFilter(peer, port, 'tcp', 'both'));
  }
  assert.ok(!validCaptureFilter(peer, '443', 'any', 'both'));
  assert.ok(!validCaptureFilter(peer, '443', 'udp', '*'));
});
const startOfSample = new Date(2026, 11, 23, 8, 20).getTime();
const sampledAt = new Date(2026, 11, 23, 10, 30).getTime();
const dailyCounters = {
  date: '2026-12-23', from_unix_ms: startOfSample, uploaded: 20, downloaded: 80,
  hourly: Array.from({ length: 24 }, (_, h) => ({ uploaded: h === 8 ? 20 : 0, downloaded: h === 10 ? 80 : 0 })),
  days: [{ date: '2026-12-17', uploaded: 1, downloaded: 2 }, { date: '2026-12-23', uploaded: 20, downloaded: 80 }],
  routes: [
    { policy: '视频', node: '新加坡 04', country_code: 'hk', uploaded: 10, downloaded: 40 },
    { policy: '视频', node: '日本 01', country_code: null, uploaded: 5, downloaded: 10 },
    { policy: '自动', node: '新加坡 04', country_code: 'HK', uploaded: 5, downloaded: 10 },
    { policy: null, node: 'DIRECT', country_code: null, uploaded: 0, downloaded: 10 }
  ]
};

test('history warnings distinguish session-only startup from a later failed save and clear on recovery', () => {
  assert.match(historyNotice(false, dailyCounters), /仅统计本次会话/);
  assert.match(historyNotice(true, { ...dailyCounters, persisted: false }), /未保存/);
  assert.equal(historyNotice(true, { ...dailyCounters, persisted: true }), '');
  assert.equal(historyNotice(true, dailyCounters), '');
});

test('daily totals and card rates share decimal units and distinguish zero from invalid intervals', () => {
  assert.deepEqual([0, 999, 1000, 1_000_000, 1_250_000_000].map(bytesLabel),
    ['0 B', '999 B', '1.00 KB', '1.00 MB', '1.25 GB']);
  const live = { sampled: 5000, phase: '已连接', policy: '规则', up: speed(9, 9, 2000), down: speed(17, 3017, 2000) };
  const display = cardDisplay(live, 5001);
  assert.deepEqual([display.up, display.down], ['0 B/s', '1.50 KB/s']);
  assert.equal(cardDisplay({ ...live, up: speed(0, 500_000, 500) }, 5001).up, '1.00 MB/s');
  for (const interval of [0, -1, NaN]) assert.equal(speed(1, 9, interval), '未采样');
  assert.equal(speed(25, 2, 1000), '未采样');
  assert.equal(speed(undefined, 2, 1000), '未采样');
});

test('traffic shares use the day, merge repeated routes and never guess an exit from the node or DIRECT', () => {
  const window = new DailyWindow(dailyCounters, sampledAt);
  const policy = trafficRing('policy', window);
  assert.match(policy.legend(), /08:20:00–10:30:00.*分母 100 B/);
  assert.deepEqual(policy.segments.map(s => [s.key, s.share]), [['视频', '65.0%'], ['', '20.0%'], ['自动', '15.0%']]);
  assert.equal(policy.segments.at(-1).end, 360);
  assert.deepEqual(trafficRing('exit', window).segments.map(s => [s.label, s.value]),
    [['香港', 65], ['出口未确认', 35]]);
  assert.equal(trafficRing('node', window).segments.find(s => s.key === '新加坡 04').value, 65);
  assert.equal(trafficRing('policy').total, undefined);
  const zero = trafficRing('policy', new DailyWindow(quietDay(dailyCounters.date, startOfSample), sampledAt));
  assert.equal(zero.total, 0);
  assert.deepEqual(zero.segments, []);
});

test('home shortcuts and page headings use full English labels for compact navigation keys', () => {
  assert.deepEqual(['POLICY', 'REQUESTS', 'RULES', 'DNS', 'NODES', 'SUBS', 'PROFILE', 'ENHANCE'].map(terminalEnglish),
    ['POLICIES', 'REQUESTS', 'RULES', 'DNS', 'NODES', 'SUBSCRIPTIONS', 'PROFILES', 'ENHANCE']);
});

function contrast(fg, bg) {
  const luminance = hex => {
    const [r, g, b] = hex.slice(1).match(/../g).map(pair => parseInt(pair, 16) / 255)
      .map(c => c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
    return r * 0.2126 + g * 0.7152 + b * 0.0722;
  };
  const a = luminance(fg), b = luminance(bg);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

test('CN69-71-HARMONYOS host: condition editor preserves false, unset and mixed-case multi-selection', () => {
  const options = new NodeOptions();
  const codes = ['hk', 'TW', 'sg', 'Jp', 'US', 'KR', 'GB', 'DE', 'CA', 'FR', 'AU', 'CN'];
  for (const op of ['keep', 'remove', 'set']) options.addStep(op);
  const [keep, remove, set] = options.steps;
  keep.regions = codes.join('， ');
  remove.endpointValid = 2;
  Object.assign(set, { regions: 'hk, JP', endpointValid: 1, setUdp: 2 });
  for (const label of ['地区旗帜', '按配置去重']) options.addStep(RECIPE_OPS[RECIPE_LABELS.indexOf(label)]);
  options.steps[3].remove = true;
  options.steps[4].keepLast = false;
  assert.equal(options.recipeIssue(), '');
  const saved = options.recipeDocument();
  assert.deepEqual(JSON.parse(saved).steps, [
    { op: 'keep', when: { regions: codes } }, { op: 'remove', when: { endpoint_valid: false } },
    { op: 'set', when: { regions: ['hk', 'JP'], endpoint_valid: true }, udp: false },
    { op: 'flag', remove: true }, { op: 'deduplicate', keep_last: false }
  ]);
  const replay = new NodeOptions();
  assert.equal(replay.loadRecipe(saved), '');
  assert.deepEqual(replay.steps.slice(0, 3).map(step => step.endpointValid), [0, 2, 1]);
  assert.equal(replay.steps[0].regions, codes.join(', '));
  for (const malformed of [saved.replace('"regions":', '"future":true,"regions":'),
    saved.replace('"endpoint_valid":false', '"endpoint_valid":"false"'), saved.replace('"hk"', '"ZZ"'),
    saved.replace('"remove":true', '"remove":true,"remove":false'), saved.replace('"keep_last":false', '"keep_last":0'),
    saved.replace('"keep_last":false', '"keep_last":false,"by":"server"')]) {
    assert.ok(replay.loadRecipe(malformed));
    assert.ok(replay.useRecipe && replay.recipeDocument() === saved);
  }
  for (const invalid of ['HK,', 'HK,,JP', 'HK，  ，jp', 'USA', 'UK', 'ſG', Array(33).fill('CN').join(',')]) {
    keep.regions = invalid;
    assert.match(options.recipeIssue(), /第 1 步.*地区代码/);
  }
});

for (const theme of ['base', 'dark']) {
  test(`CN69-71-HARMONYOS host: ${theme} contrast for node menus, selections and condition hints`, () => {
    const url = new URL(`../entry/src/main/resources/${theme}/element/color.json`, import.meta.url);
    const colors = Object.fromEntries(JSON.parse(readFileSync(url, 'utf8')).color.map(c => [c.name, c.value]));
    for (const surface of [colors.tint, colors.surface]) assert.ok(contrast(colors.ink, surface) >= 4.5);
    assert.ok(contrast(colors.command, colors.accent) >= 7);
    for (const surface of [colors.surface, colors.launch_bg]) assert.ok(contrast(colors.secondary, surface) >= 4.5);
  });

  test(`${theme}: an empty terminal has distinct, readable shortcuts and keeps focus legible`, () => {
    const url = new URL(`../entry/src/main/resources/${theme}/element/color.json`, import.meta.url);
    const colors = Object.fromEntries(JSON.parse(readFileSync(url, 'utf8')).color.map(c => [c.name, c.value]));
    const roles = ['POLICY', 'REQUESTS', 'RULES', 'DNS', 'NODES', 'SUBS', 'TRACE', 'DIAGNOSTICS'];
    const inks = roles.map(key => terminalPaint(key, colors));
    assert.deepEqual(inks, theme === 'base' ?
      ['#2256AE', '#006C71', '#954409', '#9E2058', '#176843', '#633DA9', '#795818', '#445668'] :
      ['#90B5FF', '#56D5D8', '#FFAA65', '#FF85B7', '#78DEAD', '#BEA3FF', '#E0BE82', '#B0C0D0']);
    for (const key of [...roles, 'HOME', 'ENHANCE', 'PROFILE', 'SETTINGS', 'TOOLS']) {
      const ink = terminalPaint(key, colors);
      assert.ok(contrast(ink, colors.surface) >= 4.5 && contrast(ink, colors.launch_bg) >= 4.5, key);
      const selected = terminalPaint(key, colors, true);
      assert.equal(selected, '#161616', `selected ${key}`);
      assert.ok(contrast(selected, colors.accent) >= 7, `focused ${key}`);
    }
    assert.deepEqual(['HOME', 'POLICY', 'REQUESTS', 'ENHANCE', 'PROFILE'].map(key => terminalPaint(key, colors)),
      [inks[1], inks[0], inks[1], inks[2], inks[5]]);
    assert.deepEqual(['TRAFFIC', 'SPEED', 'MITM', 'SETTINGS', 'TOOLS'].map(key => terminalPaint(key, colors)),
      [inks[1], inks[4], inks[3], inks[7], inks[7]]);
    assert.deepEqual([colors.command_up, colors.command_down], ['#FFAA65', '#56D5D8']);
    for (const ink of [colors.command_up, colors.command_down]) assert.ok(contrast(ink, colors.graphite) >= 4.5);
  });
}

test('policy keys keep their original case and UTF-16 units in daily bytes, rule hits and leaf-first requests', () => {
  const names = {
    teal: ['流媒体', 'Streaming'], magenta: ['AI 服务', 'AI', '𠮷', 'proxy'], orange: ['漏网之鱼', 'Final', 'A', '上海'],
    steel: ['节点选择', '代理', 'Proxy', 'PROXY', 'GLOBAL', 'Main'], mint: ['Office-3'], violet: ['自动选择', 'Auto'],
    sand: ['直连', 'DIRECT', 'Direct'], slate: ['Apple', 'REJECT', 'REJECT-DROP', '', '其他', '其他策略', '策略未记录', '策略未确认']
  };
  for (const [color, keys] of Object.entries(names)) {
    for (const key of keys) {
      assert.equal(policyColor(key), color, key);
      assert.equal(routeSeries(['DIRECT', '中转', key]), color, key);
      assert.equal(routeSeries([key]), color, key);
    }
  }
  assert.equal(routeSeries([]), 'slate');
  assert.equal(routeSeries(['REJECT-DROP', 'A']), 'slate');
  const daily = { ...dailyCounters, uploaded: 4, downloaded: 12, routes: [
    { policy: '𠮷', uploaded: 1, downloaded: 8 }, { policy: '', uploaded: 2, downloaded: 2 }, { uploaded: 1, downloaded: 2 }
  ] };
  assert.deepEqual(trafficRing('policy', new DailyWindow(daily, sampledAt)).segments.map(s => [s.label, s.value, s.color]),
    [['𠮷', 9, 'magenta'], ['其他策略', 7, 'slate']]);
  const grouped = rulePolicies(hitRanking({ 0: 9, 1: 1, 2: 2 }), { 0: 'A', 1: '' });
  assert.deepEqual(grouped.segments.map(s => [s.label, s.value, s.color]), [['A', 9, 'orange'], ['策略未确认', 3, 'slate']]);
});

test('protocol aliases ignore case and mainland China has its own series, not the unknown region', () => {
  for (const key of ['ss', 'SS2022', 'Shadowsocks', 'Shadowsocks 2022', 'SHADOWSOCKS-2022']) {
    assert.equal(protocolColor(key), 'teal', key);
  }
  assert.deepEqual(['VLESS', 'VLESS Reality', 'vless-reality', 'Trojan', 'HY2', 'Hysteria2', 'unknown'].map(protocolColor),
    ['violet', 'violet', 'violet', 'steel', 'orange', 'orange', 'slate']);
  assert.deepEqual(['CN', 'TW', 'US', 'KR', 'HK', 'JP', 'SG', 'DE', ''].map(regionColor),
    ['sand', 'teal', 'steel', 'magenta', 'orange', 'violet', 'mint', 'slate', 'slate']);
  assert.equal(regionColor(claimedRegion('中国大陆 01')), 'sand');
  assert.equal(regionColor('cn'), 'sand');
});

test('a populated snapshot keeps policy, protocol, path, exit and DNS colors distinct in both themes', () => {
  const policies = ['流媒体', '节点选择', 'DIRECT', 'Apple', 'AI 服务', '漏网之鱼', '自动选择'];
  const regions = ['TW', 'US', null, 'KR', 'HK', 'JP', 'SG'];
  const daily = { ...dailyCounters, uploaded: 7, downloaded: 28,
    routes: policies.map((policy, i) => ({ policy, country_code: regions[i], node: `节点 ${i}`, uploaded: 1, downloaded: i + 1 })) };
  const window = new DailyWindow(daily, sampledAt);
  const policy = trafficRing('policy', window);
  const exits = trafficRing('exit', window);
  const hits = rulePolicies(hitRanking(Object.fromEntries(policies.map((_, i) => [i, 7 - i]))), policies);
  assert.deepEqual(policy.segments.map(s => s.color), ['violet', 'orange', 'magenta', 'slate', 'sand', 'steel', 'teal']);
  assert.deepEqual(exits.segments.map(s => s.color), ['mint', 'violet', 'orange', 'magenta', 'slate', 'steel', 'teal']);
  for (const segment of policy.segments) {
    assert.equal(hits.segments.find(s => s.key === segment.key).color, segment.color);
    assert.equal(routeSeries(['叶节点', '中转', segment.key]), segment.color);
  }
  assert.equal(routeSeries(['REJECT', '流媒体']), 'slate');
  assert.equal(policyColor('REJECT'), 'slate');
  assert.deepEqual(['ss', 'trojan', 'vless', 'hysteria2', 'unknown'].map(protocolColor),
    ['teal', 'steel', 'violet', 'orange', 'slate']);
  assert.deepEqual(['metro', 'backbone', 'premium', 'international', 'entry', 'exit'].map(pathColor),
    ['sand', 'steel', 'teal', 'violet', 'ink', 'orange']);
  assert.equal(regionColor(claimedRegion('新加坡 04')), 'mint');
  assert.equal(mapColor('JP', '已核验'), 'violet');
  for (const state of ['已过期', '核验失败', '未核验']) assert.equal(mapColor('JP', state), 'slate');
  const matrix = new DnsMatrix({ proxy: { fake_ip: 12, cache: 4, blocked: 1, failed: 2 }, direct: { upstream: 2, local: 3 },
    tailnet: { cache: 3 } }, sampledAt);
  assert.deepEqual(matrix.ring.segments.map(s => s.color), ['magenta', 'teal', 'sand', 'steel', 'slate', 'orange']);
  assert.deepEqual(DNS_ROUTES.map(route => route.color), ['magenta', 'sand', 'mint']);
  const tones = new Set([...policy.segments, ...exits.segments, ...matrix.ring.segments].map(s => s.color));
  const order = ['teal', 'magenta', 'orange', 'steel', 'mint', 'violet', 'sand', 'slate'];
  assert.deepEqual(tones, new Set(order));
  for (const theme of ['base', 'dark']) {
    const url = new URL(`../entry/src/main/resources/${theme}/element/color.json`, import.meta.url);
    const colors = Object.fromEntries(JSON.parse(readFileSync(url, 'utf8')).color.map(c => [c.name, c.value]));
    const painted = order.map(tone => dataPaint(tone, colors));
    assert.equal(new Set([...tones].map(tone => dataPaint(tone, colors))).size, 8);
    assert.deepEqual(painted, theme === 'base' ?
      ['#1A9A9F', '#D2367A', '#D9701A', '#3E7BFA', '#2E9E68', '#8457F0', '#A88540', '#6E7A88'] :
      ['#2EC4C9', '#E64A8C', '#FF8A2A', '#5A8CFF', '#5BD69A', '#9B6BFF', '#C9A86A', '#7D8A99']);
  }
});

test('line mix only marks a silent tail interrupted and keeps subscription labels separate', () => {
  const paths = {
    a: { verdict: { kind: 'optimized' }, silent_hops: 1, silent_tail_from: null },
    b: { verdict: { kind: 'ordinary' }, silent_tail_from: 5 },
    c: { verdict: { kind: 'subscription' }, silent_tail_from: null }
  };
  assert.deepEqual(lineMix(paths, 5).map(row => [row.label, row.color, row.count]), [
    ['优化线路', 'teal', 1], ['订阅标注', 'violet', 1], ['探测中断', 'orange', 1], ['未探测', 'slate', 2]
  ]);
});

function quietDay(date, start) {
  return { date, from_unix_ms: start, uploaded: 0, downloaded: 0, routes: [],
    hourly: Array.from({ length: 24 }, () => ({ uploaded: 0, downloaded: 0 })), days: [{ date, uploaded: 0, downloaded: 0 }] };
}

test('hourly coverage, selection and spoken readings distinguish zero, missing and future; a sparse week stays sparse', () => {
  const window = new DailyWindow(dailyCounters, sampledAt);
  const hours = new TrafficChart(window, false);
  for (const [i, reading] of [[7, '07 时，未采样'], [11, '11 时，未到']]) {
    assert.equal(hours.bars[i].spoken(false), reading);
    assert.equal(hours.selection(hours.bars[i].key), null);
  }
  const rollback = quietDay('2026-12-23', startOfSample);
  rollback.observed_hours = (1 << 8) | (1 << 12);
  rollback.hourly[13].downloaded = 9;
  const shifted = new TrafficChart(new DailyWindow(rollback, sampledAt), false);
  assert.equal(shifted.bars[9].spoken(true), '09 时，未采样');
  assert.equal(shifted.bars[11].spoken(true), '11 时，未到');
  assert.equal(shifted.selection(shifted.bars[12].key).value, 0);
  assert.equal(shifted.selection(shifted.bars[13].key).value, 9);
  const resumed = new TrafficChart(new DailyWindow({ ...dailyCounters, observed_hours: (1 << 8) | (1 << 10) }, sampledAt), false);
  assert.equal(resumed.bars[9].spoken(false), '09 时，未采样');
  assert.equal(resumed.selection(hours.bars[9].key), null);
  assert.equal(resumed.selection(hours.bars[8].key).value, 20);
  assert.equal(resumed.bars[8].uploadHeight, resumed.bars[8].height);
  assert.equal(resumed.bars[10].uploadHeight, 0);
  const skewed = new TrafficChart(new DailyWindow({ ...dailyCounters,
    days: [{ date: dailyCounters.date, uploaded: 1, downloaded: 999 }] }, sampledAt), true);
  assert.equal(skewed.bars[0].uploadHeight, 1);
  assert.equal(skewed.bars[0].height, 104);
  assert.match(skewed.bars[0].spoken(true), /上传 1 B，下载 999 B/);
  const zero = hours.selection(hours.bars[9].key);
  assert.deepEqual(zero.pair, { uploaded: 0, downloaded: 0 });
  assert.equal(zero.spoken(true), '09 时，合计 0 B，上传 0 B，下载 0 B，已选中');
  assert.match(hours.bars[10].spoken(false), /10 时，快照所在时段，合计 80 B，上传 0 B，下载 80 B/);
  assert.match(hours.caption, /10 时.*80 B/);
  const week = new TrafficChart(window, true);
  assert.deepEqual(week.bars.map(b => [b.label, b.value]), [['12-17', 3], ['12-23', 100]]);
  assert.equal(week.caption, '已记录 2 天 │ 合计 103 B');
  assert.equal(week.selection(zero.key), null);
  assert.match(week.selection(week.bars[0].key).spoken(true), /^2026-12-17，合计 3 B，上传 1 B，下载 2 B，已选中$/);
  assert.equal(week.bars[1].current, true);
  assert.equal(new TrafficChart(new DailyWindow({ ...dailyCounters, days: [] }, sampledAt), true).caption, '未采样');
});

test('a selection follows fresh counters, not a stale object, another day or a lost sampling interval', () => {
  const day = quietDay('2026-12-23', startOfSample);
  const initial = new TrafficChart(new DailyWindow(day, sampledAt), false);
  assert.equal(initial.caption, '统计时段内暂无流量');
  const key = initial.bars[10].key;
  const fresh = new TrafficChart(new DailyWindow(dailyCounters, sampledAt + 1000), false);
  assert.match(fresh.selection(key).spoken(true), /合计 80 B，上传 0 B，下载 80 B，已选中$/);
  const earlier = new TrafficChart(new DailyWindow(day, startOfSample), false);
  assert.equal(earlier.selection(key), null);
  assert.match(earlier.bars[8].spoken(false), /合计 0 B，上传 0 B，下载 0 B$/);
  const tomorrow = new Date(2026, 11, 24, 10).getTime();
  const next = new TrafficChart(new DailyWindow(quietDay('2026-12-24', tomorrow), tomorrow), false);
  assert.equal(next.bars[10].covered, true);
  assert.equal(next.selection(key), null);
});

test('inclusive millisecond boundaries apply to all rings; a missing or reversed endpoint cannot measure a zero', () => {
  const start = new Date(2026, 11, 23, 8, 59, 59, 999).getTime();
  const day = { ...quietDay('2026-12-23', start), persisted: false };
  const window = new DailyWindow(day, start + 1);
  assert.equal(window.label, '2026-12-23 08:59:59–09:00:00 │ 最新统计未保存');
  assert.deepEqual([7, 8, 9, 10].map(i => window.hour(i, 0)), ['未采样', '已采样', '已采样', '未到']);
  assert.equal(new TrafficChart(window, true).caption, '已记录 1 天 │ 合计 0 B');
  for (const end of [start - 1, new Date(2026, 11, 24, 10).getTime(), 0, undefined, NaN]) {
    const invalid = new DailyWindow(day, end);
    const hours = new TrafficChart(invalid, false);
    assert.equal(hours.caption, '未采样');
    assert.ok(hours.bars.every(bar => !bar.current && bar.state === '未采样'));
    assert.equal(new TrafficChart(invalid, true).caption, '未采样');
    for (const kind of ['policy', 'node', 'exit']) {
      const ring = trafficRing(kind, invalid);
      assert.equal(ring.total, undefined);
      assert.match(ring.legend(), /08:59:59–未采样.*最新统计未保存/);
    }
  }
  for (const from of [undefined, 0, new Date(2026, 11, 22, 8).getTime()]) {
    const missing = new DailyWindow({ ...day, from_unix_ms: from }, sampledAt);
    assert.match(missing.label, /未采样–10:30:00/);
    assert.equal(missing.hour(10, 0), '未采样');
    assert.equal(missing.hour(11, 0), '未到');
    assert.equal(missing.total, undefined);
  }
});

test('clock changes retain real bytes outside the inferred window and explicit historical zero days', () => {
  for (const end of [startOfSample - 1, startOfSample, new Date(2026, 11, 24, 10).getTime()]) {
    const window = new DailyWindow(dailyCounters, end);
    const hours = new TrafficChart(window, false);
    assert.match(hours.selection(hours.bars[10].key).spoken(true), /合计 80 B，上传 0 B，下载 80 B，已选中$/);
    assert.match(hours.caption, /10 时.*80 B/);
    assert.equal(trafficRing('policy', window).segments[0].value, 65);
  }
  const day = quietDay('2026-12-23', startOfSample);
  day.days.unshift({ date: '2026-12-19', uploaded: 0, downloaded: 0 });
  const window = new DailyWindow(day, startOfSample - 1);
  const sparse = new TrafficChart(window, true);
  assert.equal(window.daySpoken(day.days[0]), '2026-12-19，合计 0 B，上传 0 B，下载 0 B');
  assert.equal(window.daySpoken(day.days[1]), '2026-12-23，未采样');
  assert.equal(sparse.caption, '已记录 1 天 │ 合计 0 B');
  assert.equal(sparse.selection(sparse.bars[1].key), null);
  assert.match(sparse.selection(sparse.bars[0].key).spoken(true), /合计 0 B，上传 0 B，下载 0 B，已选中$/);
});

test('local calendar boundaries, skipped spring hours and repeated autumn hours use elapsed time', () => {
  const previous = process.env.TZ;
  try {
    process.env.TZ = 'Asia/Kathmandu';
    const midnight = Date.parse('2026-12-22T18:15:00Z');
    const day = quietDay('2026-12-23', midnight);
    assert.equal(new DailyWindow(day, midnight).label, '2026-12-23 00:00:00–00:00:00');
    assert.equal(new DailyWindow(day, midnight + 86400000 - 1).hour(23, 0), '已采样');
    assert.equal(new DailyWindow(day, midnight + 86400000).hour(23, 0), '未采样');
    process.env.TZ = 'America/Los_Angeles';
    const spring = Date.parse('2026-03-08T09:59:59.999Z');
    const skipped = new DailyWindow(quietDay('2026-03-08', spring), spring + 1);
    assert.equal(skipped.label, '2026-03-08 01:59:59–03:00:00');
    assert.deepEqual([1, 2, 3, 4].map(i => skipped.hour(i, 0)), ['已采样', '未采样', '已采样', '未到']);
    assert.equal(skipped.hour(2, 1), '已采样');
    const autumn = Date.parse('2026-11-01T08:50:00Z');
    const repeated = new DailyWindow(quietDay('2026-11-01', autumn), autumn + 1200000);
    assert.equal(repeated.label, '2026-11-01 01:50:00–01:10:00');
    assert.deepEqual([0, 1, 2].map(i => repeated.hour(i, 0)), ['未采样', '已采样', '未到']);
  } finally {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  }
});

test('DNS counts each final result once and keeps missing cells, cache zeros and static hosts separate', () => {
  const matrix = new DnsMatrix({ proxy: { cache: 0, fake_ip: 3, failed: 2 }, direct: { cache: 3, local: 1 },
    tailnet: { upstream: 1 } }, sampledAt);
  assert.deepEqual(matrix.routes, [5, 4, 1]);
  assert.deepEqual(matrix.rows.find(row => row.label === '缓存').cells, [0, 3, undefined]);
  assert.equal(matrix.rows.find(row => row.label === '规则拦截').total, undefined);
  assert.equal(matrix.ring.total, 10);
  assert.equal(matrix.cacheRate, '30.0%');
  assert.equal(matrix.ring.segments.find(s => s.key === 'local').share, '10.0%');
  assert.equal(new DnsMatrix().ring.total, undefined);
  const quiet = new DnsMatrix({ direct: { cache: 0 } }, sampledAt);
  assert.equal(quiet.ring.total, 0);
  assert.deepEqual(quiet.ring.segments, []);
  assert.equal(quiet.cacheRate, '未采样');
});

test('rule drill uses the recorded index, including zero, without restoring stripped request fields', () => {
  assert.deepEqual(hitRanking({ 3: 0, 12: 9, 0: 9, 1: 2 }).map(hit => ruleNumber(hit.index)), ['No.01', 'No.13', 'No.02']);
  assert.equal(matchesRule(0, 'DIRECT', 0), true);
  assert.equal(matchesRule(0, 'MATCH[0]', 1), false);
  assert.equal(matchesRule(1, 'DOMAIN[10]'), false);
  assert.equal(matchesRule(1, 'DOMAIN[1]'), true);
  assert.equal(matchesRule(1, 'GLOBAL'), false);
  assert.equal(matchesRule(-1, ''), true);
  const policies = rulePolicies(hitRanking({ 0: 9, 1: 1, 2: 2 }), { 0: 'A', 2: 'A' });
  assert.deepEqual(policies.segments.map(s => [s.label, s.value]), [['A', 11], ['策略未确认', 1]]);
});

test('health marks measured zero, expiry and newer failures distinctly; ambiguous names cannot imply a mismatch', () => {
  const observation = { observed_unix_ms: sampledAt };
  assert.equal(exitState(observation, null, sampledAt), '已核验');
  assert.equal(exitState(observation, null, sampledAt + 86400000), '已过期');
  assert.equal(exitState(null, sampledAt, sampledAt), '核验失败');
  assert.equal(exitState(null, null, sampledAt), '未核验');
  assert.equal(claimedRegion('新加坡 04'), 'SG');
  assert.equal(claimedRegion('新加坡 → 香港'), '');
  assert.equal(successRate(null), '未采样');
  assert.equal(successRate(0), '0.0%');
  assert.equal(successRate(975000), '97.5%');
  assert.equal(pathLabel(undefined), '未探测');
  assert.match(pathLabel({ hops: 4, segments: [{ asn: 4134 }], verdict: { kind: 'subscription', label: 'IEPL' } }),
    /4 跳.*AS4134.*订阅标注 IEPL/);
});

// Load the extension's actual snapshot projection without the SDK. Live.ets is plain
// TypeScript with ArkTS's extensionless local imports. Scope the hooks to that file.
async function loadLive() {
  const live = new URL('../entry/src/main/ets/Live.ets', import.meta.url);
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      return next(context.parentURL === live.href && specifier.startsWith('./') ? specifier + '.ts' : specifier, context);
    },
    load(url, context, next) {
      if (url !== live.href) return next(url, context);
      return { format: 'module', source: stripTypeScriptTypes(readFileSync(live, 'utf8')), shortCircuit: true };
    }
  });
  try { return await import(live.href); } finally { hooks.deregister(); }
}
const { project, describeRoute, homePolicyGroup, matchingMembers, matchingNodes, memberGrid, memberWidth, availability } = await loadLive();

function guardHeartbeat(fields, schema_version = 3) {
  const snapshot = { schema_version, origin: 'live_runtime', status: 'ok', sampled_unix_ms: sampledAt,
    takeover: { tun_active: true, dns_enabled: true, proxy_listening: true, ...fields },
    mode: 'direct', groups: {}, group_order: [], nodes: {}, connections: [], counts: { active_connections: 0 },
    rule_count: 8, traffic: { bytes_uploaded: 42, bytes_downloaded: 84 } };
  const view = project(snapshot, 'vpn-session', '', '');
  view.startedAt = sampledAt - 1000;
  return JSON.parse(JSON.stringify(view));
}

test('CN55-56-76-HARMONYOS interaction: only a blocked guard offers reset; no pool inference or unsafe DNS text', () => {
  assert.equal(guardOperation('blocked'), 'reset');
  assert.equal(guardAction('blocked'), '解除阻断并保留待命');
  assert.equal(guardOperation('armed'), 'disarm');
  assert.equal(guardOperation('off'), 'arm');
  assert.equal(guardOperation(undefined), '');
  const fake_ip_pool = { used: 1, capacity: 16 };
  for (const dns_mode of [null, undefined, 1, 'invalid-private-value', ['fake-ip']]) {
    const view = guardHeartbeat({ dns_mode, fake_ip_pool, sniff_enabled: 'true' });
    assert.equal(view.currentDns, undefined);
    assert.equal(view.sniffEnabled, undefined);
    assert.ok(!JSON.stringify(view).includes('invalid-private-value'));
  }
  assert.equal(guardHeartbeat({ dns_mode: 'redir-host', fake_ip_pool }).currentDns, 'Redir-Host');
  assert.equal(guardHeartbeat({ dns_mode: 'fake-ip' }).currentDns, 'Fake-IP');
  assert.equal(guardHeartbeat({ dns_enabled: false, dns_mode: 'fake-ip' }).currentDns, '未启用');
  const detached = guardHeartbeat({ tun_active: false, dns_mode: 'fake-ip', sniff_enabled: true });
  assert.equal(detached.currentDns, undefined);
  assert.equal(detached.sniffEnabled, undefined);
});

test('CN26-37-39-HARMONYOS VPN projection: two strict booleans, DIRECT blocked despite a listening port', () => {
  for (const schema of [2, 3]) {
    for (const [kill_switch, kill_switch_tripped, expected] of [
      [false, false, '未开启'], [true, false, '已开启，尚未阻断'], [true, true, '已阻断'],
      [false, true, '状态未确认'], [undefined, undefined, '状态未确认'], [undefined, false, '状态未确认'],
      [true, undefined, '状态未确认'], [false, undefined, '状态未确认'], ['false', false, '状态未确认'],
      [true, 'true', '状态未确认'], [0, false, '状态未确认'], [true, 1, '状态未确认'],
      [null, false, '状态未确认'], [true, null, '状态未确认'], [[], false, '状态未确认'], [true, {}, '状态未确认']
    ]) {
      const view = guardHeartbeat({ kill_switch, kill_switch_tripped }, schema);
      assert.equal(guardStatus(view, '已连接', '', sampledAt), expected);
      assert.equal(CardFrame.forSample(view, sampledAt).blocked, expected === '已阻断');
      assert.deepEqual([view.mode, view.rules, view.uploaded, view.downloaded], ['direct', 8, 42, 84]);
      assert.equal(view.takeover, undefined);
      if (expected === '状态未确认') assert.equal(view.guard, undefined);
    }
  }
  assert.match(GUARD_NOTICE, /本内核.*直连.*已阻断.*排除故障.*手动重置/);
});

test('CN26-37-39-HARMONYOS guard: preparation, relaunch, expiry, teardown and error precedence', () => {
  const live = guardHeartbeat({ kill_switch: true, kill_switch_tripped: true });
  const read = (view, now = sampledAt) => guardStatus(view, '已连接', '', now);
  assert.equal(read(live, sampledAt + MAX_AGE), '已阻断');
  assert.equal(read(live, sampledAt + MAX_AGE + 1), '无有效采样');
  assert.equal(read(live, sampledAt - 1), '无有效采样');
  assert.equal(read(null), '无有效采样');
  for (const change of [{ startedAt: undefined }, { startedAt: sampledAt + 1 }, { session: '' }, { phase: '正在断开' }]) {
    assert.equal(read({ ...live, ...change }), '无有效采样');
  }
  assert.equal(guardStatus(live, '已连接', '正在连接', sampledAt), '无有效采样');
  assert.equal(guardStatus(live, '已连接', '正在断开', sampledAt), '已阻断');
  assert.equal(guardStatus(live, '未连接', '', sampledAt), '未连接');
  assert.equal(guardStatus(null, '未连接', '', sampledAt), '未连接');
  assert.equal(guardStatus(null, '状态未确认', '', sampledAt), '无有效采样');
  assert.equal(read(guardHeartbeat({ kill_switch: true, kill_switch_tripped: false })), '已开启，尚未阻断');
  assert.equal(read(guardHeartbeat({})), '状态未确认');
  assert.match(vpnObservation('', false, { ...live, mtu: 1500 }, true, true), /内核已阻断.*1500/);
  assert.match(vpnObservation('正在断开', false, live, true, true), /正在断开.*等待系统确认/);
  assert.match(vpnObservation('', true, live, true, true), /请求失败或超时/);
});

test('CN26-37-39-HARMONYOS service card: a blocked heartbeat expires and cannot override lifecycle results', () => {
  const live = guardHeartbeat({ kill_switch: true, kill_switch_tripped: true });
  const frame = { ...CardFrame.forSample(live, sampledAt), rules: live.rules, policy: '直连', up: '1 B/s', down: '2 B/s' };
  const last = cardDisplay(JSON.parse(JSON.stringify(frame)), sampledAt + MAX_AGE);
  assert.equal(last.phase, '内核已阻断');
  assert.deepEqual([last.policy, last.up, last.down, last.ruleCount], ['未采样', '未采样', '未采样', '8']);
  assert.equal(last.validUntil, sampledAt + MAX_AGE);
  assert.equal(cardDisplay(frame, sampledAt + MAX_AGE + 1).phase, '采样已过期');
  assert.equal(cardDisplay(frame, sampledAt, true).phase, '读取失败');
  for (const phase of ['未连接', '正在连接', '正在断开', '断开失败', '连接失败']) {
    assert.equal(cardDisplay({ ...frame, phase }, sampledAt).phase, phase);
  }
  for (const blocked of [false, undefined, 'true', 1]) {
    assert.equal(cardDisplay({ ...frame, blocked }, sampledAt).phase, '已连接');
  }
});

test('Home and the card follow rule groups, never a synthetic GLOBAL or a stale group from another mode', () => {
  const group = name => ({ name, kind: 'select', all: ['DIRECT'], now: 'DIRECT' });
  const view = published({}, { GLOBAL: group('GLOBAL'), 'Office-3': group('Office-3'), A: group('A') });
  assert.equal(homePolicyGroup(view).name, 'Office-3');
  view.groups.push(group('节点选择'));
  assert.equal(homePolicyGroup(view).name, '节点选择');
  assert.equal(homePolicyGroup({ ...view, mode: 'global' }).name, 'GLOBAL');
  assert.equal(homePolicyGroup({ ...view, mode: 'global', groups: [group('节点选择')] }), undefined);
  assert.equal(homePolicyGroup({ ...view, mode: 'direct' }), undefined);
  view.groups = [group('GLOBAL')];
  assert.equal(homePolicyGroup(view), undefined);
  view.groups.push(group('global'));
  assert.equal(homePolicyGroup(view).name, 'global');
});

test('live route descriptions format known protocols and actions but preserve proxy and group names', () => {
  assert.deepEqual(['ss', 'trojan', 'vmess', 'wireguard', 'MyLink', 'constructor'].map(protocolLabel),
    ['SS', 'Trojan', 'VMess', 'WireGuard', 'MyLink', 'constructor']);
  const trace = { schema_version: 3, origin: 'live_runtime', status: 'ok', input: { connection_id: 12 },
    dns_step: { status: 'numeric_ip' }, rule_step: { kind: null, status: 'bypassed_by_mode', target: 'DIRECT' },
    group_hops: [], outbound_chain: [], final_action: 'direct' };
  assert.equal(describeRoute(JSON.stringify(trace), 12), 'DNS / IP 地址\n规则 / 按路由模式跳过 → DIRECT\n最终动作 / 直连');
  const proxied = { ...trace, rule_step: { kind: 'MATCH', status: 'matched', target: 'rule' },
    group_hops: [{ group: 'rule', selected: 'global' }], outbound_chain: [{ node: 'global', protocol: 'ss' }], final_action: 'proxy' };
  assert.equal(describeRoute(JSON.stringify(proxied), 12), 'DNS / IP 地址\n规则 / MATCH → rule\nrule → global\nglobal / SS\n最终动作 / 代理');
  const cached = { ...trace, dns_step: { status: 'fake_ip_cached' }, rule_step: { status: 'needs_address' }, final_action: null };
  assert.equal(describeRoute(JSON.stringify(cached), 12), 'DNS / 已缓存 Fake-IP\n规则 / 需要解析 IP → —\n最终动作 / —');
});

function exitNode(code, observed = sampledAt, failed = null) {
  return { protocol: 'ss', active_connections: 0, success_count: 0, failure_count: 0, last_error: null,
    exit_failed_unix_ms: failed, exit_observation: observed === null ? null : {
      exit_ip: '192.0.2.8', asn: 'AS64500', country_code: code, observed_unix_ms: observed
    } };
}

function published(nodes, groups = {}, connections = []) {
  const view = project({ schema_version: 3, sampled_unix_ms: sampledAt, mode: 'rule', nodes,
    groups, group_order: Object.keys(groups), connections, takeover: {}, counts: { active_connections: connections.length },
    traffic: { daily: dailyCounters } }, 'session', '', '');
  return JSON.parse(JSON.stringify(view));
}

test('node availability needs route evidence, counts shared nodes once and keeps an independent exit failure', () => {
  const idle = { ...exitNode(null, null), healthy: true, handshake_rtt_ms: 0, last_sample_unix_ms: sampledAt };
  const failedExit = { ...exitNode(null, null, sampledAt), healthy: true };
  const fresh = published({ idle, failedExit, verified: { ...exitNode('jp'), healthy: true } });
  assert.equal(fresh.availableCount, undefined);
  assert.deepEqual(fresh.ungrouped.map(availability), ['未采样', '未采样', '未采样']);
  const timeout = { ...idle, healthy: false, failure_count: 1, probe_rtt_ms: 1, last_rtt_ms: 1, last_error: 'timed_out' };
  assert.equal(published({ timeout, idle }).availableCount, 0);
  const group = { name: 'Office', all: ['timeout', 'zero', 'DIRECT'], now: 'zero', kind: 'select' };
  const mixed = published({ timeout, zero: { ...failedExit, probe_rtt_ms: 0 },
    passive: { ...idle, last_rtt_ms: 0 }, connected: { ...idle, success_count: 1 },
    failed: { ...idle, healthy: false, failure_count: 1 }, idle }, { Office: group, GLOBAL: { ...group, name: 'GLOBAL' } });
  assert.deepEqual([mixed.availableCount, mixed.nodeCount], [3, 6]);
  const [zero, expired, passive, connected, failed] = matchingNodes(mixed, '', true, '', false);
  assert.deepEqual([zero.name, zero.probe, availability(zero), zero.verified, zero.samples], ['zero', 0, '可用', '核验失败', undefined]);
  assert.deepEqual([expired.name, expired.probe, expired.latest, availability(expired)], ['timeout', null, 1, '不可用（超时）']);
  assert.deepEqual([passive.latest, passive.probe, availability(passive), availability(connected), availability(failed)],
    [0, null, '可用', '可用', '不可用']);
});

test('enlarged member layouts follow the system until chosen and fit the measured reading pane', () => {
  assert.deepEqual([1, 1.2, 1.5, 1].map(scale => memberGrid(scale, null, false)), [true, true, false, true]);
  assert.equal(memberGrid(1.5, true, false), true);
  assert.equal(memberGrid(1, false, false), false);
  assert.equal(memberGrid(1.5, false, true), true);
  for (const pane of [328, 358, 398]) {
    assert.equal(memberWidth(pane, 1, 5, true, false), '33.333%');
    assert.equal(memberWidth(pane, 1, 5, true, true), '66.666%');
    assert.equal(memberWidth(pane, 1.5, 5, true, false), '100%');
    assert.equal(memberWidth(pane, 1.5, 5, true, true), '100%');
  }
  assert.equal(memberWidth(535, 1.5, 2, true, false), '100%');
  assert.equal(memberWidth(536, 1.5, 2, true, false), '50%');
  assert.equal(memberWidth(688, 1.5, 1, true, false), '100%');
  assert.equal(memberWidth(688, 1.5, 5, true, true), '100%');
  assert.equal(memberWidth(688, 1, 5, false, false), '100%');
});

test('node search separates declared and current regions and sorts zero before timed out readings', () => {
  const members = published({
    '新加坡 04': { ...exitNode('jp'), probe_rtt_ms: 20 },
    '中转': { ...exitNode('hk'), probe_rtt_ms: 0 },
    '日本 / 香港': { ...exitNode('de', sampledAt - 86400000), protocol: 'naive', probe_rtt_ms: 1, last_error: 'timed_out' }
  }).ungrouped;
  const group = { name: '办公', kind: 'select', now: '中转', members };
  const names = (q, filter = '') => matchingMembers(group, q, true, filter).map(m => m.name);
  assert.deepEqual(names('  jP ', 'mismatch'), ['新加坡 04']);
  assert.deepEqual(names('sg'), ['新加坡 04']);
  assert.deepEqual(names('香港', 'unknown'), ['日本 / 香港']);
  assert.deepEqual(names('hk', 'unknown'), []);
  assert.deepEqual(names('de'), []);
  assert.deepEqual(names('NaïveProxy', 'timeout'), ['日本 / 香港']);
  assert.deepEqual(names('办公'), ['中转', '新加坡 04', '日本 / 香港']);
  assert.deepEqual(members.map(m => m.probe), [20, 0, null]);
});
test('node results count shared members once and clearing a search retains timeout and RTT order', () => {
  const group = name => ({ name, kind: 'select', all: ['中转', '新加坡 04', 'DIRECT'], now: '中转' });
  const view = published({
    '新加坡 04': { ...exitNode('jp'), probe_rtt_ms: 20 },
    '中转': { ...exitNode('hk'), probe_rtt_ms: 0 },
    '备用': { ...exitNode('de', sampledAt - 86400000), protocol: 'http', last_error: 'timed_out' }
  }, { GLOBAL: group('GLOBAL'), Office: group('Office') });
  const results = (q, filter = '', map = false) => matchingNodes(view, q, true, filter, map).map(m => m.name);
  assert.equal(view.nodeCount, 3);
  assert.deepEqual(results('Office'), []);
  assert.deepEqual(results('  jP '), ['新加坡 04']);
  assert.deepEqual(results('jP', 'timeout'), []);
  assert.deepEqual(results('', 'timeout'), ['备用']);
  assert.deepEqual(results(' hTtP ', 'unknown'), ['备用']);
  assert.deepEqual(results(' ', '', true), ['新加坡 04', '中转', '备用']);
  assert.deepEqual(results(''), ['中转', '新加坡 04', '备用']);
});

test('node publication discards future evidence before deciding failures, expiry and the measured color', () => {
  const day = 86400000;
  for (const [observed, failed, expected] of [
    [null, null, '未核验'], [null, 1, '未核验'], [null, 0, '核验失败'],
    [1, null, '未核验'], [1, -1, '核验失败'], [1, 1, '未核验'],
    [-1, -1, '核验失败'], [-1, 0, '核验失败'], [-day, 0, '核验失败'],
    [-day, -day - 1, '已过期'], [-day - 1, null, '已过期'],
    [-day + 1, -day, '已核验'], [0, 1, '已核验']
  ]) {
    const at = offset => offset === null ? null : sampledAt + offset;
    const view = published({ '新加坡 04': exitNode('jp', at(observed), at(failed)) });
    const [node] = view.ungrouped;
    assert.equal(node.verified, expected, `observed=${observed} failed=${failed}`);
    const current = expected === '已核验';
    assert.equal(node.claimed, 'SG');
    assert.equal(node.measured, current ? 'JP' : undefined);
    assert.equal(node.mismatch, current ? true : undefined);
    assert.equal(mapColor(node.measured ?? '', node.verified), current ? 'violet' : 'slate');
    assert.deepEqual([view.verifiedCount, view.comparedCount, view.mismatchCount], current ? [1, 1, 1] : [0, 0, undefined]);
    if (!current) assert.doesNotMatch(node.exit ?? '', /192\.0\.2\.8|AS64500|日本/);
    if (expected === '已过期') {
      assert.match(node.exit, /历史/);
      assert.ok(node.exit.includes(new Date(at(observed)).toISOString()));
    }
    if (expected === '核验失败') assert.equal(node.exit, new Date(at(failed)).toISOString());
    if (expected === '未核验') assert.equal(node.exit, undefined);
  }
});

test('a verified IP with an unknown country cannot establish a match, a mismatch or a zero mismatch count', () => {
  for (const code of [null, '', ' ', ' xx ', 'Zz', 'J', 'JPN', 'J1', 'ＪＰ', 'ß', 'ıT']) {
    const view = published({ '香港 01': exitNode(code) });
    const [node] = view.ungrouped;
    assert.match(node.exit, /地区未知.*192\.0\.2\.8/);
    assert.equal(node.measured, undefined);
    assert.equal(node.mismatch, undefined);
    assert.deepEqual([view.verifiedCount, view.comparedCount, view.mismatchCount], [1, 0, undefined]);
  }
  const matching = published({ '中国大陆 CN 01': exitNode(' cn ') });
  assert.equal(matching.ungrouped[0].mismatch, false);
  assert.equal(matching.mismatchCount, 0);
});

test('only a unique claim is comparable, including aliases and fresh country codes outside the named palette', () => {
  const names = { 香港: 'HK', 台湾: 'TW', 日本: 'JP', 韩国: 'KR', 新加坡: 'SG', 美国: 'US', 英国: 'GB', 德国: 'DE', 中国大陆: 'CN' };
  for (const [name, code] of Object.entries(names)) {
    assert.equal(claimedRegion(`${name} 01`), code);
    assert.equal(claimedRegion(`线路-${code.toLowerCase()}02`), code);
    assert.equal(claimedRegion(`${name} → ${code === 'US' ? '中国大陆' : '美国'}`), '');
  }
  const group = { kind: 'select', now: '新加坡 04', all: ['新加坡 04', '日本 → 香港', 'DIRECT'] };
  const view = published({ '新加坡 04': exitNode(' fr '), '日本 → 香港': exitNode('JP'), '线路 03': exitNode('KR'),
    '美国 01': exitNode('us') }, { A: { ...group, name: 'A' }, B: { ...group, name: 'B' } });
  assert.deepEqual([view.nodeCount, view.verifiedCount, view.comparedCount, view.mismatchCount], [4, 4, 2, 1]);
  const [mismatch, ambiguous, direct] = view.groups[0].members;
  assert.equal(mismatch.measured, 'FR');
  assert.match(mismatch.exit, /^FR /);
  assert.equal(mismatch.mismatch, true);
  assert.equal(ambiguous.measured, 'JP');
  assert.equal(ambiguous.mismatch, undefined);
  assert.equal(mapColor(ambiguous.measured, ambiguous.verified), 'violet');
  assert.equal(direct.verified, undefined);
  assert.equal(view.ungrouped[0].mismatch, undefined);
});

test('a failed node recheck does not rewrite the established connection or the day’s route attribution', () => {
  const node = exitNode('HK', sampledAt - 86400000, sampledAt);
  const view = published({ '新加坡 04': node }, {}, [{ id: 1, chains: ['新加坡 04', '视频'], exit_observation: node.exit_observation }]);
  assert.equal(view.ungrouped[0].verified, '核验失败');
  assert.equal(view.connections[0].measured, 'HK');
  assert.match(view.connections[0].exit, /香港.*192\.0\.2\.8/);
  assert.deepEqual(trafficRing('exit', new DailyWindow(view.daily, view.sampled)).segments.map(s => [s.label, s.value]),
    [['香港', 65], ['出口未确认', 35]]);
});

test('an unrelated runtime capability never adds an enhancement tab', () => {
  const disabled = { modules: false, rewrite: false, scripts: false, mitm: false, requests: true };
  assert.equal(hasEnhancements(undefined), false);
  assert.equal(hasEnhancements(disabled), false);
  for (const flag of ['modules', 'rewrite', 'scripts', 'mitm']) assert.equal(hasEnhancements({ ...disabled, [flag]: true }), true);
});

test('card policy uses the running mode and keeps credentials and network addresses off the desktop', () => {
  assert.equal(cardPolicy('direct', '节点选择', 'unused'), '直连');
  assert.equal(cardPolicy('rule', '节点选择', '自动选择'), '规则 / 节点选择→自动选择');
  assert.equal(cardPolicy('global', '', ''), '全局');
  assert.equal(cardPolicy('follow', '节点选择', 'unused'), '未采样');
  for (const sensitive of ['https://private.example/key', 'alice:secret', '192.0.2.1', '2001:db8::1', 'A\n已连接']) {
    assert.equal(cardPolicy('rule', '组', sensitive), '规则 / 组→已隐藏');
    const legacy = { sampled: 123, phase: '已连接', policy: sensitive, up: sensitive, down: '0 B/s' };
    const display = cardDisplay(legacy, 124);
    assert.deepEqual([display.policy, display.up, display.down], ['已隐藏', '未采样', '0 B/s']);
    assert.equal(JSON.stringify(display).includes(sensitive), false);
  }
});

test('wide card restores only sampled aggregate counts and clears them on every non-live transition', () => {
  const sample = { sampled: 100000, phase: '已连接', policy: '直连', up: '0 B/s', down: '2.5 MiB/s',
    active: 0, rules: 52, groups: 2, nodes: 17, connections: [{ host: 'secret' }], session: 'private' };
  const counts = data => [data.activeCount, data.ruleCount, data.groupCount, data.nodeCount];
  const restored = cardDisplay(JSON.parse(JSON.stringify(sample)), 101000);
  assert.deepEqual(counts(restored), ['0', '52', '2', '17']);
  assert.doesNotMatch(JSON.stringify(restored), /secret|private/);
  const missing = Array(4).fill('未采样');
  assert.deepEqual(counts(cardDisplay({ ...sample, active: -1, rules: 0.5, groups: null, nodes: undefined }, 101000)), missing);
  for (const phase of ['正在连接', '正在断开', '未连接', '连接失败', '断开失败']) {
    assert.deepEqual(counts(cardDisplay({ ...sample, phase }, 101000)), missing);
  }
  assert.deepEqual(counts(cardDisplay(sample, sample.sampled + MAX_AGE + 1)), missing);
  assert.deepEqual(counts(cardDisplay(sample, sample.sampled, true)), missing);
});

test('the service card never extends a sample on refresh or carries rates into failure and expiry', () => {
  const sampled = 100000;
  const frame = { sampled, phase: '已连接', policy: 'rule / 自动→A', up: '1 KiB/s', down: '2 KiB/s',
    session: 'private', reply: 'secret' };
  const last = cardDisplay(frame, sampled + MAX_AGE);
  assert.equal(last.phase, '已连接');
  assert.equal(last.checked, sampled + MAX_AGE);
  assert.equal(last.validUntil, cardDisplay(frame, sampled).validUntil);
  assert.equal(last.validUntil, sampled + MAX_AGE);
  assert.match(last.stamp, /^VPN \/ \d\d:\d\d:\d\d$/);
  assert.equal(last.policy, '规则 / 自动→A');
  assert.equal(cardDisplay({ ...frame, policy: 'global / rule→DIRECT' }, sampled).policy, '全局 / rule→DIRECT');
  assert.equal(cardDisplay({ ...frame, policy: 'direct' }, sampled).policy, '直连');
  assert.equal(cardDisplay({ ...frame, policy: 'rule / 组→private.example' }, sampled).policy, '已隐藏');
  assert.equal(last.down, frame.down);
  assert.doesNotMatch(JSON.stringify(last), /private|secret/);
  const stale = cardDisplay(frame, sampled + MAX_AGE + 1);
  assert.equal(stale.phase, '采样已过期');
  assert.equal(stale.validUntil, 0);
  const failed = cardDisplay({ ...frame, phase: '连接失败' }, sampled);
  const teardown = cardDisplay({ ...frame, phase: '断开失败' }, sampled);
  assert.equal(failed.phase, '连接失败');
  assert.equal(teardown.phase, '断开失败');
  const unreadable = cardDisplay(null, sampled, true);
  assert.equal(unreadable.phase, '读取失败');
  for (const state of [failed, teardown, stale, unreadable]) {
    assert.deepEqual([state.policy, state.up, state.down], ['未采样', '未采样', '未采样']);
  }
  for (const invalid of [null, { ...frame, phase: '已授权' }, { ...frame, sampled: sampled + 1 },
    { ...frame, sampled: String(sampled) }, { ...frame, up: null }]) {
    assert.equal(cardDisplay(invalid, sampled).phase, '未采样');
  }
});

test('card refresh waits for its own reply despite pushes, cancellation and overlapping reads', () => {
  const refresh = new CardRefresh();
  const frame = { sampled: 1000, phase: '已连接', up: '0 B/s', down: '2 KB/s', policy: '直连' };
  const first = refresh.tap(1200);
  const push = cardDisplay({ ...frame, refreshAck: first }, 1300);
  refresh.receive(push.refreshAck, 1300);
  assert.equal(refresh.label(push.phase, push.sampled), '取消');
  assert.equal(refresh.tap(1400), '');
  const stale = cardDisplay(frame, 1400, false, first);
  refresh.receive(stale.refreshAck, 1400);
  assert.equal(refresh.label(stale.phase, stale.sampled), '刷新');
  const retry = refresh.tap(1400);
  refresh.receive(stale.refreshAck, 1450);
  assert.equal(refresh.label(stale.phase, stale.sampled), '取消');
  const reply = cardDisplay(frame, 4400, false, retry);
  refresh.receive(reply.refreshAck, 4500);
  assert.equal(reply.validUntil, frame.sampled + MAX_AGE);
  assert.equal(refresh.label(reply.phase, reply.sampled), '已刷新');
  refresh.tick(6499);
  assert.equal(refresh.label(reply.phase, reply.sampled), '已刷新');
  refresh.tick(6500);
  assert.equal(refresh.label(reply.phase, reply.sampled), '刷新');
  assert.equal(cardDisplay(frame, 7000, false, 'private@example.org').refreshAck, undefined);
});

test('late receipts do not clear timeout or complete a retry; failed reads and stale samples never report success', () => {
  const refresh = new CardRefresh();
  const old = refresh.tap(10000);
  const delayed = cardDisplay({ phase: '未连接', sampled: 10000 }, 10001, false, old);
  refresh.receive(delayed.refreshAck, 17000);
  assert.equal(refresh.label('已连接', 16900), '重试');
  const next = refresh.tap(17001);
  refresh.receive(delayed.refreshAck, 17002);
  assert.equal(refresh.label('已连接', 16900), '取消');
  const failed = cardDisplay(null, 17003, true, next);
  refresh.receive(failed.refreshAck, 17004);
  assert.equal(refresh.label(failed.phase, failed.sampled), '重试');
  const stale = cardDisplay({ sampled: 100, phase: '已连接' }, 17006, false, refresh.tap(17005));
  refresh.receive(stale.refreshAck, 17006);
  assert.equal(refresh.label(stale.phase, stale.sampled), '重试');
  const request = refresh.tap(18000);
  refresh.tick(17999);
  refresh.receive(cardDisplay({ phase: '未连接', sampled: 15000 }, 18001, false, request).refreshAck, 18001);
  assert.equal(refresh.label('未连接', 15000), '重试');
  refresh.tap(18002);
  refresh.tick(25002);
  assert.equal(refresh.label('未连接', 15000), '重试');
});

test('a later automatic heartbeat cannot turn a failed, empty or expired manual read into a success', () => {
  const live = { phase: '已连接', sampled: 10000, up: '0 B/s', down: '1 KB/s', policy: '直连' };
  for (const [saved, failed] of [[null, true], [null, false], [{ ...live, sampled: 1 }, false],
    [{ ...live, sampled: 30001 }, false], [{ ...live, up: null }, false], [live, false]]) {
    const refresh = new CardRefresh();
    const manual = cardDisplay(saved, 17000, failed, refresh.tap(16999));
    refresh.receive(manual.refreshAck, 17001);
    const push = cardDisplay({ ...live, sampled: 17002 }, 17002);
    refresh.receive(push.refreshAck, 17002);
    assert.equal(refresh.label(push.phase, push.sampled), '刷新');
    const retry = cardDisplay({ phase: '未连接', sampled: 1 }, 17004, false, refresh.tap(17003));
    refresh.receive(retry.refreshAck, 17005);
    assert.equal(refresh.label(retry.phase, retry.sampled), '已刷新');
  }
  const refresh = new CardRefresh();
  const last = cardDisplay(live, 16999, false, refresh.tap(16998));
  refresh.receive(last.refreshAck, 17000);
  assert.equal(refresh.label(last.phase, last.sampled), '已刷新');
  refresh.tick(17001);
  assert.equal(refresh.label('已连接', 17001), '刷新');
});

test('card restores the last dated VPN outcome after restart, not expired rates or policy', () => {
  const sampled = new Date(2026, 11, 27, 23, 58, 30).getTime();
  const now = sampled + 120000;
  const frame = { sampled, session: 'previous', policy: 'rule / private', up: '1 KB/s', down: '3 KB/s',
    active: 3, groups: 9, nodes: 10, rules: 11 };
  for (const phase of [releasePhase(false, true), releasePhase(true, true), releasePhase(false, false)]) {
    const saved = JSON.parse(JSON.stringify({ ...frame, phase }));
    const view = cardDisplay(saved, now);
    assert.equal(view.phase, publicationPhase(saved, now));
    assert.equal(view.phase, phase);
    assert.equal(view.stamp, '上次 12-27 23:58');
    assert.equal(view.validUntil, 0);
    assert.equal(view.sampled, sampled);
    assert.equal(view.checked, now);
    assert.deepEqual([view.up, view.down, view.policy, view.activeCount, view.groupCount, view.nodeCount, view.ruleCount],
      Array(7).fill('未采样'));
    assert.equal(cardDisplay(saved, sampled - 1).phase, '未采样');
    assert.equal(cardDisplay(saved, now, true).phase, '读取失败');
  }
  for (const phase of ['正在连接', '已连接', '正在断开']) {
    const stale = cardDisplay({ ...frame, phase }, now);
    assert.equal(stale.phase, '采样已过期');
    assert.equal(stale.sampled, 0);
  }
});

test('a submitted VPN request is not takeover; teardown requires a matching explicit terminal result', () => {
  const sampled = 100000;
  const live = { session: 'session', launchId: 'launch', sampled, phase: '已连接', mode: 'rule', groups: [], connections: [] };
  const reply = (action, target, record, now = sampled) =>
    vpnReply(action, target, record, record ? publicationPhase(record, now) : '未连接');
  const start = (record, now) => reply('正在连接', 'launch', record, now);
  const stop = (record, now) => reply('正在断开', 'session', record, now);
  assert.equal(start(null), '');
  assert.equal(start({ ...live, phase: '正在连接' }), '');
  assert.equal(start({ ...live, phase: undefined }), '');
  assert.equal(start({ ...live, phase: '已授权' }), '');
  assert.equal(start({ ...live, launchId: 'other' }), '');
  assert.equal(start(live, sampled + MAX_AGE), '已连接');
  assert.equal(start(live, sampled + MAX_AGE + 1), '');
  assert.equal(publicationPhase(live, sampled + MAX_AGE + 1), '采样已过期');
  assert.equal(publicationPhase(live, sampled - 1), '状态未确认');
  assert.equal(stop(null), '');
  assert.equal(stop(live, sampled + MAX_AGE + 1), '');
  assert.equal(stop({ ...live, phase: '正在断开' }), '');
  assert.equal(stop({ ...live, phase: '未连接', session: 'other' }), '');
  assert.equal(stop({ ...live, phase: releasePhase(false, true) }, sampled + MAX_AGE + 1), '未连接');
  assert.equal(start({ ...live, phase: releasePhase(true, true) }), '连接失败');
  assert.equal(start({ ...live, phase: '未连接' }), '连接失败');
  assert.equal(stop({ ...live, phase: releasePhase(false, false) }), '断开失败');
  assert.equal(start({ ...live, phase: releasePhase(true, false) }), '断开失败');
});

test('HarmonyOS session health probes: one-use VPN consent, capability readback, refusal and stop', () => {
  const probes = new ProbeConsent();
  assert.equal(probes.begin(), null);
  for (const capability of [undefined, {}, { health_probes: 'true' }, { health_probes: 1 }]) {
    probes.observe('a', probeState(3, capability), true);
    assert.equal(probes.enabled, undefined);
    assert.equal(probes.begin(), null);
  }
  assert.equal(probeState(2, { health_probes: true }), undefined);
  const off = probeState(3, { health_probes: false });
  const on = probeState(3, { health_probes: true });
  probes.observe('a', off, false);
  assert.equal(probes.begin(), null, 'no automatic group');
  probes.observe('a', off, true);
  const cancelled = probes.begin();
  probes.cancel();
  assert.equal(probes.confirm(cancelled), false);
  const stale = probes.begin();
  probes.observe('b', off, true);
  assert.equal(probes.confirm(stale), false);
  const accepted = probes.begin();
  assert.equal(probes.confirm(accepted), true);
  assert.equal(probes.confirm(accepted), false);
  probes.submitted(START_PROBES);
  assert.equal(probes.begin(), null);
  probes.completed(true);
  assert.equal(probes.enabled, false);
  assert.match(probes.message, /未确认开启/);
  assert.equal(probes.confirm(probes.begin()), true);
  probes.submitted(START_PROBES);
  probes.completed(false);
  assert.equal(probes.enabled, false);
  assert.equal(probes.confirm(probes.begin()), true);
  probes.submitted(START_PROBES);
  probes.observe('b', on, true);
  probes.completed(true);
  assert.equal(probes.enabled, true);
  assert.equal(probes.message, '');
  probes.submitted(STOP_PROBES);
  probes.completed(false);
  assert.equal(probes.enabled, true);
  assert.match(probes.message, /未确认停止/);
  probes.submitted(STOP_PROBES);
  probes.observe('b', off, true);
  probes.completed(true);
  assert.equal(probes.enabled, false);
  const disconnected = probes.begin();
  probes.observe('');
  probes.observe('c', off, true);
  assert.equal(probes.confirm(disconnected), false);
  assert.equal(probes.enabled, false);
});

const captureOff = { schema_version: 3, capabilities: { requests: false } };
const captureOn = { schema_version: 3, capabilities: { requests: true } };
const request = { seq: 1, unix_ms: 500, connection_id: 47, protocol: 'http', method: 'GET', status: 399,
  upload: 89, download: 125, rule: 'DOMAIN-SUFFIX[2]', chains: ['NODE-123456ab', 'GROUP-abcdef01'] };

function confirmedCapture(session) {
  const page = new RequestInspector();
  page.observe(session, captureState(captureOff));
  const review = page.beginReview();
  assert.ok(review);
  assert.equal(page.confirm(review), true);
  assert.equal(page.confirm(review), false);
  page.submitted(START_CAPTURE);
  assert.equal(page.enabled, false);
  assert.equal(page.needsRead(1000, 7000), false);
  assert.equal(page.observe(session, captureState(captureOn)), false);
  page.completed(true);
  assert.equal(page.needsRead(1000, 7000), true);
  return page;
}

test('VPN capture requires one current confirmation and capability readback, never a stale acknowledgement', () => {
  const page = new RequestInspector();
  for (const missing of [{}, { schema_version: 2, capabilities: { requests: true } },
    { schema_version: 3, capabilities: { requests: 'true' } }]) {
    page.observe('first', captureState(missing));
    assert.equal(page.beginReview(), null);
    assert.equal(requestReply(missing, 'first', 'a', 1000), null);
  }
  page.observe('first', captureState(captureOff));
  const cancelled = page.beginReview();
  page.cancel(cancelled);
  assert.equal(page.confirm(cancelled), false);
  const replaced = page.beginReview();
  page.observe('second', captureState(captureOff));
  assert.equal(page.confirm(replaced), false);
  assert.equal(page.confirm(page.beginReview()), true);
  page.submitted(START_CAPTURE);
  page.observe('second', captureState(captureOff));
  page.completed(true);
  assert.equal(page.enabled, false);
  assert.match(page.message, /未确认/);
  assert.equal(page.needsRead(1000, 7000), false);
  assert.equal(page.confirm(page.beginReview()), true);
  page.submitted(START_CAPTURE);
  assert.equal(page.observe('third', captureState(captureOn)), true, 'orphaned capture must be stopped');
  page.completed(true);
  assert.equal(page.needsRead(1000, 7000), false);
  assert.equal(new RequestInspector().observe('third', true), true, 'a restarted UI cannot inherit consent');
});

test('VPN request filters distinguish 399, 400 and unobserved responses; expansion follows live counters', () => {
  const page = confirmedCapture('vpn');
  const samples = [request, { ...request, seq: 2, status: 400 },
    { ...request, seq: 3, protocol: 'https', method: null, status: null },
    { ...request, seq: 4, status: undefined }];
  page.reading('first', 1000);
  page.receive(requestReply({ ...captureOn, requests: samples }, 'vpn', 'first', 1100));
  assert.deepEqual(page.visible().map(requestStatus), ['未观测', '未观测', 'HTTP 错误 400', '已观测 399']);
  page.outcome = 'error';
  assert.deepEqual(page.visible().map(row => row.seq), [2]);
  page.protocol = 'https';
  assert.deepEqual(page.visible(), []);
  page.outcome = 'unknown';
  assert.deepEqual(page.visible().map(row => row.seq), [3]);
  page.protocol = 'http';
  assert.deepEqual(page.visible().map(row => row.seq), [4]);
  page.selected = 4;
  page.reading('second', 2000);
  page.receive(requestReply({ ...captureOn, requests: [{ ...request, seq: 4, status: 204, download: 4242 }] },
    'vpn', 'second', 2200));
  assert.deepEqual(page.visible(), []);
  page.outcome = '';
  assert.match(requestDetail(page.visible()[0]), /连接 #47 .*已观测 204\n.*89 B .*4242 B\n.*DOMAIN-SUFFIX\[2\]\n.*NODE-123456ab ← GROUP-abcdef01/);
});

test('HarmonyOS request reasons: HTTP status takes precedence, only observed transport codes survive projection', () => {
  const rows = [[400, 'upstream_io', '400 请求无效'], [404, null, '404 未找到'], [401, null, '需要认证'],
    [403, null, '拒绝访问'], [429, null, '请求过多'], [499, null, '客户端请求错误'], [500, null, '服务端错误'],
    [502, null, '网关错误'], [503, null, '服务暂不可用'], [504, null, '网关超时'], [599, null, '服务端错误'],
    [null, 'upstream_reset', '上游连接重置'], [undefined, 'upstream_timeout', '上游连接超时'],
    [null, 'upstream_io', '上游传输错误'], [null, 'upstream_io?token=private', '未观测\n'],
    [undefined, undefined, '未观测\n'], [200, 'upstream_reset', '已观测 200\n']];
  const reply = requestReply({ ...captureOn, requests: rows.map(([status, failure], seq) =>
    ({ ...request, seq, status, failure })) }, 'vpn', 'reasons', 1000);
  assert.doesNotMatch(JSON.stringify(reply), /private/);
  assert.equal(reply.rows[0].failure, undefined);
  const page = confirmedCapture('vpn');
  page.reading('reasons', 900);
  page.receive(reply);
  for (const row of page.rows) {
    const detail = requestDetail(row);
    assert.ok(detail.includes(rows[row.seq][2]), detail);
    assert.doesNotMatch(detail, /private|upstream_/);
  }
  page.outcome = 'error';
  assert.deepEqual(page.visible().map(r => r.status), [599, 504, 503, 502, 500, 499, 429, 403, 401, 404, 400]);
  page.outcome = 'unknown';
  assert.deepEqual(page.visible().map(r => r.seq), [15, 14, 13, 12, 11]);
});

test('VPN summary mailbox ignores stale reads, drops late records on stop and clears filters even if stop is rejected', () => {
  const page = confirmedCapture('vpn');
  const snapshot = { ...captureOn, requests: [request] };
  page.reading('old', 1000);
  assert.equal(page.needsRead(8001, 7000), true);
  page.reading('new', 8001);
  page.receive(requestReply(snapshot, 'vpn', 'old', 8002));
  page.receive(requestReply(snapshot, 'other', 'new', 8002));
  assert.deepEqual(page.rows, []);
  page.receive(requestReply(snapshot, 'vpn', 'new', 8002));
  assert.deepEqual(page.rows, [request]);
  page.receive(requestReply(captureOn, 'vpn', 'new', 8003));
  assert.deepEqual(page.rows, [request], 'each read is single-use');
  page.selected = 1;
  page.protocol = 'http';
  page.outcome = 'error';
  page.reading('late', 8100);
  page.submitted(STOP_CAPTURE);
  assert.deepEqual([page.rows, page.selected, page.protocol, page.outcome], [[], -1, '', '']);
  page.receive(requestReply(snapshot, 'vpn', 'late', 8200));
  page.observe('vpn', captureState(captureOn));
  page.completed(false);
  assert.equal(page.enabled, true);
  assert.equal(page.needsRead(8300, 7000), false);
  assert.match(page.message, /未确认/);
  page.submitted(STOP_CAPTURE);
  page.observe('vpn', captureState(captureOff));
  page.completed(true);
  assert.equal(page.enabled, false);
  assert.deepEqual(page.rows, []);
  assert.equal(requestReply({ ...captureOff, requests: [request] }, 'vpn', 'late', 8400), null);
});

test('VPN request projection is bounded, never reads private fields and rechecks the sandbox reply', () => {
  const dirty = { ...request, seq: 65, method: 'private-value', rule: 'private-value[0]',
    chains: ['NODE-abcdefab', 'GROUP-private-value'], node: 'private-value', error: 'private-value',
    headers: { cookie: 'private-value' }, body: 'private-value',
    get url() { assert.fail('must not read URL'); }, get user_agent() { assert.fail('must not read UA'); } };
  const requests = Array.from({ length: 64 }, (_, i) => ({ ...request, seq: i + 1 }));
  requests.push(dirty);
  const reply = requestReply({ ...captureOn, requests }, 'vpn', 'read', 1000);
  assert.equal(reply.rows.length, 64);
  assert.equal(reply.rows[0].seq, 2);
  assert.deepEqual(reply.rows.at(-1), { ...request, seq: 65, method: null, rule: '', chains: [] });
  assert.doesNotMatch(JSON.stringify(reply), /private-value/);
  const page = confirmedCapture('vpn');
  page.reading('read', 900);
  page.receive({ ...reply, rows: [dirty, { ...request, protocol: 'private-value' },
    { ...request, upload: 'private-value' }, { ...request, status: 'private-value', rule: 'MATCH[0]', chains: ['DIRECT'] }] });
  assert.deepEqual(page.rows.map(requestStatus), ['未观测', '已观测 399']);
  assert.doesNotMatch(page.rows.map(requestDetail).join('\n'), /private-value/);
  page.reading('empty', 1200);
  page.receive(requestReply(captureOn, 'vpn', 'empty', 1300));
  assert.deepEqual(page.rows, []);
});

const readyCa = fingerprint_sha256 => ({ status: 'ready', fingerprint_sha256, key_protected: true, identity_valid: true });

test('HarmonyOS local CA: explicit creation, cancel, fingerprint-bound revoke and recreation with readback', async () => {
  const ca = new LocalCertificate(() => 1000);
  const first = 'a'.repeat(64);
  const second = 'b'.repeat(64);
  let view;
  const display = state => { view = state; };
  const requests = [];
  const replies = [{ status: 'uninitialized' }, readyCa(first), readyCa(first),
    { status: 'revoked', revoked_sha256: first }, { status: 'revoked', revoked_sha256: first },
    readyCa(second), { ...readyCa(second), key_protected: false }];
  const call = async text => {
    requests.push(JSON.parse(text));
    return JSON.stringify(replies.shift());
  };
  assert.equal(ca.review(), null);
  await ca.refresh(call, display);
  for (const action of ['创建', '撤销', '重新创建']) {
    assert.equal(view.action, action);
    const cancelled = ca.review();
    ca.cancel(cancelled);
    await ca.confirm(cancelled, call, display);
    const review = ca.review();
    if (action === '撤销') {
      assert.ok(review.message.includes(first));
      assert.match(review.message, /不会移除系统信任/);
    }
    await ca.confirm(review, call, display);
    await ca.confirm(review, call, display);
  }
  const status = { op: 'status' };
  assert.deepEqual(requests, [status, { op: 'init' }, status, { op: 'revoke', fingerprint_sha256: first }, status,
    { op: 'init', revoked_sha256: first }, status]);
  assert.equal(view.fingerprint, second);
  assert.match(view.message, /操作未确认.*私钥未受保护.*请勿信任/);
});

test('HarmonyOS local CA: 59999 ms, deadline, clock regression, queue delay and stale approvals', async () => {
  const initial = { status: 'uninitialized' };
  const ready = readyCa('a'.repeat(64));
  const revoked = { status: 'revoked', revoked_sha256: ready.fingerprint_sha256 };
  for (const [before, after] of [[initial, ready], [ready, revoked], [revoked, readyCa('b'.repeat(64))]]) {
    let now = 1000;
    const ca = new LocalCertificate(() => now);
    let view;
    const display = state => { view = state; };
    const status = async () => JSON.stringify(before);
    for (const elapsed of [60000, 60001, -1, NaN]) {
      now = 1000;
      await ca.refresh(status, display);
      const review = ca.review();
      assert.match(review.message, /60 秒/);
      now += elapsed;
      let dispatched = false;
      await ca.confirm(review, async () => { dispatched = true; return status(); }, display);
      assert.equal(dispatched, false);
      assert.match(view.message, /过期/);
      assert.equal(ca.review(), null);
      now = 1000;
      await ca.confirm(review, async () => { dispatched = true; return status(); }, display);
      assert.equal(dispatched, false);
      assert.match(view.message, /过期/);
    }
    await ca.refresh(status, display);
    const queued = ca.review();
    let writes = 0;
    const call = async (text, opened) => {
      if (JSON.parse(text).op !== 'status') {
        if (!certificateCurrent(opened, now)) return '{ "status": "expired" }';
        writes++;
      }
      return JSON.stringify(after);
    };
    now += 59999;
    await ca.confirm(queued, (text, opened) => { now++; return call(text, opened); }, display);
    assert.equal(writes, 0);
    assert.match(view.message, /过期/);
    await ca.refresh(status, display);
    const abandoned = ca.review();
    ca.reset(display);
    await ca.confirm(abandoned, call, display);
    assert.equal(writes, 0);
    await ca.refresh(status, display);
    const fresh = ca.review();
    now += 59999;
    await ca.confirm(fresh, call, display);
    await ca.confirm(fresh, call, display);
    assert.equal(writes, 1);
    assert.equal(view.fingerprint, after.fingerprint_sha256 ?? after.revoked_sha256);
    assert.doesNotMatch(view.message, /未确认|过期/);
  }
});

test('HarmonyOS local CA: both creation and readback must confirm a protected identity even at the same fingerprint', async () => {
  const hash = 'd'.repeat(64);
  const ready = readyCa(hash);
  for (const field of ['key_protected', 'identity_valid']) {
    const unsafe = { ...ready, [field]: false };
    for (const [reply, status] of [[ready, unsafe], [unsafe, ready], [unsafe, unsafe], [ready, ready]]) {
      const ca = new LocalCertificate(() => 1000);
      let view;
      const display = next => { view = next; };
      await ca.refresh(async () => '{"status":"uninitialized"}', display);
      await ca.confirm(ca.review(), async text => JSON.stringify(JSON.parse(text).op === 'init' ? reply : status), display);
      assert.equal(view.message.includes('操作未确认'), reply === unsafe || status === unsafe);
      assert.equal(view.message.includes('请勿信任'), status === unsafe);
      assert.deepEqual(JSON.parse(ca.review().request), { op: 'revoke', fingerprint_sha256: hash });
    }
  }
});

test('HarmonyOS local CA: replacement rejects old review, conflict requires new consent, late responses ignored', async () => {
  const ca = new LocalCertificate(() => 1000);
  const first = '1'.repeat(64);
  const second = '2'.repeat(64);
  let view;
  const display = state => { view = state; };
  const read = async () => JSON.stringify(readyCa(first));
  await ca.refresh(read, display);
  const old = ca.review();
  const sent = [];
  const call = async text => {
    const req = JSON.parse(text);
    sent.push(req);
    return JSON.stringify(req.op === 'status' ? readyCa(second) : { status: 'conflict', error: '/private/secret' });
  };
  await ca.confirm(old, call, display);
  assert.equal(view.fingerprint, second);
  assert.match(view.message, /操作未确认/);
  assert.doesNotMatch(JSON.stringify(view), /secret/);
  const review = ca.review();
  let release;
  const slow = ca.refresh(() => new Promise(resolve => { release = resolve; }), display);
  await ca.refresh(call, display);
  release(await read());
  await slow;
  await ca.confirm(review, call, display);
  assert.equal(view.fingerprint, second);
  assert.deepEqual(sent, [{ op: 'revoke', fingerprint_sha256: first }, { op: 'status' }, { op: 'status' }]);
  assert.ok(ca.review().message.includes(second));
});

test('HarmonyOS local CA: reject malformed metadata, hide native errors and block missing revocation identity', async () => {
  const ca = new LocalCertificate(() => 1000);
  let view;
  const display = state => { view = state; };
  for (const report of [readyCa('/secret'), readyCa('A'.repeat(64)), { status: 'revoked', revoked_sha256: null },
    { status: 'io', error: 'secret' }, { ...readyCa('a'.repeat(64)), identity_valid: 'secret' }, null]) {
    await ca.refresh(async () => {
      if (!report) throw Error('/private/secret');
      return JSON.stringify(report);
    }, display);
    assert.equal(ca.review(), null);
    assert.doesNotMatch(JSON.stringify(view), /secret/);
  }
  await ca.refresh(async () => JSON.stringify({ ...readyCa('c'.repeat(64)), identity_valid: false, key: 'secret' }), display);
  assert.match(view.message, /身份无效.*请勿信任/);
  assert.equal(view.action, '撤销');
  assert.doesNotMatch(JSON.stringify(view), /secret/);
});

const bytes = text => new TextEncoder().encode(text).buffer;
const base = bytes('mode: rule');
const next = bytes('mode: global');
const compare = () => JSON.stringify({ schema_version: 2, origin: 'offline_profile', status: 'ok',
  old_mode: 'rule', new_mode: 'global', rules: { old_count: 2, new_count: 3 } });
const unexpected = () => assert.fail('unexpected cache access');

const digest = data => createHash('sha256').update(new Uint8Array(data)).digest('hex');
const offline = () => true;
const saved = data => JSON.stringify({ status: 'saved', revision: digest(data) });
const rejection = action => {
  try {
    action();
  } catch (error) {
    return error;
  }
  return assert.fail('expected a rejection');
};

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
  const cached = await queryDns(input, async () => JSON.stringify({ ...report, source: 'cache', elapsed_ms: 0 }));
  assert.equal(cached, 'A / DNS 缓存 / 0 ms\n192.0.2.1\n192.0.2.2\nTTL / 0 秒\nFake-IP / 198.18.0.2');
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

// The platform boundary runs against real private directories. Each transfer supplies
// only the file effects of an authenticated FFI reply; transport is exercised by cn-sync.
function syncDevice(t) {
  const files = mkdtempSync(join(tmpdir(), 'clashnext-sync-'));
  t.after(() => rmSync(files, { force: true, recursive: true }));
  const cache = join(files, 'cache');
  mkdirSync(cache);
  let id = 0;
  const io = {
    exists: existsSync, digest, text: decodePins, create: mkdirSync,
    unique: () => String(++id).padStart(36, '0'),
    directory: path => assert.ok(lstatSync(path).isDirectory()),
    read(path, limit) {
      const data = readFileSync(path);
      assert.ok(data.length > 0 && data.length <= limit);
      return Uint8Array.from(data).buffer;
    },
    replace(path, data) {
      writeFileSync(path + '.new', typeof data === 'string' ? data : new Uint8Array(data));
      renameSync(path + '.new', path);
    },
    discard: path => rmSync(path, { recursive: true }),
    locked(root, write) {
      mkdirSync(root, { recursive: true });
      const lock = join(root, 'sync.lock');
      mkdirSync(lock);
      try { write(); } finally { rmSync(lock, { recursive: true }); }
    }
  };
  const slot = (name = 'work') => new SyncSlot(io, files, cache, name);
  const file = (suffix = '') => join(slot().directory(), 'profile.yaml' + suffix);
  const edit = data => slot().edit(dir => io.replace(join(dir, 'profile.yaml'), data));
  const state = () => readFileSync(file('.sync.json'), 'utf8');
  const yaml = () => readFileSync(file(), 'utf8');
  return { files, cache, io, slot, file, edit, state, yaml };
}

function syncReply(data, tag, provider = 'webdav') {
  const sidecar = JSON.stringify({ settings: { provider, enabled: true, credential_ref: 'native:session',
    path: 'https://vault.example/bucket/work' }, etag_hex: Buffer.from(`"${tag}"`).toString('hex'), local_sha256: digest(data) });
  return async (dir, action) => {
    const path = join(dir, 'profile.yaml');
    if (action === 'status') return 'remote_changed';
    if (action === 'push') assert.equal(readFileSync(path, 'utf8'), decodePins(data));
    else {
      assert.equal(action, 'pull');
      writeFileSync(path, new Uint8Array(data));
    }
    writeFileSync(path + '.sync.json', sidecar);
    return action === 'push' ? 'pushed' : 'pulled';
  };
}

async function adoptSync(device, reply) {
  const operation = device.slot();
  const review = await operation.begin('pull', reply, offline);
  await operation.confirm(review, reply, offline);
}

// Exercise the review boundary with real files. Authentication and portable
// YAML validation happen before this boundary in cn_profile_backup.
function fileReview(t) {
  const device = syncDevice(t);
  const path = join(device.cache, 'selected.cns');
  const read = async () => digest(readFileSync(path));
  writeFileSync(path, 'first revision');
  const before = { session: new ProfileSession(base, false), scope: sourceA, slot: '', temporary: false };
  const after = { session: new ProfileSession(next.slice(0), false), scope: sourceB, slot: '', temporary: true };
  const docs = new BackupDocuments();
  const begin = async () => docs.review(after, await read(), digest);
  return { device, path, read, before, after, docs, begin };
}

test('CN36-HARMONYOS document review refuses changed ciphertext, removal, cancellation and changed YAML', async t => {
  const { path, read, before, after, docs, begin } = fileReview(t);
  const review = await begin();
  writeFileSync(path + '.new', 'new ciphertext for unchanged candidate');
  renameSync(path + '.new', path);
  await assert.rejects(docs.confirm(review, before, offline, read, digest, unexpected), /changed file/);
  await assert.rejects(docs.confirm(review, before, offline, read, digest, unexpected), /expired/);
  const missing = await begin();
  rmSync(path);
  await assert.rejects(docs.confirm(missing, before, offline, read, digest, unexpected), { code: 'ENOENT' });
  writeFileSync(path, 'available again');
  const abandoned = await begin();
  const inFlight = docs.confirm(abandoned, before, offline, async () => { docs.cancel(); return read(); }, digest, unexpected);
  await assert.rejects(inFlight, /changed review/);
  const stale = await begin();
  let valid = true;
  await assert.rejects(docs.confirm(stale, before, () => valid, async () => { valid = false; return read(); }, digest, unexpected), /changed review/);
  const edited = await begin();
  new Uint8Array(after.session.data)[0] ^= 1;
  await assert.rejects(docs.confirm(edited, before, offline, read, digest, unexpected), /changed review/);
  assert.equal(docs.canUndo(before.session), false);
  assert.equal(docs.canUndo(after.session), false);
});

test('CN36-HARMONYOS document undo survives a failed review and missing media, restores the managed source exactly once', async t => {
  const { device, path, read, after, docs, begin } = fileReview(t);
  await adoptSync(device, syncReply(base, 'remote-v1'));
  const checkpoint = device.state();
  const original = ProfileSession.reopen(base, digest, () => device.io.read(device.file(), 1024), offline);
  const before = { session: original, scope: selectionScope('copy', 'work', sourceHash), slot: 'work', temporary: false };
  let current = before;
  const publish = source => { current = source; };
  await docs.confirm(await begin(), current, offline, read, digest, publish);
  assert.equal(current.session, after.session);
  assert.equal(docs.canUndo(current.session), true);
  assert.equal(docs.canUndo(new ProfileSession(current.session.data, false)), false);
  const invalidated = await begin();
  rmSync(path);
  await assert.rejects(docs.confirm(invalidated, current, offline, read, digest, unexpected), { code: 'ENOENT' });
  assert.equal(docs.canUndo(current.session), true);
  const undo = docs.undo(current.session, digest);
  await assert.rejects(docs.confirm(undo, current, offline, unexpected, digest, () => { throw Error('source changed'); }), /source changed/);
  assert.equal(docs.canUndo(after.session), true);
  const retry = docs.undo(current.session, digest);
  await docs.confirm(retry, current, offline, unexpected, digest, publish);
  assert.equal(current.session, original);
  assert.equal(current.slot, 'work');
  assert.equal(current.scope, before.scope);
  assert.equal(current.session.managed(), true);
  assert.equal(device.yaml(), decodePins(base));
  assert.equal(device.state(), checkpoint);
  assert.deepEqual(readdirSync(device.cache), []);
  assert.throws(() => docs.undo(after.session, digest), /no previous/);
  await assert.rejects(docs.confirm(retry, after, offline, unexpected, digest, unexpected), /expired/);
});

test('CN36-HARMONYOS first file restore has no phantom undo; a new selection invalidates pending confirmation', async t => {
  const { read, before, after, docs, begin } = fileReview(t);
  let current;
  await docs.confirm(await begin(), undefined, offline, read, digest, source => { current = source; });
  assert.equal(current.session, after.session);
  assert.equal(docs.canUndo(current.session), false);
  const old = await begin();
  const fresh = await begin();
  await assert.rejects(docs.confirm(old, before, offline, unexpected, digest, unexpected), /expired/);
  await docs.confirm(fresh, before, offline, read, digest, source => { current = source; });
  assert.equal(docs.canUndo(current.session), true);
  docs.reset();
  assert.equal(docs.canUndo(current.session), false);
  assert.throws(() => docs.review(before, digest(base), digest), /invalid backup/);
});

test('CN36-HARMONYOS WebDAV and S3: two independent devices, cancel, confirm and offline undo retain the remote baseline', async t => {
  for (const provider of ['webdav', 's3']) {
    const a = syncDevice(t);
    const b = syncDevice(t);
    const first = syncReply(base, 'v1', provider);
    const second = syncReply(next, 'v2', provider);
    a.edit(base);
    writeFileSync(join(a.slot().directory(), 'last-applied.yaml'), 'local-only');
    writeFileSync(join(a.files, 'dns-settings.json'), 'private preference');
    writeFileSync(join(a.cache, 'vpn-runtime.yaml'), 'composed runtime');
    const pushed = await a.slot().begin('push', async (dir, action) => {
      assert.equal(action, 'push');
      assert.deepEqual(readdirSync(dir), ['profile.yaml']);
      return first(dir, action);
    }, offline);
    assert.equal(pushed.status, 'pushed');
    const cancelled = b.slot();
    const preview = await cancelled.begin('pull', first, offline);
    assert.deepEqual(preview.candidate, base);
    assert.equal(existsSync(b.file()), false);
    assert.deepEqual(readdirSync(b.cache), []);
    cancelled.cancel();
    await assert.rejects(cancelled.confirm(preview, unexpected, offline), /expired/);
    assert.equal(existsSync(b.file('.sync.json')), false);
    await adoptSync(b, first);
    assert.equal(b.state(), a.state());
    const original = b.state();
    a.edit(next);
    await a.slot().begin('push', second, offline);
    assert.equal(b.state(), original);
    const pending = b.slot();
    const changed = await pending.begin('pull', second, offline);
    assert.deepEqual(changed.local, base);
    assert.deepEqual(changed.candidate, next);
    assert.equal(b.yaml(), decodePins(base));
    assert.equal(b.state(), original);
    await pending.confirm(changed, second, offline);
    await assert.rejects(pending.confirm(changed, unexpected, offline), /expired/);
    assert.equal(b.yaml(), decodePins(next));
    assert.equal(b.state(), a.state());
    const undo = b.slot();
    const previous = await undo.begin('undo', unexpected, offline);
    assert.deepEqual(previous.candidate, base);
    await undo.confirm(previous, unexpected, offline);
    assert.equal(b.yaml(), decodePins(base));
    assert.equal(b.state(), a.state());
    assert.equal(a.yaml(), decodePins(next));
    const status = await b.slot().begin('pull', async (dir, action) => {
      assert.equal(action, 'status');
      const saved = JSON.parse(readFileSync(join(dir, 'profile.yaml.sync.json'), 'utf8'));
      assert.equal(saved.local_sha256, digest(next));
      assert.equal(readFileSync(join(dir, 'profile.yaml'), 'utf8'), decodePins(base));
      return 'local_changed';
    }, offline);
    assert.equal(status.status, 'local_changed');
    await assert.rejects(b.slot().begin('undo', unexpected, offline), /edited/);
  }
});

test('CN36-HARMONYOS account edits invalidate both secrets without dropping a newly typed account', () => {
  const auth = new SyncCredentials();
  auth.setUser('first');
  auth.secret = 'service';
  auth.password = 'vault';
  auth.setUser('first');
  assert.ok(auth.secret && auth.password);
  auth.setUser('second');
  assert.ok(auth.user === 'second' && !auth.secret && !auth.password);
  auth.setUser('first');
  assert.ok(!auth.secret && !auth.password);
  auth.secret = 'replacement';
  auth.password = 'new vault';
  auth.clear();
  assert.ok(!auth.user && !auth.secret && !auth.password);
});

test('CN36-HARMONYOS undo consumes the pair atomically and identical later edits cannot restore it', async t => {
  for (const provider of ['webdav', 's3']) {
    const d = syncDevice(t);
    await adoptSync(d, syncReply(base, 'v1', provider));
    await adoptSync(d, syncReply(next, 'v2', provider));
    const state = d.state();
    const generation = d.slot().directory();
    const replace = d.io.replace;
    for (const suffix of ['/profile.yaml', '/profile.yaml.sync.json', '/current']) {
      const op = d.slot();
      const undo = await op.begin('undo', unexpected, offline);
      d.io.replace = (path, data) => {
        if (path.endsWith(suffix)) throw new Error('disk full');
        replace(path, data);
      };
      await assert.rejects(op.confirm(undo, unexpected, offline), /disk full/);
      d.io.replace = replace;
      assert.equal(d.slot().directory(), generation);
      assert.equal(d.state(), state);
      assert.equal(d.yaml(), decodePins(next));
      assert.equal(readdirSync(join(d.files, 'sync-work')).filter(id => id.length === 36).length, 1);
    }
    const old = d.slot(), active = d.slot();
    const stale = await old.begin('undo', unexpected, offline);
    const current = await active.begin('undo', unexpected, offline);
    await active.confirm(current, unexpected, offline);
    assert.equal(d.yaml(), decodePins(base));
    assert.equal(d.state(), state);
    assert.equal(existsSync(d.file('.bak')), false);
    d.edit(next);
    await assert.rejects(old.confirm(stale, unexpected, offline), /stale/);
    await assert.rejects(d.slot().begin('undo', unexpected, offline), /no previous version/);
    assert.equal(d.yaml(), decodePins(next));
    assert.equal(d.state(), state);
    await adoptSync(d, syncReply(feedTwo, 'v3', provider));
    assert.deepEqual((await d.slot().begin('undo', unexpected, offline)).candidate, next);
  }
});

test('CN36-HARMONYOS conflict: empty-slot comparison is read-only, no force push, retry starts with a fresh snapshot', async t => {
  const d = syncDevice(t);
  await adoptSync(d, syncReply(base, 'v1'));
  const original = d.state();
  d.edit(next);
  const conflict = await d.slot().begin('push', async (dir, action) => {
    assert.equal(action, 'push');
    assert.deepEqual(readdirSync(dir).sort(), ['profile.yaml', 'profile.yaml.sync.json']);
    writeFileSync(join(dir, 'profile.remote-v2.yaml'), 'plaintext conflict');
    return 'conflict';
  }, offline);
  assert.equal(conflict.status, 'conflict');
  assert.deepEqual(readdirSync(d.cache), []);
  const rejected = await d.slot().begin('pull', async (_dir, action) => {
    assert.equal(action, 'status');
    return 'conflict';
  }, offline);
  assert.equal(rejected.status, 'conflict');
  const fail = await d.slot().begin('compare', async dir => {
    writeFileSync(join(dir, 'profile.yaml'), 'partial');
    return syncStatus('{"error":"private-token"}');
  }, offline);
  assert.deepEqual(fail, { status: 'failed' });
  const op = d.slot();
  const separate = await op.begin('compare', async (dir, action) => {
    assert.equal(action, 'pull');
    assert.deepEqual(readdirSync(dir), []);
    return syncReply(feedTwo, 'v2')(dir, action);
  }, offline);
  assert.deepEqual(separate.local, next);
  assert.deepEqual(separate.candidate, feedTwo);
  await assert.rejects(op.confirm(separate, unexpected, offline), /expired/);
  assert.equal(d.state(), original);
  assert.equal(d.yaml(), decodePins(next));
  assert.deepEqual(readdirSync(d.cache), []);
});

test('CN36-HARMONYOS storage denial invalidates review without advancing the baseline or losing undo', async t => {
  const denied = async () => syncStatus('{"code":"access_denied","error":"private-provider-response"}');
  for (const provider of ['webdav', 's3']) {
    const d = syncDevice(t);
    await adoptSync(d, syncReply(base, 'v1', provider));
    await adoptSync(d, syncReply(next, 'v2', provider));
    const state = d.state();
    for (const action of ['status', 'push', 'pull', 'compare']) {
      const op = d.slot();
      await assert.rejects(op.begin(action, denied, offline), /storage access denied/);
      assert.ok(op.accessDenied());
      assert.deepEqual([d.yaml(), d.state()], [decodePins(next), state]);
      assert.deepEqual(readdirSync(d.cache), []);
    }
    const op = d.slot();
    const review = await op.begin('pull', syncReply(feedOne, 'v3', provider), offline);
    await assert.rejects(op.confirm(review, (dir, action) => action === 'status' ?
      syncReply(feedOne, 'v3', provider)(dir, action) : denied(), offline), /storage access denied/);
    assert.ok(op.accessDenied());
    await assert.rejects(op.confirm(review, unexpected, offline), /expired/);
    assert.deepEqual([d.yaml(), d.state()], [decodePins(next), state]);
    const undo = d.slot();
    const previous = await undo.begin('undo', unexpected, offline);
    await undo.confirm(previous, unexpected, offline);
    assert.deepEqual([d.yaml(), d.state()], [decodePins(base), state]);
    assert.deepEqual(readdirSync(d.cache), []);
  }
});

test('CN36-HARMONYOS stale confirmations: session, local YAML, sidecar, ETag and remote content are all bound', async t => {
  for (const changed of ['session', 'yaml', 'sidecar', 'etag', 'content', 'candidate', 'cancel', 'network']) {
    const d = syncDevice(t);
    await adoptSync(d, syncReply(base, 'v1'));
    const op = d.slot();
    const second = syncReply(next, 'v2');
    const review = await op.begin('pull', second, offline);
    if (changed === 'yaml') d.edit(feedOne);
    if (changed === 'candidate') new Uint8Array(review.candidate).fill(0);
    if (changed === 'sidecar') writeFileSync(d.file('.sync.json'), 'changed');
    const before = [d.yaml(), d.state()];
    const recheck = async (dir, action) => {
      if (changed === 'cancel') op.cancel();
      if (changed === 'network') return 'failed';
      return syncReply(changed === 'content' ? feedThree : next, changed === 'etag' ? 'v3' : 'v2')(dir, action);
    };
    await assert.rejects(op.confirm(review, recheck, () => changed !== 'session'), /stale|remote changed/);
    await assert.rejects(op.confirm(review, unexpected, offline), /expired/);
    assert.deepEqual([d.yaml(), d.state()], before);
    assert.deepEqual(readdirSync(d.cache), []);
  }
});

test('CN36-HARMONYOS first upload and pull cannot overwrite a baseline created during the request', async t => {
  for (const action of ['push', 'pull']) {
    const d = syncDevice(t);
    if (action === 'push') d.edit(base);
    const raced = async (dir, verb) => {
      const status = await syncReply(base, 'v1')(dir, verb);
      if (verb !== 'status') {
        if (verb === 'pull') d.edit(next);
        writeFileSync(d.file('.sync.json'), 'new local baseline');
      }
      return status;
    };
    await assert.rejects(d.slot().begin(action, raced, offline), /stale slot/);
    assert.equal(d.yaml(), decodePins(action === 'push' ? base : next));
    assert.equal(d.state(), 'new local baseline');
    assert.deepEqual(readdirSync(d.cache), []);
  }
});

test('CN36-HARMONYOS local publication failure and racing push preserve the last usable undo pair', async t => {
  const d = syncDevice(t);
  await adoptSync(d, syncReply(base, 'v1'));
  await adoptSync(d, syncReply(next, 'v2'));
  const before = d.state();
  const replace = d.io.replace;
  for (const failure of ['/profile.yaml.sync.json', '/profile.yaml.bak', '/current']) {
    const op = d.slot();
    const third = syncReply(feedTwo, 'v3');
    const review = await op.begin('pull', third, offline);
    d.io.replace = (path, data) => {
      if (!path.startsWith(d.cache) && path.endsWith(failure)) throw new Error('disk full');
      replace(path, data);
    };
    await assert.rejects(op.confirm(review, third, offline), /disk full/);
    d.io.replace = replace;
    assert.equal(d.yaml(), decodePins(next));
    assert.equal(d.state(), before);
    assert.deepEqual((await d.slot().begin('undo', unexpected, offline)).candidate, base);
  }
  const undo = d.slot();
  const review = await undo.begin('undo', unexpected, offline);
  writeFileSync(d.file('.bak'), 'unreviewed');
  await assert.rejects(undo.confirm(review, unexpected, offline), /edited/);
  assert.equal(d.yaml(), decodePins(next));
  await assert.rejects(d.slot().begin('push', async (dir, action) => {
    const result = await syncReply(next, 'v4')(dir, action);
    d.edit(feedThree);
    return result;
  }, offline), /stale slot/);
  assert.equal(d.yaml(), decodePins(feedThree));
  assert.equal(d.state(), before);
});

test('CN77-HARMONYOS: missing, contradictory and malformed source ranges never authorize a false match', () => {
  const edit = new SourceEdit(base, false);
  const range = { old_lines: 1, new_lines: 1, first_line: 1, old_span: 1, new_span: 1 };
  const describe = source_range => edit.preview(next, () => JSON.stringify({ ...JSON.parse(compare()), source_range }));
  assert.ok(describe(undefined).startsWith('原文对照：未提供行范围\n'));
  for (const invalid of [null, {}, [], 'private', { ...range, old_lines: 0 }, { ...range, new_lines: -1 },
    { ...range, first_line: undefined }, { ...range, first_line: null }, { ...range, first_line: 0 },
    { ...range, first_line: 2 }, { ...range, first_line: '1' }, { ...range, first_line: 1.5 },
    { ...range, old_span: -1 }, { ...range, new_span: '1' }, { ...range, old_span: 2 },
    { ...range, new_span: 0 }, { ...range, old_span: 0, new_span: 0 }, { ...range, new_lines: 2 },
    { ...range, old_lines: 2 ** 53, new_lines: 2 ** 53 },
    { ...range, first_line: null, old_span: 0, new_span: 0 }]) {
    assert.ok(describe(range).includes('首处差异：第 1 行'));
    assert.throws(() => describe(invalid), /invalid diff/);
    assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
  }
});

test('CN77-HARMONYOS: one text transition survives invalid input, not a changed source, page, discard or save', () => {
  const edit = new SourceEdit(base, false);
  const original = 'mode: rule';
  const pasted = '# 私有注释\r\nmode: rule';
  edit.replaceDraft(original, pasted);
  edit.preview(bytes(pasted), compare);
  edit.replaceDraft(pasted, '');
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
  assert.throws(() => edit.preview(bytes(''), unexpected), /invalid draft/);
  assert.throws(() => edit.undoDraft('', false, base, unexpected), /stale edit/);
  assert.throws(() => edit.undoDraft('', true, base.slice(0), unexpected), /stale edit/);
  assert.throws(() => edit.undoDraft('', true, base, () => next), /stale source/);
  assert.throws(() => edit.undoDraft('', true, base, () => { edit.clearPage(); return base; }), /stale undo/);
  assert.ok(edit.undoDraft('', true, base, () => base.slice(0)) === pasted);
  assert.throws(() => edit.undoDraft(pasted, true, base, unexpected), /stale undo/);
  for (const apply of [false, true]) {
    const sample = new SourceEdit(base, true);
    sample.replaceDraft(original, pasted);
    sample.preview(bytes(pasted), compare);
    let publishes = 0;
    sample.resolve(apply, apply, base, unexpected, (data, save) => {
      assert.ok(!save && digest(data) === digest(bytes(pasted)));
      publishes++;
    });
    assert.equal(publishes, apply ? 1 : 0);
    assert.throws(() => sample.undoDraft(pasted, true, base, unexpected), /stale undo/);
  }
});

test('CN36-HARMONYOS distinguishes simultaneous rule edits and reorder without disclosing lines', () => {
  const report = JSON.parse(compare());
  const describe = rules => SourceEdit.describe(JSON.stringify({ ...report, rules: { old_count: 3, new_count: 3, ...rules } }), base, next);
  const edited = { added_lines: ['DOMAIN,private.test,DIRECT'], removed_lines: ['MATCH,REJECT'] };
  for (const [rules, expected] of [
    [{ equal: true, order_changed: false }, '未变'],
    [{ equal: false, order_changed: false, ...edited }, '内容改变'],
    [{ equal: false, order_changed: true, added_lines: [], removed_lines: [] }, '顺序改变'],
    [{ equal: false, order_changed: true, ...edited }, '内容和顺序改变'],
    [{ equal: false, order_changed: true, removed_lines: ['private.test'] }, '内容和顺序改变']
  ]) {
    const summary = describe(rules);
    assert.ok(summary.includes(`规则数：3 → 3（${expected}）`));
    assert.doesNotMatch(summary, /private|REJECT/);
  }
  assert.doesNotMatch(describe({}), /未变|改变/);
  for (const invalid of [{ equal: true, ...edited }, { equal: true, order_changed: true }, { order_changed: 'false' },
                          { new_count: -1 }, { removed_lines: 'private.test' }]) {
    assert.throws(() => describe(invalid), /invalid diff/);
  }
});

test('CN36-HARMONYOS privacy: diff reports same-count edits without names or raw provider errors', () => {
  const report = JSON.parse(compare());
  report.rules = { old_count: 2, new_count: 2, equal: false, added_lines: ['private-token'] };
  report.nodes = { added: [], removed: [], changed: [{ name: 'private-token' }] };
  report.groups = { added: [{ name: 'private-token' }], removed: [], changed: [] };
  const summary = SourceEdit.describe(JSON.stringify(report), base, next);
  assert.match(summary, /内容改变/);
  assert.match(summary, /节点：新增 0 .*修改 1/);
  assert.doesNotMatch(summary, /private-token/);
  assert.equal(syncStatus('{"status":"private-token"}'), 'failed');
  assert.equal(syncStatus('{"error":"private-token","status":"pulled"}'), 'failed');
});

const feedUrl = 'https://feed.example:443/private-subscription?token=private-secret';
const feedOne = bytes("mode: rule\nproxy-groups:\n  - {name: Main, type: select, proxies: [REJECT, DIRECT]}\nrules: ['MATCH,Main']\n");
const feedTwo = bytes("mode: rule\nrules: ['MATCH,REJECT']\n");
const feedThree = bytes("mode: rule\nrules: ['DOMAIN,example.org,REJECT', 'MATCH,REJECT']\n");
const feedInspect = data => {
  if (![feedOne, feedTwo, feedThree].includes(data)) throw new Error('private-subscription');
};

function feedLibrary(t, secure = true) {
  const dir = mkdtempSync(join(tmpdir(), 'clashnext-subscriptions-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const vault = new Map();
  const record = join(dir, 'index');
  const current = join(dir, 'active');
  const path = (scope, revision) => join(dir, scope + '-' + revision);
  writeFileSync(record, '[]');
  const store = {
    digest, index: () => readFileSync(record, 'utf8'),
    remember(scope, address) { if (secure) vault.set(scope, address); return secure; },
    address: scope => vault.get(scope), forget: scope => vault.delete(scope),
    discard: (scope, revision) => rmSync(path(scope, revision), { force: true }),
    read: (scope, revision) => Uint8Array.from(readFileSync(path(scope, revision))).buffer,
    save(expected, next, review) {
      if (expected !== store.index()) throw new Error('conflict');
      if (review) {
        writeFileSync(path(review.scope, review.revision), new Uint8Array(review.data));
        writeFileSync(current, Buffer.concat([Buffer.from('\0' + review.scope), Buffer.from(review.data)]));
      }
      writeFileSync(record, next);
    }
  };
  const book = new Subscriptions(store);
  book.foreground(true);
  book.add(sourceA, feedUrl);
  const refresh = data => book.refresh(sourceA, Date.now(), false, async () => data, feedInspect);
  const active = () => unpackImport(Uint8Array.from(readFileSync(current)).buffer, sourceHash, decodePins);
  return { book, store, refresh, active, path };
}

test('CN77-HARMONYOS: cancelling candidate or history review retains the active subscription and history', async t => {
  const { book, store, refresh, active } = feedLibrary(t);
  await refresh(feedOne);
  book.confirm(book.begin(sourceA, digest(feedOne), true), () => selections(sourceA).verify({}));
  await refresh(feedTwo);
  const before = store.index();
  const candidate = book.begin(sourceA, digest(feedTwo), true);
  book.cancel(candidate);
  assert.throws(() => book.confirm(candidate, unexpected), /stale/);
  assert.ok(store.index() === before && digest(active().data) === digest(feedOne));
  book.confirm(book.begin(sourceA, digest(feedTwo), true), () => selections(sourceA).verify({}));
  const after = store.index();
  const previous = book.begin(sourceA, digest(feedOne), false);
  book.cancel(previous);
  assert.throws(() => book.confirm(previous, unexpected), /stale/);
  assert.ok(store.index() === after && digest(active().data) === digest(feedTwo));
});

test('HarmonyOS subscriptions: HTTPS authority, redirects and bounded streamed Clash body', () => {
  for (const bad of ['http://feed.example/', 'https://user:secret@feed.example', 'https://@feed.example',
    'https://feed.example#', 'https://feed.example:8443/', 'https://feed.example\\@host.example',
    'https://feed.example\n', 'https://localhost', 'https://127.0.0.1', 'https://feed.example/%zz',
    feedUrl.padEnd(8193, 'x')]) assert.throws(() => checkAddress(bad));
  checkAddress(feedUrl.padEnd(8192, 'x'));
  const response = new SubscriptionBody();
  assert.throws(() => response.finish(200));
  response.append(feedOne.slice(0, 5));
  response.append(feedOne.slice(5));
  for (const status of [206, 301, 302, 307, 308, 401, 500]) assert.throws(() => response.finish(status));
  assert.deepEqual(response.finish(200), feedOne);
  assert.equal(response.append(new ArrayBuffer(SUBSCRIPTION_LIMIT - feedOne.byteLength)), true);
  assert.equal(response.finish(200).byteLength, SUBSCRIPTION_LIMIT);
  assert.equal(response.append(new ArrayBuffer(1)), false);
  assert.throws(() => response.finish(200), 'do not accept a truncated prefix');
});

test('HarmonyOS subscriptions: isolated confirmations, stale dialogs and removed-source responses', async t => {
  const { book, store, refresh, active } = feedLibrary(t);
  await refresh(feedOne);
  const old = book.begin(sourceA, digest(feedOne), true);
  book.add(sourceB, feedUrl + '2');
  await book.refresh(sourceB, 500, false, async () => feedTwo, feedInspect);
  const second = book.begin(sourceB, digest(feedTwo), true);
  assert.throws(() => book.confirm(old, unexpected), /stale/);
  book.confirm(second, () => selections(sourceB).verify({}));
  assert.deepEqual(active(), { scope: sourceB, data: feedTwo });
  assert.throws(() => book.confirm(second, unexpected), /stale/);
  book.select(sourceA);
  assert.throws(() => book.begin(sourceA, digest(feedTwo), false));
  assert.equal(book.rows()[0].candidate, digest(feedOne));
  const review = book.begin(sourceA, digest(feedOne), true);
  book.select(sourceB);
  book.select(sourceA);
  assert.throws(() => book.confirm(review, unexpected), /stale/);
  let deliver;
  const pending = book.refresh(sourceA, 600, false, () => new Promise(resolve => { deliver = resolve; }), feedInspect);
  book.remove(sourceA);
  deliver(feedThree);
  await pending;
  assert.equal(store.address(sourceA), undefined);
  assert.deepEqual(book.rows().map(r => [r.scope, r.candidate, r.confirmed]), [[sourceB, '', digest(feedTwo)]]);
  assert.deepEqual(active(), { scope: sourceB, data: feedTwo });
  assert.doesNotMatch(JSON.stringify(book.rows()) + store.index(), /private-|feed\.example|token=|MATCH/);
});

test('HarmonyOS subscriptions: opt-in foreground updates throttle failures and never overlap or auto-import', async t => {
  const { book, store, active } = feedLibrary(t);
  const now = 4 * REFRESH_INTERVAL;
  assert.equal(book.due(now), '');
  book.toggle(sourceA);
  assert.equal(book.due(now), sourceA);
  let finish;
  const pending = book.refresh(sourceA, now, true, () => new Promise(resolve => { finish = resolve; }), feedInspect);
  let requests = 0;
  await book.refresh(sourceA, now + 10, false, async () => { requests++; return feedTwo; }, feedInspect);
  assert.equal(requests, 0);
  book.foreground(false);
  finish(feedOne);
  await pending;
  assert.equal(book.rows()[0].candidate, '');
  assert.equal(book.due(now * 2), '');
  const restarted = new Subscriptions(store);
  restarted.foreground(true);
  assert.equal(restarted.due(now + REFRESH_INTERVAL - 1), '');
  await restarted.refresh(sourceA, now + REFRESH_INTERVAL, true, async () => { throw new Error(feedUrl); }, feedInspect);
  assert.match(restarted.rows()[0].health, /下载失败/);
  assert.equal(restarted.due(now + REFRESH_INTERVAL + 1), '');
  assert.doesNotMatch(JSON.stringify(restarted.rows()), /token|private/);
  await restarted.refresh(sourceA, now + REFRESH_INTERVAL * 2, true, async () => feedTwo, feedInspect);
  assert.equal(restarted.rows()[0].candidate, digest(feedTwo));
  assert.equal(restarted.rows()[0].confirmed, '');
  assert.throws(active, /ENOENT/);
});

test('HarmonyOS subscriptions: invalid pins, failed imports and refresh errors preserve last live rollback across restart', async t => {
  const { book, store, refresh, active, path } = feedLibrary(t);
  await refresh(feedOne);
  const pins = selections(sourceA, bytes('{"Main":"REJECT"}'));
  book.confirm(book.begin(sourceA, digest(feedOne), true), () => pins.verify({
    Main: { name: 'Main', kind: 'select', now: 'REJECT', all: ['REJECT', 'DIRECT'] } }));
  assert.equal(book.observed(sourceB, digest(feedOne)), false);
  assert.equal(book.observed(sourceA, digest(feedTwo)), false);
  assert.equal(book.observed(sourceA, digest(feedOne)), true);
  await refresh(feedTwo);
  const stale = book.begin(sourceA, digest(feedTwo), true);
  await refresh(bytes('bad: ['));
  assert.match(book.rows()[0].health, /校验失败/);
  assert.throws(() => book.confirm(stale, unexpected), /stale/);
  assert.throws(() => book.confirm(book.begin(sourceA, digest(feedTwo), true), () => pins.verify({})), /apply/);
  assert.deepEqual(active().data, feedOne);
  const before = store.index();
  const save = store.save;
  store.save = () => { throw new Error('write'); };
  assert.throws(() => book.confirm(book.begin(sourceA, digest(feedTwo), true), () => selections(sourceA).verify({})), /apply/);
  store.save = save;
  assert.equal(store.index(), before);
  assert.equal(book.rows()[0].confirmed, digest(feedOne));
  assert.deepEqual(active().data, feedOne);
  book.confirm(book.begin(sourceA, digest(feedTwo), true), () => selections(sourceA).verify({}));
  await refresh(feedThree);
  book.confirm(book.begin(sourceA, digest(feedThree), true), () => selections(sourceA).verify({}));
  const reopened = new Subscriptions(store);
  reopened.foreground(true);
  assert.equal(reopened.rows()[0].previous, digest(feedTwo));
  assert.equal(reopened.rows()[0].good, digest(feedOne));
  const changed = reopened.begin(sourceA, digest(feedTwo), false);
  writeFileSync(path(sourceA, digest(feedTwo)), 'corrupt');
  assert.throws(() => reopened.confirm(changed, () => selections(sourceA).verify({})), /apply/);
  assert.deepEqual(active().data, feedThree);
  reopened.confirm(reopened.begin(sourceA, digest(feedOne), false), () => selections(sourceA).verify({}));
  assert.deepEqual(active(), { scope: sourceA, data: feedOne });
});

test('HarmonyOS subscriptions: a damaged confirmed copy requires review before repair', async t => {
  const { book, refresh, path, store } = feedLibrary(t);
  const revision = digest(feedOne);
  await refresh(feedOne);
  book.confirm(book.begin(sourceA, revision, true), () => selections(sourceA).verify({}));
  await refresh(feedOne);
  assert.equal(book.rows()[0].candidate, '');
  writeFileSync(path(sourceA, revision), 'corrupt');
  await refresh(feedOne);
  assert.equal(book.rows()[0].candidate, revision);
  assert.throws(() => book.begin(sourceA, revision, false));
  book.confirm(book.begin(sourceA, revision, true), () => selections(sourceA).verify({}));
  assert.deepEqual(store.read(sourceA, revision), feedOne);
});

test('HarmonyOS subscriptions: unavailable Asset Store is foreground-only, never retained in the index', async t => {
  const { book, store, refresh } = feedLibrary(t, false);
  await refresh(feedOne);
  assert.equal(book.rows()[0].secure, false);
  const review = book.begin(sourceA, digest(feedOne), true);
  book.foreground(false);
  book.foreground(true);
  assert.throws(() => book.confirm(review, unexpected), /stale/);
  assert.deepEqual(book.rows(), []);
  assert.equal(store.index(), '[]');
});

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
    }), /save conflict/);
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
  for (const [status, failure] of [['conflict', /save conflict/], ['busy', /save busy/], ['invalid', /save failed/],
    ['io', /save failed/], ['saved', /save failed/]]) {
    assert.throws(() => confirm((data, expected) => {
      assert.equal(expected, digest(base));
      assert.equal(data, next);
      return JSON.stringify({ status, revision: 'bad' });
    }), failure);
    assert.equal(current, opened);
  }
  confirm(saved);
  assert.equal(current.data, next);
  current.save(base, true, offline, (data, expected) => {
    assert.equal(expected, digest(next));
    return saved(data);
  });
});

const DRAFT_CONFLICT = '草稿未保存。已保存的配置在编辑期间被外部替换，新内容未被覆盖。请点「保留原配置」放弃这份草稿，再重新打开「编辑源文本」读取最新内容。';

test('opening the editor rereads the saved copy; an unreadable copy blocks editing', t => {
  const dir = mkdtempSync(join(tmpdir(), 'clashnext-reopen-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'profile.yaml');
  const read = () => {
    const data = readFileSync(path);
    return data.buffer.slice(data.byteOffset, data.byteOffset + data.length);
  };
  writeFileSync(path, 'mode: rule');
  const opened = ProfileSession.reopen(read(), digest, read, offline);
  assert.equal(opened.refreshed(read, digest, offline), opened);
  writeFileSync(path, 'mode: direct');
  const latest = opened.refreshed(read, digest, offline);
  assert.equal(decodePins(latest.data), 'mode: direct');
  assert.equal(latest.managed(), true);
  assert.equal(decodePins(opened.data), 'mode: rule');
  // The reread session saves against the replacement's revision, not the one it replaced.
  latest.save(next, true, offline, (data, expected) => {
    assert.equal(expected, digest(bytes('mode: direct')));
    return saved(data);
  });
  const imported = new ProfileSession(base, false);
  const reread = imported.refreshed(read, unexpected, unexpected);
  assert.equal(decodePins(reread.data), 'mode: direct');
  assert.equal(reread.managed(), false);
  const sample = new ProfileSession(base, true);
  assert.equal(sample.refreshed(unexpected, unexpected, unexpected), sample);
  assert.throws(() => opened.refreshed(read, digest, () => false), /stale copy/);
  rmSync(path);
  assert.throws(() => opened.refreshed(read, digest, offline), /ENOENT/);
});

test('a draft never overwrites a copy replaced during editing; the editor says to discard and reopen', t => {
  const dir = mkdtempSync(join(tmpdir(), 'clashnext-draft-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'profile.yaml');
  const read = () => {
    const data = readFileSync(path);
    return data.buffer.slice(data.byteOffset, data.byteOffset + data.length);
  };
  writeFileSync(path, 'mode: rule');
  const opened = ProfileSession.reopen(read(), digest, read, offline);
  const edit = new SourceEdit(opened.data, false);
  edit.preview(next, compare);
  const external = 'mode: direct\nmixed-port: 7891\n';
  writeFileSync(path, external);
  const publish = data => writeFileSync(path, new Uint8Array(data));
  for (const managed of [true, false]) {
    assert.equal(editFailure(rejection(() => edit.resolve(true, true, opened.data, read, publish)), managed), DRAFT_CONFLICT);
    assert.equal(readFileSync(path, 'utf8'), external);
  }
  // The store detects a replacement that lands after the editor's own comparison.
  writeFileSync(path, 'mode: rule');
  const raced = rejection(() => edit.resolve(true, true, opened.data, read, data => {
    opened.save(data, true, offline, () => {
      writeFileSync(path, external);
      return '{"status":"conflict"}';
    });
  }));
  assert.equal(editFailure(raced, true), DRAFT_CONFLICT);
  assert.equal(readFileSync(path, 'utf8'), external);
  // Only an editor reopened on the replacement may save over it.
  const latest = opened.refreshed(read, digest, offline);
  const reopened = new SourceEdit(latest.data, false);
  reopened.preview(next, compare);
  reopened.resolve(true, true, latest.data, read, publish);
  assert.equal(readFileSync(path, 'utf8'), 'mode: global');
  const busy = rejection(() => opened.save(next, true, offline, () => '{"status":"busy"}'));
  assert.equal(editFailure(busy, true), '草稿未保存。另一项保存正在进行，请稍后再确认。');
  assert.equal(editFailure(Error('save failed'), true), '版本冲突或保存失败，已保留草稿与原会话。');
  assert.equal(editFailure(Error('stale edit'), false), '无法应用，请检查连接状态和本地配置。');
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
const routeDefaults = { 'tun.auto-route': true, 'tun.auto-detect-interface': true, 'tun.strict-route': true };
const runtimeReply = { status: 'ok', format: 0, profile: '# 运行配置\ndns: { ipv6: false }',
  effective: { ...routeDefaults, mode: 'rule', 'dns.ipv6': false, 'mixed-port': 7891, 'allow-lan': false } };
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
const defaults = { 'mixed-port': 7890, 'allow-lan': false, 'log-level': 'info', 'sniffer.enable': false,
  'sniffer.protocols': ['tls', 'http'], 'sniffer.skip-domain': [], 'tun.mtu': 1420,
  ...routeDefaults };
const origins = local => Object.fromEntries(Object.entries(defaults).map(([key, value]) => [key,
  Object.hasOwn(local, key) ? { source: 'local', value: local[key] } : { source: 'inherited', value }]));
const report = {
  status: 'ok', applied: false, revision: digest(base), runtime_revision: digest(bytes(runtimeReply.profile)),
  settings: { ...inheritedDns, ...origins({}), mode: { source: 'inherited', value: 'rule' }, 'dns.ipv6': { source: 'local', value: false } }
};
const preview = settings => settings.preview(base, bytes, () => JSON.stringify(report));

function cloudForm(s3) {
  const target = Object.assign(new SyncTarget(), { s3, endpoint: s3 ? 'https://storage.invalid' : 'https://storage.invalid/prefs.cns',
    region: 'test-1', bucket: 'separate', objectKey: 'prefs.cns', pathStyle: true });
  const auth = Object.assign(new SyncCredentials(), { user: 'example', secret: 'service-only', password: 'vault-only' });
  return { target, auth, keys: ['dns.ipv6'], source: digest(base), session: 'local-session', vpn: 'offline' };
}

for (const s3 of [false, true]) {
  test('CN39-HARMONYOS cloud ' + (s3 ? 'S3' : 'WebDAV') + ': selected push, target and session races, no replay', async t => {
    t.mock.timers.enable({ apis: ['Date'], now: 1000 });
    for (const change of ['target', 'session', 'vpn', 'source', 'keys', 'account', 'folder', 'expire', 'cancel', 'conflict',
      'mixed', 'unchanged', 'same', 'pushed']) {
      const form = cloudForm(s3);
      const settings = '{"mixed-port":7891,"mode":"global","dns.ipv6":false}';
      let state = new PreferenceState(settings, sourceHash, '1:9007199254740992');
      const calls = [];
      const revision = sourceHash('remote');
      const op = new PreferenceCloud(() => ({ ...form, state }), sourceHash, async raw => {
        const req = JSON.parse(raw);
        calls.push(req);
        assert.equal(req.storage.action, 'push');
        assert.equal(req.storage.provider, s3 ? 's3' : 'webdav');
        assert.equal(req.storage.key, s3 ? 'prefs.cns' : '');
        assert.equal(req.storage.path_style, s3);
        assert.equal(req.local, '{"dns.ipv6":false}');
        assert.match(req.context, /^[0-9a-f]{64}$/);
        assert.deepEqual(req.selection, ['dns.ipv6']);
        const selected = JSON.parse(req.local);
        if (calls.length === 1) {
          assert.equal('expect_revision' in req, false);
          return JSON.stringify({ status: 'preview', applied: false, revision, before: change === 'same' ? selected : {},
            selected, changed: change !== 'same' });
        }
        assert.deepEqual(req, { ...calls[0], expect_revision: revision });
        if (change === 'mixed') return JSON.stringify({ status: 'pushed', error: 'failed', selected, applied: false });
        return JSON.stringify({ status: change, selected, applied: false });
      }, new PreferenceDocuments());
      const review = await op.preview(true, unexpected);
      if (change === 'same') {
        assert.equal(review, undefined);
        assert.equal(calls.length, 1);
        continue;
      }
      assert.doesNotMatch(JSON.stringify(review), /storage|prefs.cns|example|only|mixed-port|global/);
      if (change === 'target') {
        if (s3) form.target.objectKey = 'other.cns';
        else form.target.endpoint += '.other';
      }
      if (['session', 'vpn', 'source'].includes(change)) form[change] += '-changed';
      if (change === 'keys') form.keys = ['mode'];
      if (change === 'account') form.auth.setUser('other');
      if (change === 'folder') state = new PreferenceState(settings, sourceHash, '1:9007199254740993');
      if (change === 'expire') t.mock.timers.tick(120000);
      if (change === 'cancel') op.cancel();
      if (change === 'pushed' || change === 'unchanged') assert.equal(await op.confirm(review, unexpected), change);
      else await assert.rejects(op.confirm(review, unexpected));
      await assert.rejects(op.confirm(review, unexpected), /expired/);
      assert.equal(calls.length, ['pushed', 'unchanged', 'conflict', 'mixed'].includes(change) ? 2 : 1);
    }
  });
}

test('CN39-HARMONYOS cloud pull: disk races, denied access, verified publication and offline undo preserve checkpoint', async t => {
  const device = syncDevice(t);
  await adoptSync(device, syncReply(base, 'remote-v1'));
  const checkpoint = device.state();
  const path = join(device.files, 'dns-settings.json');
  const read = () => new PreferenceState(existsSync(path) ? readFileSync(path, 'utf8') : undefined, sourceHash,
    `1:${lstatSync(device.files, { bigint: true }).ino}`);
  const docs = new PreferenceDocuments();
  const candidate = value => value.preview(base, bytes, () => JSON.stringify({ ...report,
    settings: { ...report.settings, ...origins(JSON.parse(value.json())),
      'dns.ipv6': { source: value.mode === 'follow' ? 'inherited' : 'local', value: value.mode === 'on' } } }));
  const save = review => {
    let replaced = false;
    review.before.settings.save(review.candidate, candidate, offline,
      () => read().checked(replaced ? review.after : review.before.revision), text => {
        device.io.replace(path, text);
        replaced = true;
      }, review.preview);
    return true;
  };
  const original = '{"mixed-port":8080,"ipv6":true}';
  for (const change of ['empty', 'disk', 'folder', 'session', 'wrong values', 'applied', 'pulled', 'denied']) {
    const form = cloudForm(false);
    const before = read();
    const selected = { 'dns.ipv6': change === 'denied' };
    const op = new PreferenceCloud(() => ({ ...form, state: read() }), sourceHash, async raw => {
      const req = JSON.parse(raw);
      assert.equal(req.storage.action, 'pull');
      assert.equal(req.local, change === 'denied' ? '{"dns.ipv6":false}' : '{}');
      if (!req.expect_revision) return JSON.stringify({ status: 'preview', before: JSON.parse(req.local), selected,
        applied: false, changed: true, revision: sourceHash('preview') });
      if (change === 'empty') writeFileSync(path, '{}');
      if (change === 'disk') writeFileSync(path, '{"mixed-port":8888}');
      if (change === 'folder') {
        renameSync(device.files, device.files + '-old');
        mkdirSync(device.files);
        writeFileSync(path, original);
      }
      if (change === 'session') form.session += '-changed';
      if (change === 'denied') return JSON.stringify({ status: 'pulled', code: 'access_denied', error: 'denied', selected, applied: false });
      return JSON.stringify({ status: 'pulled', selected: change === 'wrong values' ? { 'dns.ipv6': true } : selected,
        applied: change === 'applied' });
    }, docs);
    const review = await op.preview(false, candidate);
    assert.equal(read().revision, before.revision);
    if (change === 'pulled') {
      assert.equal(await op.confirm(review, save), 'pulled');
      assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), { ...JSON.parse(original), 'dns.ipv6': false });
      continue;
    }
    try {
      await assert.rejects(op.confirm(review, save), change === 'denied' ? /access_denied/ : /changed|invalid result/);
      await assert.rejects(op.confirm(review, save), /expired/);
      if (change === 'folder') assert.equal(readFileSync(path, 'utf8'), original);
    } finally {
      if (change === 'folder' && existsSync(device.files + '-old')) {
        rmSync(device.files, { recursive: true });
        renameSync(device.files + '-old', device.files);
      }
    }
    if (change === 'denied') {
      assert.deepEqual(form.auth, new SyncCredentials());
      assert.equal(docs.canUndo(), true);
    }
    if (change === 'empty' || change === 'disk') {
      assert.equal(readFileSync(path, 'utf8'), change === 'empty' ? '{}' : '{"mixed-port":8888}');
      writeFileSync(path, original);
    } else assert.equal(read().revision, before.revision);
  }
  const undo = docs.undo(read(), candidate, sourceHash);
  await docs.confirm(undo, () => ['dns.ipv6'], offline, unexpected, save);
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), JSON.parse(original));
  assert.equal(docs.canUndo(), false);
  assert.deepEqual(device.state(), checkpoint);
});

test('CN39-HARMONYOS preferences distinguish false from inheritance and reject unselected fields', () => {
  const state = DnsSettings.parse('{"mixed-port":7891,"dns.ipv6":false,"dns.listen":"127.0.0.1:1053"}');
  const keys = ['mode', 'dns.ipv6'];
  assert.equal(state.preferences(keys, false), '{"dns.ipv6":false}');
  assert.equal(state.preferences(['dns.ipv6']), '{"dns.ipv6":false}');
  assert.throws(() => state.preferences(keys), /inherited/);
  for (const invalid of [[], ['mode', 'mode'], ['mixed-port'], ['dns.listen'], ['dns.nameserver'], ['allow-lan'], ['__proto__']]) {
    assert.throws(() => preferenceSelection(invalid), /selection/);
    assert.throws(() => state.preferences(invalid), /selection/);
    assert.throws(() => state.withPreferences(invalid, '{}'), /selection/);
  }
  for (const patch of ['{}', '{"mode":"rule","ipv6":false}', '{"mode":"rule","mixed-port":1}',
    '{"mode":"rule","mode":"direct"}', '{"mode":"follow"}', '{"mode":false}']) {
    assert.throws(() => state.withPreferences(['mode'], patch));
  }
  const applied = state.withPreferences(keys, '{"mode":"direct","dns.ipv6":true}');
  assert.deepEqual(JSON.parse(applied.json()), { 'mixed-port': 7891, 'dns.ipv6': true, mode: 'direct', 'dns.listen': '127.0.0.1:1053' });
  assert.equal(applied.withPreferences(keys, state.preferences(keys, false), true).json(), state.json());
});

test('CN39-HARMONYOS pending preferences expire and reject cancellation, changed session or selection during read', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const docs = new PreferenceDocuments();
  const state = new PreferenceState(undefined, sourceHash, '1:2');
  const keys = () => ['dns.ipv6'];
  const begin = () => docs.review(state, keys(), '{"dns.ipv6":false}', 'file-a', preview, sourceHash);
  let session = true;
  let selected = keys();
  for (const change of [() => docs.cancel(), () => { session = false; }, () => { selected = ['ipv6']; },
    () => t.mock.timers.tick(120000)]) {
    session = true;
    selected = keys();
    const pending = begin();
    await assert.rejects(docs.confirm(pending, () => selected, () => session,
      async () => { change(); return 'file-a'; }, unexpected), /changed preference review/);
    await assert.rejects(docs.confirm(pending, keys, offline, unexpected, unexpected), /expired/);
    assert.equal(docs.canUndo(), false);
  }
  const old = begin();
  const fresh = begin();
  await assert.rejects(docs.confirm(old, keys, offline, unexpected, unexpected), /expired/);
  await assert.rejects(docs.confirm(fresh, keys, offline, async () => 'file-a', () => false), /save failed/);
  assert.equal(docs.canUndo(), false);
});

test('CN39-HARMONYOS settings versions guard missing versus empty, external edits and undo without media', async t => {
  const device = syncDevice(t);
  await adoptSync(device, syncReply(base, 'remote-v1'));
  const checkpoint = device.state();
  const path = join(device.files, 'dns-settings.json');
  const media = join(device.cache, 'selected.cns');
  writeFileSync(media, 'selected ciphertext');
  const file = async () => digest(readFileSync(media));
  const read = () => new PreferenceState(existsSync(path) ? readFileSync(path, 'utf8') : undefined, sourceHash,
    `1:${lstatSync(device.files, { bigint: true }).ino}`);
  const docs = new PreferenceDocuments();
  const keys = () => ['dns.ipv6'];
  const candidate = value => value.preview(base, bytes, () => JSON.stringify({ ...report,
    settings: { ...report.settings, ...origins(JSON.parse(value.json())),
      'dns.ipv6': { source: value.mode === 'follow' ? 'inherited' : 'local', value: value.mode === 'on' } } }));
  const begin = async () => docs.review(read(), keys(), '{"dns.ipv6":false}', await file(), candidate, sourceHash);
  const save = review => {
    let replaced = false;
    review.before.settings.save(review.candidate, candidate, offline,
      () => read().checked(replaced ? review.after : review.before.revision), text => {
        device.io.replace(path, text);
        replaced = true;
      }, review.preview);
    return true;
  };
  const missing = await begin();
  writeFileSync(path, '{}');
  await assert.rejects(docs.confirm(missing, keys, offline, file, save), /stale settings/);
  const empty = await begin();
  rmSync(path);
  await assert.rejects(docs.confirm(empty, keys, offline, file, save), /stale settings/);
  assert.equal(existsSync(path), false);
  const changed = await begin();
  const before = { 'mixed-port': 8000, ipv6: true };
  writeFileSync(path, JSON.stringify(before));
  await assert.rejects(docs.confirm(changed, keys, offline, file, save), /stale settings/);
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), before);
  const reordered = await begin();
  writeFileSync(path, '{"ipv6":true,"mixed-port":8000}');
  await assert.rejects(docs.confirm(reordered, keys, offline, file, save), /stale settings/);
  await docs.confirm(await begin(), keys, offline, file, save);
  const applied = readFileSync(path, 'utf8');
  assert.deepEqual(JSON.parse(applied), { ...before, 'dns.ipv6': false });
  rmSync(media);
  const undo = docs.undo(read(), candidate, sourceHash);
  writeFileSync(path, '{"mixed-port":8080}');
  await assert.rejects(docs.confirm(undo, keys, offline, unexpected, save), /stale settings/);
  assert.throws(() => docs.undo(read(), candidate, sourceHash), /stale settings/);
  assert.equal(readFileSync(path, 'utf8'), '{"mixed-port":8080}');
  device.io.replace(path, applied);
  await docs.confirm(docs.undo(read(), candidate, sourceHash), keys, offline, unexpected, save);
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), before);
  assert.equal(docs.canUndo(), false);
  assert.equal(device.state(), checkpoint);
  assert.equal(device.yaml(), decode(base));
});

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
    const previous = { ...report.settings, ...origins(prior) };
    const inherited = settings => settings.preview(base, bytes, () => JSON.stringify({ ...report, settings: previous }));
    const validate = settings => settings.preview(base, bytes, (profile, options) => {
      assert.equal(profile, base);
      assert.deepEqual(JSON.parse(decode(options)), { ...prior, [key]: value });
      return JSON.stringify({ ...report, settings: { ...previous, [key]: local } });
    });
    assert.throws(() => original.save(candidate, inherited, offline, read, unexpected), /invalid DNS/);
    original.save(candidate, validate, offline, read, replace);
    const saved = read();
    assert.equal(saved.advancedDraft(key), draft);
    assert.deepEqual(JSON.parse(stored), { ...prior, [key]: value });
    const clear = saved.withAdvanced(key);
    assert.throws(() => saved.save(clear, inherited, offline, () => original, unexpected), /stale/);
    saved.save(clear, inherited, offline, read, replace);
    assert.equal(read().advancedDraft(key), undefined);
    assert.deepEqual(JSON.parse(stored), prior);
  }
});

const edits = {
  'allow-lan': ['false', false],
  'mixed-port': ['65535', 65535], 'log-level': ['warning', 'warning'], 'sniffer.enable': ['true', true],
  'sniffer.protocols': ['http,tls', ['http', 'tls']], 'sniffer.skip-domain': ['+.test\n*.lan', ['+.test', '*.lan']],
  'tun.mtu': ['9000', 9000], 'tun.auto-route': ['false', false], 'tun.auto-detect-interface': ['false', false],
  'tun.strict-route': ['false', false]
};

test('each entry of the local override picker survives restart, composes and clears without losing other keys', t => {
  const dir = mkdtempSync(join(tmpdir(), 'clashnext-overrides-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'dns-settings.json');
  const prior = { mode: 'rule', ipv6: false, 'dns.ipv6': false, 'dns.nameserver': ['https://resolver.test/private?token=hidden'] };
  writeFileSync(path, JSON.stringify(prior));
  const read = () => DnsSettings.parse(readFileSync(path, 'utf8'));
  const replace = text => { writeFileSync(path + '.tmp', text); renameSync(path + '.tmp', path); };
  const review = expected => settings => settings.preview(base, bytes, (source, options) => {
    assert.equal(source, base);
    assert.deepEqual(JSON.parse(decode(options)), expected);
    return JSON.stringify({ ...report, revision: digest(options), settings: { ...report.settings, ...origins(expected),
      mode: { source: 'local', value: 'rule' } } });
  });
  assert.deepEqual(OVERRIDES.map(field => field.key).sort(), Object.keys(edits).sort());
  const expected = { ...prior };
  for (const { key } of OVERRIDES) {
    const original = read();
    const [draft, value] = edits[key];
    const candidate = original.withOverride(key, draft);
    expected[key] = value;
    const reviewed = review(expected)(candidate);
    if (key === 'log-level') assert.equal(reviewed.candidates[key], '警告');
    assert.equal(JSON.stringify(reviewed).includes('token'), false);
    assert.equal(read().overrideDraft(key), undefined);
    original.save(candidate, review(expected), offline, read, replace, reviewed);
    assert.equal(read().overrideDraft(key), draft);
    assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), expected);
  }
  const reopened = read();
  const runtime = reopened.compose(next, bytes, (source, options) => {
    assert.equal(source, next);
    assert.deepEqual(JSON.parse(decode(options)), expected);
    return JSON.stringify({ ...runtimeReply, effective: expected });
  });
  assert.equal(runtime.mtu, 9000);
  assert.equal(reopened.withRouting('direct').edit('on', '').overrideDraft('tun.mtu'), '9000');
  for (const { key } of OVERRIDES) {
    const original = read();
    const clear = original.withOverride(key);
    delete expected[key];
    const reviewed = review(expected)(clear);
    original.save(clear, review(expected), offline, read, replace, reviewed);
    assert.equal(read().overrideDraft(key), undefined);
    assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), expected);
  }
  assert.deepEqual(JSON.parse(read().json()), prior);
  assert.equal(read().compose(base, bytes, () => JSON.stringify({ ...runtimeReply,
    effective: { ...runtimeReply.effective, 'tun.mtu': 1420 } })).mtu, 1500);
});

for (const key of Object.keys(routeDefaults)) {
  test(`HarmonyOS TUN_ROUTE_GATE ${key}: save, restart, inherit and repair without blocking offline composition`, () => {
    let stored = '{"dns.ipv6":false}';
    const read = () => DnsSettings.parse(stored);
    const source = bytes(`tun:\n  ${key.slice(4)}: false\n# secret-token`);
    const review = settings => settings.preview(source, bytes, (_, options) => {
      const local = JSON.parse(decode(options));
      const entry = Object.hasOwn(local, key) ? { source: 'local', value: local[key] } : { source: 'inherited', value: false };
      return JSON.stringify({ ...report, revision: digest(options), settings: { ...report.settings, [key]: entry } });
    });
    const save = draft => {
      const current = read();
      const candidate = current.withOverride(key, draft);
      return current.save(candidate, review, offline, read, text => { stored = text; }, review(candidate));
    };
    const compose = value => read().compose(source, bytes, () => JSON.stringify({ ...runtimeReply,
      profile: decode(source), effective: { ...runtimeReply.effective, [key]: value } }));
    const blocked = saved => {
      assert.equal(saved.candidates[key], '关');
      const runtime = compose(false);
      assert.equal(decode(runtime.bytes), decode(source)); // offline trace still receives the profile
      assert.equal(runtime.vpnBlock, key);
      const message = applyStatus(saved, { runtimeRevision: saved.runtime, mode: 'rule', mtu: 1500 }, false);
      assert.equal(message, vpnBlockMessage(runtime.vpnBlock));
      assert.ok(message.includes(key));
      assert.match(message, /已关闭，无法启动 VPN.*本机覆写.*「开」/);
      assert.doesNotMatch(message, /已生效|secret-token/);
      assert.equal(launchFailure('current', 'current', key), message);
    };
    const staged = value => stagedVpnBlock(JSON.stringify({ ...report, settings: { ...report.settings,
      [key]: { source: 'inherited', value } } }));
    assert.equal(staged(false), key);
    assert.equal(staged(true), '');
    assert.throws(() => staged('false'), /invalid effective TUN route/);
    assert.throws(() => stagedVpnBlock(JSON.stringify({ ...report, status: 'invalid' })), /invalid settings report/);
    blocked(review(read()));
    assert.equal(save('true').vpnBlock, '');
    assert.equal(compose(true).vpnBlock, '');
    assert.throws(() => compose(false), /override mismatch/);
    blocked(save('false'));
    assert.equal(read().overrideDraft(key), 'false');
    blocked(save(undefined));
    assert.equal(read().overrideDraft(key), undefined);
    for (const bad of [undefined, 'false', null, 0]) assert.throws(() => compose(bad), /invalid effective TUN route/);
  });
}

test('HarmonyOS TUN_ROUTE_GATE: defaults, ordered refusals and launch-scoped errors', () => {
  const settings = new DnsSettings();
  const effective = { ...runtimeReply.effective, 'tun.auto-route': false, 'tun.auto-detect-interface': false,
    'tun.strict-route': false, 'allow-lan': true };
  const block = () => settings.compose(base, bytes, () => JSON.stringify({ ...runtimeReply, effective })).vpnBlock;
  for (const key of Object.keys(routeDefaults)) {
    assert.equal(block(), key);
    effective[key] = true;
  }
  assert.equal(block(), 'allow-lan');
  effective['allow-lan'] = false;
  assert.equal(block(), '');
  assert.equal(launchFailure('current', 'old', 'tun.auto-route'), '');
  assert.equal(launchFailure('current', 'current', 'tun.auto-route\nsecret-token'), '');
  assert.match(launchFailure('current', 'current'), /VPN 启动失败/);
});

test('allow-lan: true stays blocked until a false override is saved and returns on inheritance', () => {
  const key = 'allow-lan';
  const raw = 'mode: rule\nallow-lan: true\n';
  const source = bytes(raw);
  let stored = '{"dns.ipv6":false}';
  const read = () => DnsSettings.parse(stored);
  const write = text => { stored = text; };
  const review = settings => settings.preview(source, bytes, (data, options) => {
    assert.equal(decode(data), raw);
    const local = JSON.parse(decode(options));
    const entry = Object.hasOwn(local, key) ? { source: 'local', value: local[key] } : { source: 'inherited', value: true };
    return JSON.stringify({ ...report, revision: digest(options), settings: { ...report.settings, [key]: entry } });
  });
  const runtime = value => read().compose(source, bytes, () => JSON.stringify({ ...runtimeReply,
    effective: { ...runtimeReply.effective, [key]: value } }));
  const inherited = read();
  assert.match(review(inherited).candidates[key], /无法启动/);
  assert.equal(runtime(true).vpnBlock, 'allow-lan');
  const local = inherited.withOverride(key, 'false');
  const saved = inherited.save(local, review, offline, read, write, review(local));
  assert.equal(saved.candidates[key], '仅本机');
  assert.equal(runtime(false).vpnBlock, '');
  assert.throws(() => runtime(true), /override mismatch/);
  const reopened = read();
  reopened.save(reopened.edit('off', '1.1.1.1'), review, offline, read, write);
  assert.equal(JSON.parse(stored)[key], false);
  const updated = read();
  const follow = updated.withOverride(key);
  const restored = updated.save(follow, review, offline, read, write, review(follow));
  assert.deepEqual(JSON.parse(stored), { 'dns.ipv6': false, 'dns.nameserver': ['1.1.1.1'] });
  assert.equal(read().overrideDraft(key), undefined);
  assert.match(applyStatus(restored, { runtimeRevision: restored.runtime, mode: 'rule', mtu: 1500 }, false), /无法启动/);
  assert.equal(decode(source), raw);
  for (const value of [true, 'true', 'false', 0, 1, null, [], {}]) {
    assert.throws(() => DnsSettings.parse(JSON.stringify({ [key]: value })), /invalid override/);
  }
  for (const value of [undefined, 'false', 0, null]) {
    assert.throws(() => runtime(value), /invalid effective allow-lan/);
    assert.throws(() => read().preview(source, bytes, () => JSON.stringify({ ...report,
      settings: { ...report.settings, [key]: { source: 'inherited', value } } })), /invalid override/);
  }
});

test('typed overrides reject unsupported values on draft or reopen and distinguish an empty list from inheritance', () => {
  const settings = new DnsSettings();
  assert.deepEqual(LOG_LEVELS, ['silent', 'error', 'warning', 'info', 'debug']);
  for (const [key, valid] of [['log-level', LOG_LEVELS], ['mixed-port', ['1', '65535']], ['tun.mtu', ['1280', '9000']],
    ['sniffer.protocols', ['tls', 'http', 'tls,http']], ['sniffer.skip-domain', ['界'.repeat(85), Array(128).fill('a').join('\n')]]]) {
    for (const draft of valid) assert.equal(DnsSettings.parse(settings.withOverride(key, draft).json()).overrideDraft(key),
      draft.startsWith('界') ? '' : draft);
  }
  for (const [key, invalid] of [['mixed-port', ['0', '65536', '1e2', '1.0', '-1']], ['log-level', ['warn', 'INFO', '']],
    ['tun.mtu', ['1279', '9001', '1280.1']], ['sniffer.protocols', ['', 'tls,', 'TLS', 'http,quic', 'tls,tls,http']],
    ['sniffer.enable', ['1', 'on']], ['tun.auto-route', ['yes']], ['allow-lan', ['true']],
    ['sniffer.skip-domain', ['a\n\nb', ' ', 'a\tb', '界'.repeat(86), Array(129).fill('a').join('\n')]]]) {
    for (const draft of invalid) assert.throws(() => settings.withOverride(key, draft));
  }
  for (const bad of [{ 'mixed-port': '1' }, { 'mixed-port': 1.5 }, { 'log-level': 'warn' }, { 'tun.mtu': 1279 },
    { 'sniffer.protocols': [] }, { 'sniffer.protocols': [false] }, { 'sniffer.skip-domain': null },
    { 'sniffer.skip-domain': ['a\nb'] }, { 'tun.strict-route': 0 }, { 'tun.auto-detect-interface': 'false' }]) {
    assert.throws(() => DnsSettings.parse(JSON.stringify(bad)));
  }
  const key = 'sniffer.skip-domain';
  const empty = settings.withOverride(key, '');
  assert.deepEqual(JSON.parse(empty.json()), { [key]: [] });
  assert.equal(empty.withOverride(key).json(), '{}');
  const secret = 'https://user:pass@test.invalid/private?token=hidden';
  const hidden = new DnsSettings('off').withOverride(key, secret);
  assert.equal(hidden.overrideDraft(key), '');
  const result = hidden.preview(base, bytes, () => JSON.stringify({ ...report,
    settings: { ...report.settings, [key]: { source: 'local', value: [secret] } } }));
  assert.equal(result.candidates[key], '1 项');
  assert.doesNotMatch(JSON.stringify(result), /hidden|user:pass/);
});

test('a conflicting override, mismatched native candidate or failed readback cannot confirm a save', () => {
  const opened = new DnsSettings('off');
  const candidate = opened.withOverride('tun.mtu', '1280');
  const review = entry => settings => settings.preview(base, bytes, () => JSON.stringify({ ...report,
    settings: { ...report.settings, 'tun.mtu': entry } }));
  const validate = review({ source: 'local', value: 1280 });
  const reviewed = validate(candidate);
  for (const entry of [undefined, { source: 'inherited', value: 1280 }, { source: 'local', value: '1280' },
    { source: 'local', value: 1420 }]) {
    assert.throws(() => opened.save(candidate, review(entry), offline, () => opened, unexpected, reviewed), /override/);
  }
  for (const newer of [opened.withOverride('tun.mtu', '1500'), opened.withOverride('sniffer.enable', 'false')]) {
    assert.throws(() => opened.save(candidate, validate, offline, () => newer, unexpected, reviewed), /stale settings/);
  }
  assert.throws(() => opened.save(candidate, validate, offline, () => opened, unexpected,
    { ...reviewed, runtime: digest(next) }), /stale review/);
  assert.throws(() => opened.save(candidate, validate, offline, () => opened, () => {}, reviewed), /readback/);
  assert.throws(() => candidate.compose(base, bytes, () => JSON.stringify(runtimeReply)), /override mismatch/);
  const live = { mode: 'rule', runtimeRevision: reviewed.runtime, mtu: 1500 };
  assert.match(applyStatus(reviewed, live, false), /待重连/);
  assert.match(applyStatus(reviewed, { ...live, mtu: 1280 }, false), /已生效/);
});

test('VPN status needs current session evidence, not a settings file or a pending request', () => {
  for (const value of [0, 1279, 9001, NaN, 1500.5, '1500']) assert.throws(() => checkedMtu(value));
  assert.match(vpnObservation('', false, null, false), /未连接。授权状态未知/);
  assert.match(vpnObservation('', false, null, true), /连接状态未确认/);
  assert.match(vpnObservation('正在连接', false, null, false), /等待系统确认/);
  assert.match(vpnObservation('', true, null, false), /授权状态未确认/);
  assert.match(vpnObservation('', false, { mode: 'rule', mtu: checkedMtu(9000) }, true), /已连接.*9000/);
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
  const entries = { ...report.settings, ...origins(prior), hosts: { source: 'local' }, 'dns.fake-ip-filter': { source: 'local' } };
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
  const moved = rejection(() => original.save(inherited, changed, offline, () => original, unexpected, reviewed));
  assert.equal(settingsFailure(moved, true), '未保存。预览之后配置已变化，本次修改没有写入。请重新读取本机设置后再确认。');
  for (const current of [original.withRouting('global'), original.edit('on', ''), new DnsSettings()]) {
    assert.throws(() => original.save(inherited, preview, offline, () => current, unexpected, reviewed), /stale/);
  }
  let checks = 0;
  assert.throws(() => original.save(inherited, preview, () => ++checks === 1, () => original, unexpected, reviewed), /VPN busy/);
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
  for (const change of [{ applied: true }, { revision: 'bad' }, { status: 'invalid' }, { runtime_revision: 'bad' },
    { runtime_revision: undefined }]) {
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
  assert.throws(() => original.save(candidate, preview, () => ++checks === 1, () => original, replace), /VPN busy/);
  assert.throws(() => original.save(candidate, preview, offline, () => new DnsSettings(), replace), /stale/);
  assert.throws(() => original.save(candidate, preview, offline, () => original, () => { throw Error('io'); }), /io/);
  assert.equal(original.upstreams, servers);
  assert.deepEqual(writes, []);
  const read = () => writes.length ? DnsSettings.parse(writes.at(-1)) : original;
  assert.equal(original.save(candidate, preview, offline, read, replace).ipv6, false);
  assert.deepEqual(writes, ['{"dns.ipv6":false}']);
});

test('settings replaced elsewhere reject the save, keep the new file intact and ask for a reread', t => {
  const dir = mkdtempSync(join(tmpdir(), 'clashnext-settings-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'dns-settings.json');
  const read = () => DnsSettings.parse(readFileSync(path, 'utf8'));
  const replace = text => writeFileSync(path, text);
  writeFileSync(path, '{"dns.ipv6":false,"mixed-port":7891}');
  const opened = read();
  const external = '{"mode":"global","dns.ipv6":false,"hosts":{"test.invalid":"127.0.0.1"}}';
  writeFileSync(path, external);
  assert.equal(SETTINGS_CONFLICT, '未保存。本机设置已在别处更改，本次修改没有写入，新内容未被覆盖。请放弃当前输入并重新读取本机设置。');
  const entries = { ...report.settings, ...origins({ 'mixed-port': 7891 }) };
  const unpinned = settings => settings.preview(base, bytes, () => JSON.stringify({ ...report, settings: entries }));
  const pinned = settings => settings.preview(base, bytes, () => JSON.stringify({ ...report,
    settings: { ...entries, mode: { source: 'local', value: 'rule' } } }));
  const pin = opened.withRouting('rule');
  for (const [candidate, validate, reviewed] of [[opened.edit('off', servers), unpinned, undefined],
    [opened.edit('off', '', 'on'), unpinned, undefined], [pin, pinned, pinned(pin)]]) {
    const failure = rejection(() => opened.save(candidate, validate, offline, read, replace, reviewed));
    assert.equal(settingsFailure(failure, reviewed !== undefined), SETTINGS_CONFLICT);
    // Neither overwritten nor merged with the fields of the stale draft.
    assert.equal(readFileSync(path, 'utf8'), external);
  }
  const latest = read();
  const local = { source: 'local' };
  const validate = settings => settings.preview(base, bytes, () => JSON.stringify({ ...report,
    settings: { ...report.settings, mode: { source: 'local', value: 'global' }, hosts: local, 'dns.listen': local } }));
  latest.save(latest.withAdvanced('dns.listen', '127.0.0.1:1053'), validate, offline, read, replace);
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), { ...JSON.parse(external), 'dns.listen': '127.0.0.1:1053' });
  const kept = readFileSync(path, 'utf8');
  const current = read();
  const source = rejection(() => current.save(current.edit('on', ''), () => { throw Error('stale source'); },
    offline, read, replace));
  assert.equal(settingsFailure(source, false), '未保存。当前配置已被外部替换，本次修改没有写入。请到「配置」重新打开副本或重新导入后再修改。');
  const online = rejection(() => current.save(current.edit('on', ''), unexpected, () => false, read, replace));
  assert.equal(settingsFailure(online, true), '未保存。请先断开 VPN，确认停止后再保存。');
  assert.equal(readFileSync(path, 'utf8'), kept);
  assert.equal(settingsFailure(Error('invalid settings report'), true), '未保存。预览或写入失败，请重新读取本机设置后再试。');
  assert.equal(settingsFailure(Error('invalid DNS server'), false), '未保存。请检查 DNS 值；若仍失败，请重新读取本机设置。');
});

test('a save stays pending until the running session reads back the saved runtime revision and mode', () => {
  const original = new DnsSettings('off');
  const candidate = original.edit('off', servers);
  let stored = original.json();
  const reviewed = original.save(candidate, preview, offline, () => DnsSettings.parse(stored), text => { stored = text; });
  assert.equal(applyStatus(null, null, false), '');
  assert.equal(applyStatus(reviewed, null, false), SAVED_PENDING);
  assert.equal(SAVED_PENDING, '已保存，待重连生效。');
  // The previous session keeps running its own bytes: saving alone never reports adoption.
  const previous = { runtimeRevision: digest(base), mode: 'rule' };
  assert.equal(applyStatus(reviewed, previous, false), '已保存，待重连生效。运行中的连接仍在使用此前的版本。');
  assert.equal(applyStatus(reviewed, { mode: 'rule' }, false), '已保存，待重连生效。运行中的连接仍在使用此前的版本。');
  // A failed launch leaves no session to read back and reports the failure.
  assert.equal(applyStatus(reviewed, null, true), '已保存，尚未生效。连接失败，原因见「首页」。');
  // Reconnect: the extension verifies the staged bytes and samples the digest it prepared.
  const runtime = DnsSettings.parse(stored).compose(base, bytes, () => JSON.stringify(runtimeReply));
  const launched = verifiedLaunch(runtime.bytes, reviewed.runtime, digest);
  const live = { runtimeRevision: digest(launched), mode: runtime.routing, mtu: runtime.mtu };
  assert.equal(applyStatus(reviewed, live, false), '已生效。运行中的连接回读与已保存的版本一致。');
  assert.equal(applyStatus(reviewed, live, true), '已生效。运行中的连接回读与已保存的版本一致。');
  assert.match(applyStatus(reviewed, { ...live, mode: 'global' }, false), /^已保存，待重连生效。/);
  // A later save is pending again while the same session keeps running.
  const later = { ...reviewed, runtime: digest(next) };
  assert.match(applyStatus(later, live, false), /^已保存，待重连生效。/);
});

const moduleEntry = { index: 0, enabled: false, digest: digest(bytes('module')), format: 'surge', arguments: 1,
  rules: 2, hosts: 1, host_overrides: 1, duplicate_rule_selectors: 1, mitm_hostnames: 3,
  deferred: { 'private-section': 2, Script: 1 } };
const moduleReply = (status, entries, extra = {}) => JSON.stringify({ status, entries, can_rollback: true,
  revision: status === 'ok' ? digest(base) : digest(next), applied: false, ...extra });
const library = entries => readModules(() => moduleReply('ok', entries), bytes);

test('module list shows only ordered safe counts and refuses malformed or applied reports', () => {
  const list = library([{ ...moduleEntry, source: 'private-source', secret: 'private-args' }]);
  assert.doesNotMatch(JSON.stringify(list), /private|Script/);
  assert.match(list.rows[0].summary, /重复规则 1 .*主机覆盖 1/);
  assert.match(list.rows[0].summary, /不生效 2 段 3 项 .*MITM 域名 3/);
  for (const entry of [{ index: 3 }, { enabled: 'false' }, { digest: 'bad' }, { rules: -1 },
    { deferred: { Script: 'secret' } }, { format: 'private' }]) {
    assert.throws(() => library([{ ...moduleEntry, ...entry }]));
  }
  for (const bad of [{ applied: true }, { revision: 'bad' }, { profile: 'private' }]) {
    assert.throws(() => readModules(() => moduleReply('ok', [], bad), bytes));
  }
});

const remoteEntry = { ...moduleEntry, remote_host: 'modules.example.org', digest: digest(bytes('private download')) };
const moduleAddress = 'https://modules.example.org/private/path';

test('remote modules reject HTTP, unsafe addresses and invalid arguments before accessing the existing library', () => {
  const current = library([moduleEntry]);
  const original = JSON.stringify(current);
  const make = (url, args = '') => new RemoteModuleReview(url, args, 0, current, bytes, unexpected, unexpected);
  const boundary = moduleAddress.padEnd(8189, 'a') + '界';
  for (const input of ['http://modules.example.org/private', 'https://user@modules.example.org/a',
    'https://modules.example.org:8443/a', 'https://127.0.0.1/a', 'https://localhost/a', 'https://[::1]/a',
    moduleAddress + '?secret', moduleAddress + '#secret', moduleAddress + '\n', moduleAddress + '\\x', boundary + 'x']) {
    assert.throws(() => make(input), /invalid module/);
  }
  assert.throws(() => make(boundary, 'key=1\nkey=2'), /invalid arguments/);
  assert.equal(JSON.stringify(current), original);
});

test('remote module review shows the host, full content digest, conflicts and state without private data', () => {
  const list = library([{ ...remoteEntry, url: moduleAddress, source: 'private-source', args: 'private-value' }]);
  const summary = list.rows[0].summary;
  assert.match(summary, /来源 modules\.example\.org/);
  assert.ok(summary.includes('SHA-256 ' + remoteEntry.digest));
  assert.match(summary, /已停用/);
  assert.match(summary, /重复规则 1 .*主机覆盖 1/);
  assert.doesNotMatch(JSON.stringify(list), /private|https:/);
  for (const host of [moduleAddress, 'modules.example.org/private', 'user@modules.example.org', 'a.b\nprivate', 42]) {
    assert.throws(() => library([{ ...remoteEntry, remote_host: host }]), /invalid module host/);
  }
});

test('remote add and update download only on review and confirmation with identical private bytes', async () => {
  for (const adding of [true, false]) {
    const current = library(adding ? [] : [{ ...moduleEntry, enabled: true }]);
    const after = [{ ...remoteEntry, enabled: !adding, arguments: adding ? 1 : 0 }];
    const calls = [];
    let saved = false;
    const review = new RemoteModuleReview(moduleAddress, adding ? 'key=private=a' : '', adding ? -1 : 0,
      current, bytes, () => saved ? library(after) : current, async (request, expected) => {
        calls.push([request, expected]);
        saved = !!expected;
        return moduleReply(saved ? 'saved' : 'preview', after);
      });
    assert.equal(calls.length, 0);
    const preview = await review.preview();
    assert.equal(saved, false);
    assert.equal(preview.rows[0].enabled, !adding);
    assert.doesNotMatch(JSON.stringify(preview), /private/);
    assert.deepEqual(await review.save(), library(after));
    await assert.rejects(review.save(), /conflict/);
    assert.deepEqual(JSON.parse(calls[0][0]), adding ?
      { op: 'remote_add', url: moduleAddress, arguments: [['key', 'private=a']] } :
      { op: 'remote_update', index: 0, url: moduleAddress, arguments: [] });
    assert.deepEqual(calls, [[calls[0][0], ''], [calls[0][0], digest(next)]]);
  }
});

test('remote module review discards late replies and refuses changed origins, switches or library revisions', async () => {
  let current = library([]);
  let downloads = 0;
  const make = row => new RemoteModuleReview(moduleAddress, '', -1, current, bytes, () => current, async () => {
    downloads++;
    return moduleReply('preview', [row]);
  });
  const canceled = make(remoteEntry);
  const pending = canceled.preview();
  canceled.cancel();
  await assert.rejects(pending, /remote preview failed/);
  await assert.rejects(canceled.save(), /conflict/);
  for (const row of [moduleEntry, { ...remoteEntry, remote_host: 'other.example.org' }, { ...remoteEntry, enabled: true }]) {
    const review = make(row);
    await assert.rejects(review.preview(), /remote preview failed/);
    await assert.rejects(review.save(), /conflict/);
  }
  const stale = make(remoteEntry);
  await stale.preview();
  current = { ...current, revision: digest(next) };
  const before = downloads;
  await assert.rejects(stale.save(), /remote save failed/);
  assert.equal(downloads, before);
});

test('remote module confirmation rejects changed content, failed downloads and mismatched readback without leaking errors', async () => {
  const current = library([moduleEntry]);
  for (const failure of ['conflict', 'network', 'revision', 'content', 'readback']) {
    let confirmed = false;
    const review = new RemoteModuleReview(moduleAddress, 'key=private', 0, current, bytes,
      () => confirmed ? library([failure === 'readback' ? { ...remoteEntry, digest: digest(base) } : remoteEntry]) : current,
      async (_request, expected) => {
        if (!expected) return moduleReply('preview', [remoteEntry]);
        confirmed = true;
        if (failure === 'network') throw new Error(moduleAddress);
        if (failure === 'conflict') return JSON.stringify({ status: 'conflict', detail: moduleAddress });
        const entry = failure === 'content' ? { ...remoteEntry, digest: digest(base) } : remoteEntry;
        return moduleReply('saved', [entry], { revision: failure === 'revision' ? digest(base) : expected });
      });
    await review.preview();
    await assert.rejects(review.save(), { message: 'remote save failed' });
    await assert.rejects(review.save(), /conflict/);
    assert.deepEqual(current, library([moduleEntry]));
  }
});

const rewriteList = [{ ...moduleEntry, enabled: true }, { ...moduleEntry, index: 1 }];
const rewriteReport = { status: 'ok', origin: 'offline_profile', applied: false, modules: 1,
  counts: { map_local: 1, url: 2, header: 3, body: 4 } };
const localHit = { action: 'map_local', index: 0, status: 201 };
const targetUrl = 'https://a.test/local?token=private';
function rewriteResult(url, reply, list = rewriteList, revision = digest(base)) {
  const operations = [];
  let request;
  const result = reviewRewrites(url, revision, (data, expected) => {
    const operation = JSON.parse(decode(data));
    operations.push([operation, expected]);
    if (operation.op === 'list') return moduleReply('ok', list);
    request = data;
    return JSON.stringify(reply);
  }, bytes);
  if (request) assert.ok(new Uint8Array(request).every(byte => byte === 0));
  return { result, operations };
}

test('offline rewrite inspection and matching use only persisted enabled entries and never display private fields', () => {
  const inspected = rewriteResult(null, rewriteReport);
  assert.deepEqual(inspected.operations, [[{ op: 'rewrite_inspect' }, ''], [{ op: 'list' }, '']]);
  assert.match(inspected.result, /离线检查，未生效 .*已启用 1 个模块\n本地映射 1 .*URL 2 .*头部 3 .*正文 4/);
  const hit = rewriteResult(targetUrl, { ...rewriteReport, match: { ...localHit, location: targetUrl,
    body: 'private', rule: '^https://a.test/local' }, notes: 'private' });
  assert.deepEqual(hit.operations, [[{ op: 'rewrite_test', url: targetUrl }, ''], [{ op: 'list' }, '']]);
  assert.match(hit.result, /命中本地映射 .*索引 0（从 0 开始） .*状态码 201/);
  assert.doesNotMatch(hit.result, /private|https|token|a\.test|local/);
  const empty = rewriteResult(null, { ...rewriteReport, modules: 0, counts: { map_local: 0, url: 0, header: 0, body: 0 } },
    [moduleEntry]);
  assert.match(empty.result, /已启用 0 个模块\n本地映射 0 .*URL 0 .*头部 0 .*正文 0/);
});

test('rewrite matches distinguish terminal actions, retarget decisions and eligible rules without displaying targets', () => {
  const eligible = { request_headers: [0, 2], response_headers: [1], response_bodies: [3] };
  for (const [match, label] of [
    [{ action: 'redirect', status: 302, index: 1 }, /重定向 .*索引 1（从 0 开始） .*状态码 302/],
    [{ action: 'synthetic', status: 403, index: 0 }, /合成响应 .*索引 0（从 0 开始） .*状态码 403/],
    [{ action: 'retarget', index: 1, eligible }, /命中目标重写 .*索引 1/],
    [{ action: 'ignored_retarget', index: 1, eligible }, /目标重写，已忽略/],
    [{ action: 'forward', eligible }, /未命中.*原样转发/]
  ]) {
    const { result } = rewriteResult(targetUrl, { ...rewriteReport, match: { ...match, target: 'private' } });
    assert.match(result, label);
    if (match.eligible) assert.match(result, /请求头 2 .*响应头 1 .*响应正文 1/);
    assert.doesNotMatch(result, /private/);
  }
});

test('rewrite testing refuses credentials, multiple URLs and excessive UTF-8 input without sending the request', () => {
  const boundary = 'https://a.test/' + '界'.repeat(2725) + 'aa';
  assert.equal(bytes(boundary).byteLength, 8192);
  assert.match(rewriteResult(boundary, { ...rewriteReport, match: localHit }).result, /状态码 201/);
  for (const input of ['', 'ftp://a.test', 'https:///private', 'https://@a.test', 'https://private@a.test/',
    'http://a.test/ https://private', 'http://a.test/\nhttps://private', 'http://a.test\\private', boundary + 'a']) {
    const rejected = rewriteResult(input, rewriteReport);
    assert.deepEqual(rejected.operations, []);
    assert.match(rejected.result, /单个.*8192/);
    assert.doesNotMatch(rejected.result, /private|a\.test/);
  }
});

test('invalid, stale and failed rewrite reports cannot publish a hit or expose raw errors', () => {
  const report = { ...rewriteReport, match: localHit };
  for (const invalid of [{ applied: true }, { origin: 'private' }, { status: 'invalid', error: 'private' },
    { counts: { ...report.counts, url: 'private' } }, { profile: 'private' }, { revision: 'private' }, { entries: [] },
    { match: undefined }, { match: { ...localHit, status: 'private' } }, { match: { ...localHit, index: 1 } },
    { match: { action: 'private' } }, { match: { action: 'forward', eligible: { request_headers: [0],
      response_headers: ['private'], response_bodies: [] } } }]) {
    const { result } = rewriteResult(targetUrl, { ...report, ...invalid });
    assert.match(result, /试匹配失败/);
    assert.doesNotMatch(result, /private|命中/);
  }
  assert.match(rewriteResult(null, report).result, /检查失败/);
  assert.match(rewriteResult(targetUrl, report, [moduleEntry]).result, /模块库已变化/);
  assert.match(rewriteResult(targetUrl, report, rewriteList, digest(next)).result, /模块库已变化/);
  assert.doesNotMatch(reviewRewrites(targetUrl, digest(base), () => { throw new Error(targetUrl); }, bytes), /private/);
});

test('editing or leaving the rewrite panel clears published output and invalidates late successes and failures', async () => {
  const review = new RewriteReview();
  const hit = rewriteResult(targetUrl, { ...rewriteReport, match: localHit }).result;
  await review.run(async () => hit);
  assert.match(review.message, /状态码 201/);
  review.clear();
  assert.equal(review.message, '');
  for (const finish of [async () => hit, async () => { throw new Error(targetUrl); }]) {
    const pending = review.run(finish);
    assert.equal(review.pending, true);
    review.clear();
    await pending;
    assert.equal(review.message, '');
    assert.equal(review.pending, false);
  }
  await review.run(async () => { throw new Error(targetUrl); });
  assert.match(review.message, /无法检查/);
  assert.doesNotMatch(review.message, /private/);
});

test('module import and replacement preserve literal values, reject duplicate parameters and honor UTF-8 bounds', () => {
  const source = '#!arguments=token:default\r\n[Rule]\r\nMATCH,DIRECT';
  const action = importModule(source, 'token=a=b', -1, bytes);
  assert.deepEqual(action, { op: 'add', source, arguments: [['token', 'a=b']] });
  assert.deepEqual(importModule(source, '', 0, bytes), { op: 'update', index: 0, source, arguments: [] });
  for (const bad of ['name', 'n=1\nn=2', '=x', 'k=1\rsecret', '界'.repeat(43) + '=x', 'k=' + '界'.repeat(1366)]) {
    assert.throws(() => importModule(source, bad, -1, bytes), /invalid/);
  }
  assert.throws(() => importModule('界'.repeat(350000), '', -1, bytes), /invalid/);
});

test('each module mutation binds the exact private request to review and reads the saved list back', () => {
  const a = moduleEntry;
  const b = { ...a, index: 1, digest: digest(bytes('second')) };
  for (const [action, before, after] of [
    [importModule('[Rule]\nMATCH,DIRECT', '', -1, bytes), [], [a]],
    [importModule('#!arguments=key:value', 'key=private', 0, bytes), [a], [{ ...b, index: 0 }]],
    [{ op: 'enable', index: 0, enabled: true }, [a], [{ ...a, enabled: true }]],
    [{ op: 'move', index: 1, to: 0 }, [a, b], [{ ...b, index: 0 }, { ...a, index: 1 }]],
    [{ op: 'remove', index: 0 }, [a], []], [{ op: 'rollback' }, [], [a]]
  ]) {
    const original = JSON.stringify(action);
    let saved = false;
    let held;
    const review = new ModuleReview(action, library(before), (request, expected) => {
      if (decode(request) === '{"op":"list"}') return moduleReply('ok', saved ? after : before);
      assert.equal(decode(request), original);
      if (!expected) {
        held = request;
        return moduleReply('preview', after);
      }
      assert.equal(expected, digest(next));
      assert.equal(saved, false);
      saved = true;
      return moduleReply('saved', after);
    }, bytes);
    action.op = 'different';
    assert.equal(saved, false);
    assert.doesNotMatch(JSON.stringify(review.preview), /private/);
    assert.deepEqual(review.save(), library(after));
    assert.equal(saved, true);
    assert.equal(new Uint8Array(held).every(byte => byte === 0), true);
    assert.throws(() => review.save(), /conflict/);
  }
});

test('stale list, cancellation, changed native revision or mismatched readback prevent a confirmed module result', () => {
  const current = library([moduleEntry]);
  const action = { op: 'remove', index: 0 };
  const make = (token, confirm) => new ModuleReview(action, current, (request, expected) => {
    if (expected) return confirm();
    return JSON.parse(decode(request)).op === 'list' ? moduleReply('ok', [moduleEntry], { revision: token }) :
      moduleReply('preview', []);
  }, bytes);
  assert.throws(() => make(digest(next), unexpected), /conflict/);
  const canceled = make(current.revision, unexpected);
  canceled.cancel();
  assert.throws(() => canceled.save(), /conflict/);
  for (const reply of ['{"status":"conflict"}', '{"status":"busy"}', moduleReply('saved', [], { revision: digest(base) }),
    moduleReply('saved', [])]) assert.throws(() => make(current.revision, () => reply).save(), /conflict|busy/);
});

test('offline render rechecks the reviewed bytes before creating a separate copy and never publishes to the base', t => {
  const dir = mkdtempSync(join(tmpdir(), 'clashnext-modules-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const original = join(dir, 'source.yaml');
  const copy = join(dir, 'candidate.yaml');
  writeFileSync(original, new Uint8Array(base));
  const source = 'secret: private\nrules: [MATCH]';
  let rendered = source;
  const render = () => new ModuleReview({ op: 'render' }, library([]), (request, expected) => {
    if (JSON.parse(decode(request)).op === 'list') return moduleReply('ok', []);
    assert.equal(decode(request), '{"op":"render"}');
    if (!expected) return moduleReply('preview', []);
    assert.equal(expected, digest(next));
    return moduleReply('rendered', [], { profile: rendered });
  }, bytes);
  const stale = render();
  assert.doesNotMatch(JSON.stringify(stale.preview), /secret|private/);
  const reviewed = stale.candidate();
  rendered += '\n# changed';
  assert.throws(() => stale.saveCandidate(reviewed, unexpected), /conflict/);
  rendered = source;
  const review = render();
  review.saveCandidate(review.candidate(), data => {
    new ProfileSession(data, false).save(data, true, offline, (content, expected) => {
      assert.equal(expected, '');
      writeFileSync(copy, new Uint8Array(content), { flag: 'wx' });
      return saved(content);
    });
  });
  assert.equal(readFileSync(copy, 'utf8'), source);
  assert.deepEqual(readFileSync(original), Buffer.from(base));
  assert.throws(() => review.candidate(), /conflict/);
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

const spanOf = (source, value) => {
  const at = source.indexOf(value);
  assert.ok(at >= 0);
  const start = bytes(source.slice(0, at)).byteLength;
  return { start, end: start + bytes(value).byteLength };
};
const listRules = (edit, text, values, offset = 0) => edit.rulePage(text, offset, bytes, decode, (data, field, scalar) => {
  assert.equal(decode(data), text);
  assert.equal(decode(field), 'rule.list');
  assert.equal(decode(scalar), String(offset));
  return JSON.stringify({ total: values.length, next: offset + 32 < values.length ? offset + 32 : null,
    rules: values.slice(offset, offset + 32).map(value => spanOf(text, value)) });
});
const applyRule = (edit, text, index, action, value, plan) =>
  edit.changeRule(text, index, action, value, bytes, decode, (data, field, scalar) => {
    assert.equal(decode(data), text);
    assert.equal(decode(field), `rule.${action}.${index}`);
    assert.equal(decode(scalar), value);
    return JSON.stringify(plan);
  });

test('empty rule list accepts a first insertion; deleting the last item retains the header, BOM and comments', () => {
  const head = '\ufeff# 手工配置\r\nsecret: hidden\r\nrules:';
  const note = ' # 原注释';
  const tail = '\r\nmode: rule\r\n';
  const empty = head + ' []' + note + tail;
  const edit = new SourceEdit(bytes(empty), true);
  const first = listRules(edit, empty, []);
  assert.equal(first.total, 0);
  assert.equal(first.fields[0].kind, 'append');
  const value = 'MATCH,DIRECT';
  const row = `  - '${value}'`;
  const added = applyRule(edit, empty, 0, 'insert', value, { ...spanOf(empty, ' []' + note),
    parts: [spanOf(empty, note), '\r\n' + row] });
  assert.equal(added, head + note + '\r\n' + row + tail);
  const listed = listRules(edit, added, [value]);
  assert.equal(listed.fields[0].rule, value);
  assert.doesNotMatch(JSON.stringify(listed), /hidden|原注释/);
  const restored = applyRule(edit, added, 0, 'delete', 'delete', {
    ...spanOf(added, note + '\r\n' + row + '\r\n'), parts: [' []', spanOf(added, note + '\r\n')] });
  assert.equal(restored, empty);
  assert.throws(() => edit.resolve(true, true, bytes(empty), unexpected, unexpected), /stale edit/);
});

test('moving across pages rearranges original UTF-8 lines and never publishes before comparison and confirmation', () => {
  const prefix = '# 保留\r\nrules:\r\n';
  const values = Array.from({ length: 33 }, (_, i) => `DOMAIN,n${i}.test,DIRECT`);
  const rows = values.map((value, i) => `  - "${value}" # 注释${i}`);
  const text = prefix + rows.join('\r\n');
  const original = bytes(text);
  const edit = new SourceEdit(original, false);
  const first = listRules(edit, text, values);
  assert.equal(first.next, 32);
  assert.equal(first.fields[31].rule, values[31]);
  const last = listRules(edit, text, values, 32);
  assert.equal(last.next, null);
  assert.equal(last.fields[0].path, 'rule.32');
  assert.equal(last.fields[1].kind, 'append');
  assert.throws(() => edit.changeRule(text, 0, 'move', '32', bytes, decode, unexpected), /stale/);
  const lastLine = spanOf(text, rows[32]);
  const start = bytes(prefix).byteLength;
  const moved = applyRule(edit, text, 32, 'move', '0', { start, end: lastLine.end,
    parts: [lastLine, { start: lastLine.start - 2, end: lastLine.start }, { start, end: lastLine.start - 2 }] });
  assert.equal(moved, prefix + [rows[32], ...rows.slice(0, 32)].join('\r\n'));
  edit.replaceDraft(text, moved);
  assert.throws(() => edit.undoDraft(moved + '\n# new', true, original, unexpected), /stale undo/);
  assert.equal(edit.undoDraft(moved, true, original, () => original), text);
  assert.throws(() => edit.undoDraft(moved, true, original, unexpected), /stale undo/);
  assert.throws(() => edit.changeRule(text, 32, 'delete', 'delete', bytes, decode, unexpected), /stale/);
  assert.throws(() => edit.resolve(true, true, original, unexpected, unexpected), /stale/);
  edit.preview(bytes(moved), compare);
  assert.throws(() => edit.resolve(true, true, original, () => next, unexpected), /stale source/);
  let published;
  edit.resolve(true, true, original, () => original, data => { published = decode(data); });
  assert.equal(published, moved);
});

test('a rule can be inserted before another, replaced and removed without rewriting its neighbors', () => {
  const before = 'rules:\n';
  const target = 'MATCH,DIRECT';
  const text = before + `  - ${target} # 留下\n`;
  const edit = new SourceEdit(bytes(text), false);
  listRules(edit, text, [target]);
  const value = 'DOMAIN,example.org,DIRECT';
  const row = `  - '${value}'\n`;
  const start = bytes(before).byteLength;
  const inserted = applyRule(edit, text, 0, 'insert', value, { start, end: start, parts: [row] });
  assert.equal(inserted, before + row + text.slice(before.length));
  listRules(edit, inserted, [value, target]);
  const replacement = 'DOMAIN,example.org,REJECT';
  const replace = span => edit.patch(inserted, 'rule.0', replacement, bytes, decode,
    () => JSON.stringify({ ...span, replacement }));
  assert.throws(() => replace(spanOf(inserted, target)), /invalid target/);
  const replaced = replace(spanOf(inserted, value));
  assert.equal(replaced, inserted.replace(value, replacement));
  listRules(edit, replaced, [replacement, target]);
  assert.equal(applyRule(edit, replaced, 0, 'delete', 'delete', {
    ...spanOf(replaced, row.replace(value, replacement)), parts: [] }), text);
});

test('rule pages reject invalid byte boundaries, stale drafts, malformed splices and invalid destinations', () => {
  const value = 'DOMAIN,example.org,DIRECT';
  const other = 'MATCH,REJECT';
  const text = `# 中文\nrules:\n  - ${value}\n  - ${other}`;
  const edit = new SourceEdit(bytes(text), false);
  const span = spanOf(text, value);
  const split = spanOf(text, '中文').start + 1;
  for (const rules of [[{ start: split, end: span.end }], [span, span], [{ start: -1, end: 0 }],
    [{ start: span.start, end: 1e8 }], [{ start: span.end, end: span.start }]]) {
    assert.throws(() => edit.rulePage(text, 0, bytes, decode,
      () => JSON.stringify({ rules, total: rules.length, next: null })), /invalid range/);
  }
  assert.throws(() => edit.rulePage(text, 0, bytes, decode,
    () => JSON.stringify({ rules: [span], total: 33, next: 1 })), /invalid page/);
  listRules(edit, text, [value, other]);
  for (const to of ['0', '-1', '2', '01', '1.5']) {
    assert.throws(() => edit.changeRule(text, 0, 'move', to, bytes, decode, unexpected), /destination/);
  }
  for (const input of ['界'.repeat(342), 'MATCH,DIRECT\nsecret: leaked', '', '\ud800']) {
    assert.throws(() => edit.changeRule(text, 0, 'insert', input, bytes, decode, unexpected), /invalid/);
  }
  assert.throws(() => edit.changeRule(text + '\n', 0, 'delete', 'delete', bytes, decode, unexpected), /stale/);
  for (const plan of [{ ...span, parts: [null] }, { ...span, parts: ['private'] },
    { ...span, parts: [{ start: 0, end: span.start }] }, { ...span, parts: [{ start: split, end: span.end }] },
    { ...span, parts: null }, { start: split, end: span.end, parts: [] }]) {
    assert.throws(() => applyRule(edit, text, 0, 'delete', 'delete', plan), /invalid/);
  }
  assert.throws(() => edit.changeRule(text, 0, 'delete', 'delete', bytes, decode, () => {
    edit.invalidate();
    return JSON.stringify({ ...span, parts: [] });
  }), /stale/);
  const large = text.padEnd(EDIT_LIMIT - (bytes(text).byteLength - text.length));
  listRules(edit, large, [value, other]);
  assert.throws(() => applyRule(edit, large, 0, 'insert', value,
    { start: span.start, end: span.start, parts: [`  - '${value}'\n`] }), /size/);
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
    const listed = edit.page(text, 0, bytes, decode, () => page([{ path, kind }]));
    if (kind === 'dns-mode') assert.equal(listed.fields[0].label, 'DNS 解析模式');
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
  assert.equal(SourceEdit.describe(compare().replace('global', 'direct'), base, next), '原文对照：未提供行范围\n路由模式：规则 → 直连 │ 规则数：2 → 3');
  assert.throws(() => SourceEdit.describe(compare().replace('global', '全局'), base, next), /invalid diff/);
  assert.equal(review({ 'dns.ipv6': ['false', 'true'], 'dns.enhanced-mode': ['fake-ip', 'redir-host'] }),
    '原文对照：未提供行范围\n路由模式：规则 → 全局 │ 规则数：2 → 3\ndns.ipv6  false → true\ndns.enhanced-mode  fake-ip → redir-host');
  assert.throws(() => review({ 'dns.enhanced-mode': ['fake-ip', 'unexpected'] }));
  assert.equal(review({ 'log-level': ['info', 'warning'], ipv6: ['false', 'true'], secret: ['a', 'b'],
    'mixed-port': ['7890', '8080'], 'allow-lan': ['false', 'true'] }),
    '原文对照：未提供行范围\n路由模式：规则 → 全局 │ 规则数：2 → 3\nmixed-port  7890 → 8080\nallow-lan  false → true\nipv6  false → true\nlog-level  info → warning');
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
  assert.equal(edit.preview(next, compare), '原文对照：未提供行范围\n路由模式：规则 → 全局 │ 规则数：2 → 3');
  edit.resolve(false, false, base, unexpected, unexpected);
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
});

test('confirmation rechecks session and cache; failed publication remains retryable', () => {
  const edit = new SourceEdit(base, false);
  edit.preview(next, compare);
  assert.throws(() => edit.resolve(true, false, base, unexpected, unexpected), /stale edit/);
  assert.throws(() => edit.resolve(true, true, next, unexpected, unexpected), /stale edit/);
  assert.throws(() => edit.resolve(true, true, base, () => next, unexpected), /stale source/);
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
