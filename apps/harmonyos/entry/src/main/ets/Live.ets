import type { VpnPublication, VpnTakeover } from './ConnectionState';
import { kernelGuard } from './ConnectionState';
import type { DnsRequest } from './DnsQuery';
import { probeState } from './HealthProbes';
import type { LiveReadback } from './DnsSettings';
import { dnsReading } from './DnsSettings';
import type { SelectedGroup } from './SourceEdit';
import type { CaptureCapabilities, CaptureSnapshot } from './RequestCapture';
import { captureState } from './RequestCapture';
import type { DailyTraffic, DnsToday, Enhancements, ExitObservation, FakePool, PathSummary } from './DailyStats';
import { claimedRegion, country, exitState, protocolLabel, region } from './DailyStats';

// Only the VPN extension owns the TUN handle. Publish display fields inside its module cache.
export const LIVE = '/vpn-view.json';
export const COMMAND = '/vpn-command.json';
export const TUN_V4 = '192.0.2.2';
export const TUN_V6 = '2001:2:0:1::2';

export interface Command {
  session: string;
  id: string;
  issued: number;
  op: string;
  group: string;
  member: string;
  connection: number;
  dns?: DnsRequest;
}
export interface Member {
  name: string; protocol: string; probe: number | null; handshake: number | null; ewma: number | null;
  exit?: string; verified?: string; claimed?: string; measured?: string; mismatch?: boolean; timeout?: boolean;
  success?: number; disconnects?: number; samples?: number; active?: number;
  healthy?: boolean; latest?: number;
}
export interface Group { name: string; kind: string; now: string; members: Member[] }
export interface Connection {
  id: number; host: string; destination_ip: string | null; destination_port: number; network: string;
  rule: string; rule_index?: number | null; chains: string[]; upload: number; download: number;
  started_unix_ms?: number; selected_node?: string | null; fallback_reason?: string | null;
}
interface RuntimeConnection extends Connection { exit_observation?: ExitObservation | null }
export interface ConnectionRow extends Connection { exit: string; measured?: string }
export interface View extends LiveReadback, VpnPublication {
  selectionScope?: string;
  sourceRevision?: string;
  classified?: number[];
  requestCapture?: boolean;
  healthProbes?: boolean;
  controlsAvailable?: boolean;
  currentDns?: string;
  sniffEnabled?: boolean;
  groups: Group[]; connections: ConnectionRow[];
  nodeCount?: number; ungrouped?: Member[];
  active?: number; rules?: number; uploaded?: number; downloaded?: number;
  daily?: DailyTraffic; history?: boolean; dns_today?: DnsToday; fakePool?: FakePool;
  historyNote?: string;
  rule_hits?: Record<string, number>; enhancements?: Enhancements; paths?: Record<string, PathSummary>;
  dns_cache_entries?: number; rule_kinds?: Record<string, string>; rule_targets?: Record<string, string>;
  availableCount?: number; verifiedCount?: number; comparedCount?: number; mismatchCount?: number;
  replyId: string; reply: string;
}
interface RawNode {
  exit_observation: ExitObservation | null; protocol: string; probe_rtt_ms: number | null;
  handshake_rtt_ms: number | null; ewma_rtt_ms: number | null; path?: PathSummary;
  healthy?: boolean; last_rtt_ms?: number | null;
  success_ewma_ppm?: number | null; disconnect_count?: number | null; exit_failed_unix_ms?: number | null;
  success_count: number; failure_count: number; active_connections: number; last_error: string | null;
}
interface Takeover extends VpnTakeover {
  dns_mode?: string | null;
  sniff_enabled?: boolean;
  mode?: string; available?: string[]; fake_ip_pool?: FakePool | null;
}
interface TakeoverCapabilities { tun: boolean; system_proxy: boolean; local_port: boolean }
export interface RuntimeCapabilities extends CaptureCapabilities {
  health_probes?: boolean;
  takeover: TakeoverCapabilities; modules: boolean; rewrite: boolean;
  scripts: boolean; mitm: boolean; subscriptions: boolean; traffic_history: boolean; path_probe: boolean;
}
interface Traffic { bytes_uploaded: number; bytes_downloaded: number; daily?: DailyTraffic | null }
interface Counts {
  active_connections: number;
  direct_connections?: number; proxied_connections?: number; rejected_connections?: number;
}

// Both the service card and Home use the published group order. The runtime
// also prepends GLOBAL in rule mode; it is not a matched policy.
export function homePolicyGroup(view: View): Group | undefined {
  if (view.mode === 'global') return view.groups.find((group: Group): boolean => group.name === 'GLOBAL');
  if (view.mode !== 'rule') return undefined;
  return view.groups.find((group: Group): boolean => group.name === '节点选择') ??
    view.groups.find((group: Group): boolean => group.name !== 'GLOBAL');
}

export function classifiedTotal(values: number[]): number {
  if (values.length !== 3 || !values.every((n: number): boolean => Number.isSafeInteger(n) && n >= 0)) return 0;
  const total = values[0] + values[1] + values[2];
  return Number.isSafeInteger(total) ? total : 0;
}
export interface Snapshot extends CaptureSnapshot {
  origin: string; status: string; takeover: Takeover; sampled_unix_ms: number;
  capabilities?: RuntimeCapabilities;
  rule_count: number; traffic: Traffic; counts: Counts; mode: string; groups: Record<string, SelectedGroup>; group_order: string[];
  nodes: Record<string, RawNode>; connections: RuntimeConnection[];
  dns_today?: DnsToday | null; rule_hits?: Record<string, number>;
  dns_cache_entries?: number | null; rule_kinds?: Record<string, string>; rule_targets?: Record<string, string>;
}

function exitLabel(obs: ExitObservation, location: string = region(country(obs.country_code))): string {
  return `${location} │ ${obs.exit_ip} │ ${obs.asn ?? 'ASN 未知'} │ ${new Date(obs.observed_unix_ms).toISOString()}`;
}

export function memberGrid(scale: number, preferred: boolean | null, map: boolean): boolean {
  return map || (preferred ?? scale <= 1.2);
}

// Width is the actual member pane, not the whole tablet or the screen.
export function memberWidth(width: number, scale: number, count: number, grid: boolean, fault: boolean): string {
  if (!grid || (scale > 1.2 && count === 1)) return '100%';
  const columns = scale > 1.2 ? Math.floor(width / 268) : Math.min(3, Math.floor(width / (98 * scale)));
  if (columns < 2) return '100%';
  if (columns === 2) return fault ? '100%' : '50%';
  return fault ? '66.666%' : '33.333%';
}

export function availability(member: Member): string {
  if (member.healthy === undefined) return '未采样';
  if (member.healthy) return '可用';
  return member.timeout ? '不可用（超时）' : '不可用';
}

export function matchingMembers(group: Group, query: string, sort: boolean, filter: string = ''): Member[] {
  const q = query.trim().toLowerCase();
  const search = q.length > 0 && !group.name.toLowerCase().includes(q);
  if (!search && !sort && !filter) return group.members;
  const rows = group.members.filter((m: Member): boolean => {
    if (filter === 'unknown' && m.measured) return false;
    if (filter === 'mismatch' && !m.mismatch) return false;
    if (filter === 'timeout' && !m.timeout) return false;
    return !search || m.name.toLowerCase().includes(q) || m.protocol.toLowerCase().includes(q) ||
      protocolLabel(m.protocol).toLowerCase().includes(q) || m.claimed?.toLowerCase() === q ||
      (!!m.measured && (m.measured.toLowerCase() === q || region(m.measured).includes(q)));
  });
  if (sort) rows.sort((a: Member, b: Member): number => (a.probe ?? Number.MAX_VALUE) - (b.probe ?? Number.MAX_VALUE));
  return rows;
}

// A node can appear in several groups. Group names and built-in actions are not nodes.
export function matchingNodes(view: View, query: string, sort: boolean, filter: string, exitMap: boolean): Member[] {
  const names = new Set<string>();
  const nodes: Member[] = [];
  for (const group of view.groups) {
    for (const member of group.members) {
      if (member.protocol && !names.has(member.name)) {
        names.add(member.name);
        nodes.push(member);
      }
    }
  }
  if (view.ungrouped) {
    for (const member of view.ungrouped) nodes.push(member);
  }
  const visible = matchingMembers({ name: '', kind: '', now: '', members: nodes }, query, sort, filter);
  if (exitMap) visible.sort((a: Member, b: Member): number => Number(!!b.mismatch) - Number(!!a.mismatch));
  return visible;
}

function memberReading(name: string, sampled: number, node?: RawNode): Member {
  const reading: Member = { name: name, protocol: node?.protocol ?? '', probe: node?.probe_rtt_ms ?? null,
    handshake: node?.handshake_rtt_ms ?? null, ewma: node?.ewma_rtt_ms ?? null };
  if (!node) return reading;
  reading.success = node.success_ewma_ppm ?? undefined;
  reading.disconnects = node.disconnect_count ?? undefined;
  reading.active = node.active_connections;
  reading.samples = node.success_count + node.failure_count || undefined;
  reading.latest = node.last_rtt_ms ?? undefined;
  // Startup eligibility, handshake and exit checks alone are not route observations.
  if (reading.probe !== null || reading.latest !== undefined || reading.samples !== undefined) {
    reading.healthy = node.healthy;
  }
  reading.timeout = node.last_error === 'timed_out';
  if (reading.timeout) reading.probe = null;
  reading.claimed = claimedRegion(name);
  const obs = node.exit_observation;
  reading.verified = exitState(obs, node.exit_failed_unix_ms, sampled);
  if (obs && reading.verified === '已核验') {
    // The IP can be current without a region. Only comparable pairs get a boolean verdict.
    const code = country(obs.country_code?.trim());
    if (code && code !== 'XX' && code !== 'ZZ') {
      reading.measured = code;
      if (reading.claimed) reading.mismatch = reading.claimed !== code;
    }
    reading.exit = exitLabel(obs, reading.measured ? region(reading.measured) : '地区未知');
  } else if (obs && reading.verified === '已过期') {
    reading.exit = '历史观测时间 │ ' + new Date(obs.observed_unix_ms).toISOString();
  } else if (reading.verified === '核验失败' && node.exit_failed_unix_ms !== undefined && node.exit_failed_unix_ms !== null) {
    reading.exit = new Date(node.exit_failed_unix_ms).toISOString();
  }
  return reading;
}

export function project(s: Snapshot, session: string, replyId: string, reply: string): View {
  const nodes = new Set<string>(Object.keys(s.nodes));
  const nodeCount = nodes.size;
  const readings = new Map<string, Member>();
  const paths: Record<string, PathSummary> = {};
  let available: number | undefined = undefined;
  let verified = 0;
  let compared = 0;
  let mismatched = 0;
  nodes.forEach((name: string) => {
    const node = s.nodes[name];
    const member = memberReading(name, s.sampled_unix_ms, node);
    readings.set(name, member);
    if (member.healthy !== undefined) available = (available ?? 0) + (member.healthy ? 1 : 0);
    if (member.verified === '已核验') verified++;
    if (member.mismatch !== undefined) compared++;
    if (member.mismatch) mismatched++;
    if (s.capabilities?.path_probe && node.path) paths['node:' + name] = node.path;
  });
  const groups = s.group_order.map((name: string): Group => {
    const g = s.groups[name];
    const members = g.all.map((member: string): Member => {
      nodes.delete(member);
      return readings.get(member) ?? memberReading(member, s.sampled_unix_ms);
    });
    return { name: g.name, kind: g.kind, now: g.now, members: members };
  });
  // Request-time values only. A later group selection or node probe cannot change an open connection's history.
  const connections = s.connections.map((c: RuntimeConnection): ConnectionRow => {
    return { id: c.id, host: c.host, destination_ip: c.destination_ip, destination_port: c.destination_port,
      network: c.network, rule: c.rule, rule_index: c.rule_index, chains: c.chains, upload: c.upload, download: c.download,
      started_unix_ms: c.started_unix_ms, selected_node: c.selected_node, fallback_reason: c.fallback_reason,
      measured: country(c.exit_observation?.country_code), exit: c.exit_observation ? exitLabel(c.exit_observation) : '未采样' };
  });
  const view: View = { session: session, sampled: s.sampled_unix_ms, phase: '已连接', mode: s.mode, groups: groups,
    connections: connections, active: s.counts.active_connections, rules: s.rule_count,
    uploaded: s.traffic.bytes_uploaded, downloaded: s.traffic.bytes_downloaded, replyId: replyId, reply: reply };
  const values: number[] = [s.counts.direct_connections ?? -1, s.counts.proxied_connections ?? -1,
    s.counts.rejected_connections ?? -1];
  if (classifiedTotal(values) > 0) view.classified = values;
  view.nodeCount = nodeCount;
  view.availableCount = available;
  view.verifiedCount = verified;
  view.comparedCount = compared;
  if (compared > 0) view.mismatchCount = mismatched;
  view.guard = kernelGuard(s.takeover);
  if (s.takeover.tun_active === true) {
    view.currentDns = dnsReading(s.takeover.dns_enabled, s.takeover.dns_mode);
    if (typeof s.takeover.sniff_enabled === 'boolean') view.sniffEnabled = s.takeover.sniff_enabled;
  }
  view.fakePool = s.takeover.fake_ip_pool ?? undefined;
  if (s.schema_version === 3) {
    view.daily = s.traffic.daily ?? undefined;
    view.dns_today = s.dns_today ?? undefined;
    view.rule_hits = s.rule_hits;
    view.dns_cache_entries = s.dns_cache_entries ?? undefined;
    view.rule_kinds = s.rule_kinds;
    view.rule_targets = s.rule_targets;
    const caps = s.capabilities;
    if (caps) {
      view.history = caps.traffic_history;
      view.enhancements = { modules: caps.modules, rewrite: caps.rewrite, scripts: caps.scripts, mitm: caps.mitm };
      if (caps.path_probe) view.paths = paths;
    }
  }
  if (nodes.size) {
    const ungrouped: Member[] = [];
    nodes.forEach((name: string) => {
      const member = readings.get(name);
      if (member) ungrouped.push(member);
    });
    view.ungrouped = ungrouped;
  }
  view.requestCapture = captureState(s);
  view.healthProbes = probeState(s.schema_version, s.capabilities);
  return view;
}

interface TraceInput { connection_id: number }
interface Rule { status: string; kind: string | null; target: string | null }
interface Dns { status: string }
interface GroupHop { group: string; selected: string }
interface Hop { node: string; protocol: string }
interface Trace {
  schema_version: number; origin: string; status: string; input: TraceInput | null; dns_step: Dns | null;
  rule_step: Rule | null; group_hops: GroupHop[]; outbound_chain: Hop[]; final_action: string | null;
}

// Translate status and action codes, never target or group names.
function traceLabel(code?: string | null): string {
  switch (code) {
    case 'numeric_ip': return 'IP 地址';
    case 'domain_passthrough': return '域名透传';
    case 'fake_ip_recovered': return '已还原 Fake-IP 对应的域名';
    case 'fake_ip_cached': return '已缓存 Fake-IP';
    case 'dns_resolved': return '已解析';
    case 'needs_address': return '需要解析 IP';
    case 'no_match': return '未命中';
    case 'bypassed_by_mode': return '按路由模式跳过';
    case 'matched': return '已命中';
    case 'direct': return '直连';
    case 'proxy': return '代理';
    case 'reject': return '拒绝';
    case 'reject_drop': return '丢弃';
    default: return '—';
  }
}

export function describeRoute(json: string, id: number): string {
  const t = JSON.parse(json) as Trace;
  if ((t.schema_version !== 2 && t.schema_version !== 3) || t.origin !== 'live_runtime' || t.status !== 'ok' || t.input?.connection_id !== id) {
    return '连接已结束或路由不可用。';
  }
  const lines: string[] = [`DNS / ${traceLabel(t.dns_step?.status)}`,
    `规则 / ${t.rule_step?.kind ?? traceLabel(t.rule_step?.status)} → ${t.rule_step?.target ?? '—'}`];
  t.group_hops.forEach((hop: GroupHop) => { lines.push(`${hop.group} → ${hop.selected}`); });
  t.outbound_chain.forEach((hop: Hop) => { lines.push(`${hop.node} / ${protocolLabel(hop.protocol)}`); });
  lines.push(`最终动作 / ${traceLabel(t.final_action)}`);
  return lines.join('\n');
}
