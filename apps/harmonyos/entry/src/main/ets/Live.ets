import { DnsRequest } from './DnsQuery';
import { LiveReadback } from './DnsSettings';
import { SelectedGroup } from './SourceEdit';

// Only the VPN extension owns the TUN handle. Publish display fields inside its module cache.
export const LIVE = '/vpn-view.json';
export const COMMAND = '/vpn-command.json';
export const MAX_AGE = 7000;

export function fresh(sampled: number, now: number): boolean {
  const age = now - sampled;
  return Number.isFinite(age) && age >= 0 && age <= MAX_AGE;
}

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
export interface Member { name: string; protocol: string; probe: number | null; handshake: number | null; ewma: number | null }
export interface Group { name: string; kind: string; now: string; members: Member[] }
export interface Connection {
  id: number; host: string; destination_ip: string | null; destination_port: number; network: string;
  rule: string; chains: string[]; upload: number; download: number;
}
export interface ConnectionRow extends Connection { exit: string }
interface RequestSample { protocol: string; method?: string | null; status?: number | null; connection_id: number }
export interface View extends LiveReadback {
  selectionScope?: string;
  sourceRevision?: string;
  classified?: number[];
  recentRequests?: string[];
  session: string; sampled: number; groups: Group[]; connections: ConnectionRow[];
  active?: number; rules?: number; uploaded?: number; downloaded?: number;
  replyId: string; reply: string;
}
interface Exit { exit_ip: string; asn: string | null; observed_unix_ms: number }
interface RawNode { exit_observation: Exit | null; protocol: string; probe_rtt_ms: number | null; handshake_rtt_ms: number | null; ewma_rtt_ms: number | null }
interface Takeover { tun_active: boolean; dns_enabled: boolean; mode?: string; available?: string[] }
interface TakeoverCapabilities { tun: boolean; system_proxy: boolean; local_port: boolean }
export interface RuntimeCapabilities {
  takeover: TakeoverCapabilities; requests: boolean; modules: boolean; rewrite: boolean;
  scripts: boolean; mitm: boolean; subscriptions: boolean; traffic_history: boolean; path_probe: boolean;
}
interface Traffic { bytes_uploaded: number; bytes_downloaded: number }
interface Counts {
  active_connections: number;
  direct_connections?: number; proxied_connections?: number; rejected_connections?: number;
}

export function classifiedTotal(values: number[]): number {
  if (values.length !== 3 || !values.every((n: number): boolean => Number.isSafeInteger(n) && n >= 0)) return 0;
  const total = values[0] + values[1] + values[2];
  return Number.isSafeInteger(total) ? total : 0;
}
export interface Snapshot {
  schema_version: number; origin: string; status: string; takeover: Takeover; sampled_unix_ms: number;
  capabilities?: RuntimeCapabilities;
  requests?: RequestSample[];
  rule_count: number; traffic: Traffic; counts: Counts; mode: string; groups: Record<string, SelectedGroup>; group_order: string[];
  nodes: Record<string, RawNode>; connections: Connection[];
}

export function project(s: Snapshot, session: string, replyId: string, reply: string): View {
  const groups = s.group_order.map((name: string): Group => {
    const g = s.groups[name];
    const members = g.all.map((member: string): Member => {
      const node = s.nodes[member];
      return { name: member, protocol: node?.protocol ?? '', probe: node?.probe_rtt_ms ?? null,
        handshake: node?.handshake_rtt_ms ?? null, ewma: node?.ewma_rtt_ms ?? null };
    });
    return { name: g.name, kind: g.kind, now: g.now, members: members };
  });
  const connections = s.connections.map((c: Connection): ConnectionRow => {
    const obs = s.nodes[c.chains[0]]?.exit_observation;
    const exit = obs ? `${obs.exit_ip} · ${obs.asn ?? 'ASN 未知'} · ${new Date(obs.observed_unix_ms).toISOString()}` : '暂无观测';
    return { id: c.id, host: c.host, destination_ip: c.destination_ip, destination_port: c.destination_port,
      network: c.network, rule: c.rule, chains: c.chains, upload: c.upload, download: c.download, exit: exit };
  });
  const view: View = { session: session, sampled: s.sampled_unix_ms, mode: s.mode, groups: groups,
    connections: connections, active: s.counts.active_connections, rules: s.rule_count,
    uploaded: s.traffic.bytes_uploaded, downloaded: s.traffic.bytes_downloaded, replyId: replyId, reply: reply };
  const values: number[] = [s.counts.direct_connections ?? -1, s.counts.proxied_connections ?? -1,
    s.counts.rejected_connections ?? -1];
  if (classifiedTotal(values) > 0) view.classified = values;
  if (s.capabilities?.requests) {
    view.recentRequests = s.requests?.slice(-12).reverse().map((r: RequestSample): string => {
      return '#' + r.connection_id + ' / ' + r.protocol.toUpperCase() + ' / ' + (r.method ?? '—') + ' / ' + (r.status ?? '—');
    }) ?? [];
  }
  return view;
}

interface TraceInput { connection_id: number }
interface Rule { status: string; kind: string | null; target: string | null }
interface Dns { status: string }
interface GroupHop { group: string; selected: string }
interface Hop { node: string; protocol: string }
interface Trace {
  schema_version: number; origin: string; status: string; input: TraceInput | null; dns_step: Dns | null;
  rule_step: Rule | null; group_hops: GroupHop[]; outbound_chain: Hop[]; final_action: string;
}
export function describeRoute(json: string, id: number): string {
  const t = JSON.parse(json) as Trace;
  if ((t.schema_version !== 2 && t.schema_version !== 3) || t.origin !== 'live_runtime' || t.status !== 'ok' || t.input?.connection_id !== id) {
    return '连接已结束或路由不可用。';
  }
  const lines: string[] = [`DNS · ${t.dns_step?.status ?? '—'}`,
    `规则 · ${t.rule_step?.kind ?? t.rule_step?.status ?? '—'} → ${t.rule_step?.target ?? '—'}`];
  t.group_hops.forEach((hop: GroupHop) => { lines.push(`${hop.group} → ${hop.selected}`); });
  t.outbound_chain.forEach((hop: Hop) => { lines.push(`${hop.node} · ${hop.protocol}`); });
  lines.push(`最终动作 · ${t.final_action}`);
  return lines.join('\n');
}
