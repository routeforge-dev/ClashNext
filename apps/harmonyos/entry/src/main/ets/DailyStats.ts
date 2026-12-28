// Wire fields are optional on the previous runtime. In particular, no daily sample is
// different from a measured day with no bytes, and no DNS cell is different from zero.
export interface BytePair { uploaded: number; downloaded: number }
export interface Day extends BytePair { date: string }
export interface RouteBytes extends BytePair {
  policy: string | null; node: string | null; country_code: string | null;
}
export interface DailyTraffic extends Day {
  from_unix_ms: number; hourly: BytePair[]; days: Day[]; routes: RouteBytes[]; persisted?: boolean;
  observed_hours?: number;
}
export function historyNotice(bound: boolean, daily?: DailyTraffic): string {
  if (!bound) return '流量历史不可用，仅统计本次会话。';
  return daily?.persisted === false ? '最新流量统计未保存，断开后可能丢失。' : '';
}
export type DnsToday = Record<string, Record<string, number>>;
export interface FakePool { ipv4_used: number; ipv4_capacity: number; ipv6_used: number; ipv6_capacity: number }
export interface ExitObservation { exit_ip: string; country_code: string | null; asn: string | null; observed_unix_ms: number }
export interface PathHop { ttl: number; addr: string | null; asn: number | null; name: string | null; class: string; rtt_ms: number | null }
export interface PathSpan { asn: number; hops: number; class: string; first_ttl: number }
interface Verdict { kind: string; label?: string }
export interface PathSummary {
  hops: number; segments: PathSpan[]; details: PathHop[]; silent_tail_from: number | null; silent_hops: number;
  verdict: Verdict; observed_verdict: Verdict;
}

const REGIONS: Record<string, string> = { 'HK': '香港', 'JP': '日本', 'SG': '新加坡', 'TW': '台湾', 'US': '美国',
  'KR': '韩国', 'CN': '中国大陆', 'DE': '德国', 'GB': '英国' };
const REGION_COLORS: Record<string, string> = { 'HK': 'orange', 'JP': 'violet', 'SG': 'mint', 'TW': 'teal',
  'US': 'steel', 'KR': 'magenta', 'CN': 'sand' };
const POLICY_COLORS: Record<string, string> = {
  '流媒体': 'teal', 'Streaming': 'teal', 'AI 服务': 'magenta', 'AI': 'magenta', '漏网之鱼': 'orange', 'Final': 'orange',
  '节点选择': 'steel', '代理': 'steel', 'Proxy': 'steel', 'PROXY': 'steel', 'GLOBAL': 'steel',
  '自动选择': 'violet', 'Auto': 'violet', '直连': 'sand', 'DIRECT': 'sand', 'Direct': 'sand',
  'Apple': 'slate', 'REJECT': 'slate', 'REJECT-DROP': 'slate', '其他': 'slate', '其他策略': 'slate',
  '策略未记录': 'slate', '策略未确认': 'slate'
};
const PALETTE = ['teal', 'magenta', 'orange', 'steel', 'mint', 'violet', 'sand'];

// Labels describe destinations, not samples. In particular, the node label is
// green even when the node chart is empty and its shortcut stripe is orange.
export interface TerminalPalette<T> {
  policies_text: T; requests_text: T; rules_text: T; dns_text: T;
  nodes_text: T; subscriptions_text: T; trace_text: T; diagnostics_text: T; command: T;
}

// Keep navigation, shortcut IDs and colour keys independent of the displayed heading.
export function terminalEnglish(key: string): string {
  switch (key) {
    case 'POLICY': return 'POLICIES';
    case 'PROFILE': return 'PROFILES';
    case 'SUBS': return 'SUBSCRIPTIONS';
    default: return key;
  }
}

export function terminalPaint<T>(key: string, palette: TerminalPalette<T>, selected: boolean = false): T {
  if (selected) return palette.command;
  switch (key) {
    case 'POLICY': return palette.policies_text;
    case 'RULES': case 'ENHANCE': return palette.rules_text;
    case 'DNS': case 'MITM': return palette.dns_text;
    case 'NODES': case 'SPEED': return palette.nodes_text;
    case 'SUBS': case 'PROFILE': return palette.subscriptions_text;
    case 'TRACE': return palette.trace_text;
    case 'DIAGNOSTICS': case 'SETTINGS': case 'TOOLS': return palette.diagnostics_text;
    default: return palette.requests_text;
  }
}

// Resolve semantic series to the same named slots for ArkUI resources and decoded palettes.
export interface ProductPalette<T> {
  request_series: T; dns_series: T; node_series: T; proxy_series: T;
  mint_series: T; subscription_series: T; direct_series: T; reject_series: T; ink: T;
}

export function dataPaint<T>(color: string, palette: ProductPalette<T>): T {
  switch (color) {
    case 'teal': return palette.request_series;
    case 'magenta': return palette.dns_series;
    case 'orange': return palette.node_series;
    case 'steel': return palette.proxy_series;
    case 'mint': return palette.mint_series;
    case 'violet': return palette.subscription_series;
    case 'sand': return palette.direct_series;
    case 'ink': return palette.ink;
    default: return palette.reject_series;
  }
}

export function country(code?: string | null): string {
  return code && /^[A-Za-z]{2}$/.test(code) ? code.toUpperCase() : '';
}

export function region(code: string): string {
  return code ? REGIONS[code] ?? code : '出口未确认';
}

export function regionColor(code: string): string {
  return REGION_COLORS[country(code)] ?? 'slate';
}

// The declared region can label a node's series, never a measured exit or traffic key.
export function claimedRegion(name: string): string {
  let found = '';
  const tokens = name.toUpperCase().split(/[^A-Z]+/);
  for (const code of Object.keys(REGIONS)) {
    if (!name.includes(REGIONS[code]) && !tokens.includes(code)) continue;
    if (found) return '';
    found = code;
  }
  return found;
}

export function exitState(observation: ExitObservation | null, failed: number | null | undefined, at: number): string {
  const observed = observation && observation.observed_unix_ms <= at ? observation.observed_unix_ms : undefined;
  if (failed !== undefined && failed !== null && failed <= at && (observed === undefined || failed >= observed)) return '核验失败';
  if (observed === undefined) return '未核验';
  return at - observed >= 86400000 ? '已过期' : '已核验';
}

export function successRate(ppm?: number | null): string {
  if (ppm === undefined || ppm === null || !Number.isInteger(ppm) || ppm < 0 || ppm > 1000000) return '未采样';
  if (ppm > 0 && ppm < 1000) return '<0.1%';
  if (ppm > 999000 && ppm < 1000000) return '>99.9%';
  return (ppm / 10000).toFixed(1) + '%';
}

export function pathLabel(path?: PathSummary): string {
  if (!path) return '未探测';
  const verdict = path.verdict;
  const kind = verdict.kind === 'subscription' ? '订阅标注' : verdict.kind === 'optimized' ? '优化线路' :
    verdict.kind === 'ordinary' ? '普通线路' : '线路未知';
  const hops = path.segments.map((s: PathSpan): string => `AS${s.asn}`).join(' › ');
  return `${path.hops} 跳 │ ${hops || 'ASN 未识别'} │ ${kind} ${verdict.label ?? ''}`;
}

export function clock(ms: number): string {
  return new Date(ms).toTimeString().slice(0, 8);
}

function calendarDate(d: Date): string {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

export function localDate(ms: number): string {
  return calendarDate(new Date(ms));
}

function endpoint(ms: number, date: string): Date | undefined {
  if (!Number.isSafeInteger(ms) || ms <= 0) return undefined;
  const instant = new Date(ms);
  return calendarDate(instant) === date ? instant : undefined;
}

// A snapshot has one local calendar and one window for all of its breakdowns.
export class DailyWindow {
  daily: DailyTraffic;
  label: string;
  lastHour: number = -1;
  total?: number;
  private covered: number = 0;

  constructor(daily: DailyTraffic, sampled: number) {
    this.daily = daily;
    const first = endpoint(daily.from_unix_ms, daily.date);
    const last = sampled < daily.from_unix_ms ? undefined : endpoint(sampled, daily.date);
    const notice = daily.persisted === false ? ' │ 最新统计未保存' : '';
    this.label = `${daily.date} ${first?.toTimeString().slice(0, 8) ?? '未采样'}–${last?.toTimeString().slice(0, 8) ?? '未采样'}${notice}`;
    if (last) this.lastHour = last.getHours();
    if (daily.observed_hours !== undefined) {
      this.covered = daily.observed_hours;
    } else if (first && last) {
      if (first.getTimezoneOffset() === last.getTimezoneOffset()) {
        this.covered = (1 << (this.lastHour + 1)) - (1 << first.getHours());
      } else {
        // Advance in elapsed milliseconds, not setHours: a skipped hour is
        // absent, and both occurrences of a repeated hour share one bit.
        this.covered = 1 << this.lastHour;
        while (first.getTime() < sampled) {
          this.covered |= 1 << first.getHours();
          const remaining = (60 - first.getMinutes()) * 60000 - first.getSeconds() * 1000 - first.getMilliseconds();
          first.setTime(first.getTime() + remaining);
        }
      }
    }
    const bytes = byteTotal(daily);
    if (bytes > 0 || this.covered) this.total = bytes;
  }

  dayCovered(day: Day): boolean {
    return day.date !== this.daily.date || this.total !== undefined || byteTotal(day) > 0;
  }

  daySpoken(day: Day): string {
    return `${day.date}，${this.dayCovered(day) ? spokenBytes(day, byteTotal(day)) : '未采样'}`;
  }

  hour(index: number, bytes: number): string {
    if (bytes > 0 || (this.covered & (1 << index)) !== 0) return '已采样';
    return this.lastHour >= 0 && index > this.lastHour ? '未到' : '未采样';
  }
}

const TRAFFIC_UNITS: string[] = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];

export function bytesLabel(value: number): string {
  if (value < 1000) return `${value.toFixed(0)} B`;
  let unit = 1;
  let amount = value / 1000;
  while (amount >= 1000 && unit < TRAFFIC_UNITS.length - 1) {
    amount /= 1000;
    unit++;
  }
  return `${amount.toFixed(2)} ${TRAFFIC_UNITS[unit]}`;
}

// Both the home page and the service card sample counters within a single session.
export function speed(before: number | undefined, after: number | undefined, ms: number): string {
  if (before === undefined || after === undefined || !Number.isSafeInteger(before) ||
    !Number.isSafeInteger(after) || before < 0 || after < before || !Number.isSafeInteger(ms) || ms <= 0) return '未采样';
  return bytesLabel((after - before) * 1000 / ms) + '/s';
}

export function byteTotal(pair: BytePair): number {
  return pair.uploaded + pair.downloaded;
}

export function byteSummary(pair: BytePair): string {
  return `↑ ${bytesLabel(pair.uploaded)}　↓ ${bytesLabel(pair.downloaded)}`;
}

export interface Slice {
  key: string; label: string; color: string; value: number; start: number; end: number; share: string;
}

export class Ring {
  title: string;
  total?: number;
  window: string;
  basis: string;
  segments: Slice[] = [];
  queries: boolean;
  private sum: number = 0;

  constructor(title: string, total?: number, window: string = '', queries: boolean = false) {
    this.title = title;
    this.total = total;
    this.window = window;
    this.queries = queries;
    this.basis = queries ? '按最终结果计，每次查询只计一次' : '按字节计，上传加下载';
  }

  add(key: string, label: string, value: number, color: string): void {
    if (!this.total || !value) return;
    const start = this.sum * 360 / this.total;
    this.sum += value;
    const pct = value * 100 / this.total;
    this.segments.push({ key: key, label: label, value: value, color: color,
      start: start, end: this.sum * 360 / this.total, share: pct < 0.1 ? '<0.1%' : `${pct.toFixed(1)}%` });
  }

  amount(value?: number): string {
    if (value === undefined) return '未采样';
    return this.queries ? `${value} 次` : bytesLabel(value);
  }

  legend(): string {
    if (this.total === undefined) return `${this.window || this.title} / 未采样`;
    const unit = this.queries ? '次' : 'B';
    return `${this.window} │ 分母 ${this.total} ${unit} │ ${this.basis}`;
  }
}

export function policyColor(key: string): string {
  if (!key) return 'slate';
  const color = POLICY_COLORS[key];
  if (typeof color === 'string') return color;
  // Fold UTF-16 units before overflow; slate is never assigned to a custom policy.
  let slot = 0;
  for (let i = 0; i < key.length; i++) slot = (31 * slot + key.charCodeAt(i)) % PALETTE.length;
  return PALETTE[slot];
}

export function routeSeries(chains: string[]): string {
  if (!chains.length || chains[0] === 'REJECT' || chains[0] === 'REJECT-DROP') return 'slate';
  // Both live and anonymized chains are leaf first. Do not re-resolve the policy.
  return policyColor(chains[chains.length - 1]);
}

const PROTOCOL_NAMES: Record<string, string> = {
  'tcp': 'TCP', 'udp': 'UDP', 'http': 'HTTP', 'https': 'HTTPS',
  'ssh': 'SSH', 'ss': 'SS', 'ssr': 'SSR', 'socks4': 'SOCKS4',
  'socks4a': 'SOCKS4a', 'socks5': 'SOCKS5', 'vmess': 'VMess', 'vless': 'VLESS',
  'trojan': 'Trojan', 'snell': 'Snell', 'tuic': 'TUIC', 'hysteria': 'Hysteria',
  'hysteria2': 'Hysteria2', 'anytls': 'AnyTLS', 'shadowtls': 'ShadowTLS', 'naive': 'NaïveProxy',
  'mieru': 'Mieru', 'juicity': 'Juicity', 'masque': 'MASQUE', 'wireguard': 'WireGuard',
  'amnezia-wg': 'AmneziaWG', 'tailscale': 'Tailscale', 'direct': 'DIRECT', 'reject': 'REJECT',
  'reject-drop': 'REJECT-DROP',
};

export function protocolLabel(slug: string): string {
  const label = PROTOCOL_NAMES[slug];
  return typeof label === 'string' ? label : slug;
}

export function protocolColor(protocol: string): string {
  switch (protocol.toLowerCase()) {
    case 'ss': case 'ss2022': case 'shadowsocks': case 'shadowsocks 2022': case 'shadowsocks-2022': return 'teal';
    case 'trojan': return 'steel';
    case 'vless': case 'vless reality': case 'vless-reality': return 'violet';
    case 'hy2': case 'hysteria2': return 'orange';
    default: return 'slate';
  }
}

export function pathColor(kind: string): string {
  switch (kind) {
    case 'metro': return 'sand';
    case 'backbone': return 'steel';
    case 'premium': return 'teal';
    case 'international': return 'violet';
    case 'entry': return 'ink';
    case 'exit': return 'orange';
    default: return 'slate';
  }
}

export interface SeriesCount { label: string; color: string; count: number }

export function lineMix(paths: Record<string, PathSummary>, nodeCount: number): SeriesCount[] {
  const rows: SeriesCount[] = [
    { label: '优化线路', color: 'teal', count: 0 }, { label: '普通线路', color: 'steel', count: 0 },
    { label: '订阅标注', color: 'violet', count: 0 }, { label: '探测中断', color: 'orange', count: 0 },
    { label: '线路未知', color: 'slate', count: 0 }, { label: '未探测', color: 'slate', count: nodeCount }
  ];
  for (const key of Object.keys(paths)) {
    const path = paths[key];
    const kind = path.verdict.kind;
    const index = path.silent_tail_from !== null ? 3 : kind === 'optimized' ? 0 : kind === 'ordinary' ? 1 :
      kind === 'subscription' ? 2 : 4;
    rows[index].count++;
    rows[5].count--;
  }
  return rows.filter((row: SeriesCount): boolean => row.count > 0);
}

export function nodeColor(name: string): string {
  return name === 'DIRECT' ? 'sand' : regionColor(claimedRegion(name));
}

export function mapColor(code: string, state: string): string {
  return state === '已核验' ? regionColor(code) : 'slate';
}

export function trafficRing(kind: string, window?: DailyWindow): Ring {
  const title = kind === 'exit' ? '实测出口' : kind === 'node' ? '实际节点' : '流量';
  if (!window) return new Ring(title);
  const daily = window.daily;
  const total = window.total;
  const ring = new Ring(title, total, window.label);
  if (kind === 'exit') ring.basis += '；没有实测地区的流量计入出口未确认';
  if (!total) return ring;
  const grouped = new Map<string, number>();
  let mapped = 0;
  for (const row of daily.routes) {
    const key = kind === 'exit' ? country(row.country_code) : kind === 'node' ? row.node ?? '' : row.policy ?? '';
    const value = byteTotal(row);
    grouped.set(key, (grouped.get(key) ?? 0) + value);
    mapped += value;
  }
  // The denominator is always the day's counter, never the sum of the visible routes.
  if (mapped < total) grouped.set('', (grouped.get('') ?? 0) + total - mapped);
  const keys: string[] = [];
  grouped.forEach((_value: number, key: string) => { keys.push(key); });
  keys.sort((a: string, b: string): number => (grouped.get(b) ?? 0) - (grouped.get(a) ?? 0));
  for (const key of keys) {
    ring.add(key, kind === 'exit' ? region(key) : key || (kind === 'node' ? '节点未确认' : '其他策略'), grouped.get(key) ?? 0,
      kind === 'exit' ? regionColor(key) : kind === 'node' ? nodeColor(key) : policyColor(key));
  }
  return ring;
}

function spokenBytes(pair: BytePair, value: number): string {
  return `合计 ${bytesLabel(value)}，上传 ${bytesLabel(pair.uploaded)}，下载 ${bytesLabel(pair.downloaded)}`;
}

export class Bar {
  key: string;
  label: string;
  title: string;
  value: number;
  pair: BytePair;
  current: boolean;
  state: string;

  constructor(scope: string, title: string, label: string, pair: BytePair, value: number, current: boolean, state: string) {
    this.key = `${scope}:${title}`;
    this.title = title;
    this.label = label;
    this.pair = pair;
    this.value = value;
    this.current = current;
    this.state = state;
  }

  height: number = 0;
  uploadHeight: number = 0;

  scale(peak: number): void {
    if (!this.value) return;
    this.height = Math.max(2, 104 * this.value / peak);
    this.uploadHeight = !this.pair.uploaded ? 0 : !this.pair.downloaded ? this.height :
      Math.min(this.height - 1, Math.max(1, this.height * this.pair.uploaded / this.value));
  }

  get covered(): boolean { return this.state === '已采样'; }

  get detail(): string {
    return this.covered ? `${bytesLabel(this.value)} │ ${byteSummary(this.pair)}` : this.state;
  }

  spoken(selected: boolean): string {
    const reading = this.covered ? spokenBytes(this.pair, this.value) : this.state;
    return `${this.title}${this.current ? '，快照所在时段' : ''}，${reading}${selected && this.covered ? '，已选中' : ''}`;
  }
}

export class TrafficChart {
  bars: Bar[] = [];
  peak: number = 0;
  caption: string = '';
  week: boolean;
  scope: string;
  initialIndex: number = 0;

  constructor(window: DailyWindow, week: boolean) {
    const daily = window.daily;
    this.week = week;
    this.scope = `${daily.date}:${week ? 'day' : 'hour'}`;
    let sum = 0;
    let recorded = 0;
    const rows = week ? daily.days : daily.hourly;
    let peakAt = '';
    for (let i = 0; i < rows.length; i++) {
      const pair = rows[i];
      const value = byteTotal(pair);
      const label = week ? daily.days[i].date.slice(5) : String(i).padStart(2, '0');
      const title = week ? daily.days[i].date : `${label} 时`;
      const current = week ? title === daily.date : i === window.lastHour;
      // Historical day records are explicit measurements, never seven padded slots.
      const state = week ? (window.dayCovered(daily.days[i]) ? '已采样' : '未采样') : window.hour(i, value);
      const bar = new Bar(this.scope, title, label, pair, value, current, state);
      this.bars.push(bar);
      if (current) this.initialIndex = Math.max(0, i - 2);
      if (!bar.covered) continue;
      recorded++;
      sum += value;
      if (value > this.peak) {
        this.peak = value;
        peakAt = title;
      }
    }
    for (const bar of this.bars) bar.scale(this.peak);
    if (!recorded) this.caption = '未采样';
    else if (week) this.caption = `已记录 ${recorded} 天 │ 合计 ${bytesLabel(sum)}`;
    else this.caption = this.peak ? `最高 ${peakAt} │ ${bytesLabel(this.peak)}` : '统计时段内暂无流量';
  }

  selection(key: string): Bar | null {
    if (!key) return null;
    return this.bars.find((bar: Bar): boolean => bar.key === key && bar.covered) ?? null;
  }
}

export interface DnsRoute { key: string; label: string; color: string }
export const DNS_ROUTES: DnsRoute[] = [
  { key: 'proxy', label: '代理', color: 'magenta' },
  { key: 'direct', label: '直连', color: 'sand' },
  { key: 'tailnet', label: 'Tailnet', color: 'mint' }
];
const DNS_KEYS = ['fake_ip', 'cache', 'upstream', 'local', 'blocked', 'failed'];
const DNS_LABELS = ['Fake-IP', '缓存', '上游', '本地', '规则拦截', '失败'];
const DNS_COLORS = ['magenta', 'teal', 'sand', 'steel', 'slate', 'orange'];
export interface ResultRow { label: string; color: string; cells: (number | undefined)[]; total?: number }
export class DnsMatrix {
  rows: ResultRow[] = [];
  routes: (number | undefined)[] = [];
  ring: Ring = new Ring('DNS 查询');
  cacheRate: string = '未采样';

  constructor(today?: DnsToday, sampled: number = 0) {
    if (!today) return;
    let sum = 0;
    for (let i = 0; i < DNS_KEYS.length; i++) {
      const row: ResultRow = { label: DNS_LABELS[i], color: DNS_COLORS[i], cells: [] };
      for (let j = 0; j < DNS_ROUTES.length; j++) {
        const value = today[DNS_ROUTES[j].key]?.[DNS_KEYS[i]];
        row.cells.push(value);
        if (value === undefined) continue;
        row.total = (row.total ?? 0) + value;
        this.routes[j] = (this.routes[j] ?? 0) + value;
        sum += value;
      }
      this.rows.push(row);
    }
    this.ring = new Ring('DNS 查询', sum, `今日截至 ${clock(sampled)}`, true);
    this.rows.forEach((row: ResultRow, i: number) => {
      this.ring.add(DNS_KEYS[i], row.label, row.total ?? 0, row.color);
      if (sum && DNS_KEYS[i] === 'cache' && row.total !== undefined) this.cacheRate = `${(100 * row.total / sum).toFixed(1)}%`;
    });
  }
}

// Rules use zero-based runtime indices. Only the display number is one-based.
export function ruleNumber(index: number): string {
  return 'No.' + String(index + 1).padStart(2, '0');
}

export function matchesRule(index: number, rule: string, recorded?: number | null): boolean {
  if (index < 0) return true;
  if (recorded !== undefined && recorded !== null) return index === recorded;
  const match = /^[A-Z0-9-]+\[([0-9]+)\]$/.exec(rule);
  return match !== null && Number(match[1]) === index;
}

export interface RuleHit { index: number; hits: number }
export function hitRanking(counts: Record<string, number>): RuleHit[] {
  const result: RuleHit[] = [];
  for (const key of Object.keys(counts)) {
    if (counts[key] > 0) result.push({ index: Number(key), hits: counts[key] });
  }
  return result.sort((a: RuleHit, b: RuleHit): number => b.hits - a.hits || a.index - b.index);
}

export function rulePolicies(rows: RuleHit[], targets: Record<string, string>): Ring {
  const grouped = new Map<string, number>();
  let total = 0;
  for (const row of rows) {
    const key = targets[String(row.index)] ?? '';
    grouped.set(key, (grouped.get(key) ?? 0) + row.hits);
    total += row.hits;
  }
  const ring = new Ring('按策略', total, '本次规则集', true);
  ring.basis = '按规则命中次数计';
  grouped.forEach((hits: number, target: string) => {
    ring.add(target, target || '策略未确认', hits, policyColor(target));
  });
  ring.segments.sort((a: Slice, b: Slice): number => b.value - a.value);
  return ring;
}

export interface Enhancements { modules: boolean; rewrite: boolean; scripts: boolean; mitm: boolean }
export function hasEnhancements(caps?: Enhancements): boolean {
  return !!caps && (caps.modules === true || caps.rewrite === true || caps.scripts === true || caps.mitm === true);
}
