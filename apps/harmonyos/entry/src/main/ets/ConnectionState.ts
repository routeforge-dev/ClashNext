// A live sample and a lifecycle event share the same atomically replaced mailbox.
// Only a sample can confirm takeover. Only a terminal event can confirm teardown.
export const MAX_AGE = 7000;
export const EMPTY = '未采样';

export function fresh(sampled: number, now: number): boolean {
  return Number.isSafeInteger(sampled) && sampled > 0 && now >= sampled && now - sampled <= MAX_AGE;
}

export interface VpnPublication {
  session: string;
  sampled: number;
  startedAt?: number;
  guard?: string;
  launchId?: string;
  phase: string;
  block?: string;
}

const TERMINAL_PHASES: string[] = ['未连接', '连接失败', '断开失败'];

export function publicationPhase(record: VpnPublication, now: number): string {
  if (typeof record.session !== 'string' || !record.session || !Number.isSafeInteger(record.sampled) ||
    record.sampled <= 0 || record.sampled > now) return '状态未确认';
  // A completed release is not a heartbeat and does not become a running VPN when it ages.
  if (TERMINAL_PHASES.includes(record.phase)) return record.phase;
  if (!fresh(record.sampled, now)) return '采样已过期';
  if (record.phase === '已连接' || record.phase === '正在连接' || record.phase === '正在断开') return record.phase;
  return '状态未确认';
}

export interface VpnTakeover {
  tun_active: boolean;
  dns_enabled: boolean;
  kill_switch?: boolean;
  kill_switch_tripped?: boolean;
}

// Project only the verdict, never malformed values or the rest of the takeover payload.
export function kernelGuard(takeover: VpnTakeover): string | undefined {
  if (takeover.tun_active !== true || takeover.dns_enabled !== true ||
    typeof takeover.kill_switch !== 'boolean' || typeof takeover.kill_switch_tripped !== 'boolean') return undefined;
  if (!takeover.kill_switch) return takeover.kill_switch_tripped ? undefined : 'off';
  return takeover.kill_switch_tripped ? 'blocked' : 'armed';
}

export const GUARD_BLOCKED = '已阻断';
export const GUARD_NOTICE = '经过本内核的流量（含直连）已阻断。请先排除故障，再手动重置。';

// A prepared TUN can already return a snapshot. Only the post-start heartbeat
// has a start time, and an outstanding launch cannot inherit an earlier session.
export function guardStatus(view: VpnPublication | null, phase: string, action: string, now: number): string {
  if (!action && (phase === '未连接' || phase === '连接失败')) return '未连接';
  if (!view || phase !== '已连接' || action === '正在连接' || publicationPhase(view, now) !== '已连接' ||
    !view.startedAt || !Number.isSafeInteger(view.startedAt) || view.startedAt <= 0 || view.startedAt > view.sampled) {
    return '无有效采样';
  }
  switch (view.guard) {
    case 'off': return '未开启';
    case 'armed': return '已开启，尚未阻断';
    case 'blocked': return GUARD_BLOCKED;
    default: return '状态未确认';
  }
}

export function releasePhase(failed: boolean, released: boolean): string {
  if (!released) return '断开失败';
  return failed ? '连接失败' : '未连接';
}

// Never consume an old attempt's response, or infer success from an absent/expired file.
export function vpnReply(action: string, target: string, record: VpnPublication | null, phase: string): string {
  if (!target || !record) return '';
  if (action === '正在连接' && record.launchId === target) {
    if (phase === '已连接' || phase === '连接失败' || phase === '断开失败') return phase;
    if (phase === '未连接') return '连接失败';
  }
  if (action === '正在断开' && record.session === target) {
    if (phase === '未连接' || phase === '连接失败' || phase === '断开失败') return phase;
  }
  return '';
}

export class CardFrame {
  sampled: number = 0;
  phase: string = EMPTY;
  blocked: boolean = false;
  policy: string = EMPTY;
  up: string = EMPTY;
  down: string = EMPTY;
  groups?: number;
  active?: number;
  rules?: number;
  nodes?: number;

  static forSample(view: VpnPublication, now: number): CardFrame {
    const frame = new CardFrame();
    frame.phase = view.phase;
    frame.sampled = view.sampled;
    frame.blocked = guardStatus(view, view.phase, '', now) === GUARD_BLOCKED;
    return frame;
  }
}

// The desktop is visible without opening the app. Never publish a profile URL,
// address, credential or control sequence embedded in a user-supplied label.
function cardLabel(label: string): string {
  if (/[\x00-\x1f\x7f\u2028-\u202e\u2066-\u2069@:=?]|[\w-]\.[\w-]|[A-Za-z0-9_-]{32,}/.test(label)) return '已隐藏';
  if (label.length <= 96) return label;
  return label.slice(0, 95).replace(/[\ud800-\udbff]$/, '') + '…';
}

export function cardPolicy(mode: string, group: string, selection: string): string {
  if (mode === 'direct') return '直连';
  if (mode !== 'rule' && mode !== 'global') return EMPTY;
  const name = mode === 'rule' ? '规则' : '全局';
  if (!group.trim() || !selection.trim()) return name;
  return name + ' / ' + cardLabel(group.trim()) + '→' + cardLabel(selection.trim());
}

function countLabel(value?: number): string {
  return value !== undefined && Number.isSafeInteger(value) && value >= 0 ? value.toString() : EMPTY;
}

function rateLabel(value: string): string {
  return /^\d{1,16}(\.\d{1,2})? ([KMGTPE]?B|KiB|MiB)\/s$/.test(value) ? value : EMPTY;
}

class CardDisplay extends CardFrame {
  wide?: boolean;
  groupCount: string = EMPTY;
  activeCount: string = EMPTY;
  ruleCount: string = EMPTY;
  nodeCount: string = EMPTY;
  checked: number = 0;
  refreshAck?: string;
  validUntil: number = 0;
  stamp: string = '点此刷新';
}

function two(n: number): string {
  return n < 10 ? '0' + n : n.toString();
}

// Only the reply to a manual read carries a receipt. Neither a receipt nor a
// background push extends the lifetime of the original VPN observation.
export function cardDisplay(saved: CardFrame | null, now: number, readFailed: boolean = false, request?: string): CardDisplay {
  const data = new CardDisplay();
  data.checked = now;
  // A single watched property carries both identity and outcome. Binding
  // updates for phase and sampled can arrive independently on the launcher.
  if (typeof request === 'string' && /^[0-9]{1,16}-[0-9]{1,10}$/.test(request)) data.refreshAck = request + ':failed';
  if (readFailed) {
    data.phase = '读取失败';
    return data;
  }
  if (!saved || !Number.isSafeInteger(saved.sampled) || saved.sampled <= 0 || saved.sampled > now) return data;
  const terminal = TERMINAL_PHASES.includes(saved.phase);
  if (!terminal && !fresh(saved.sampled, now)) {
    data.phase = '采样已过期';
    return data;
  }
  if (saved.phase === '已连接') {
    data.blocked = saved.blocked === true;
    if (!data.blocked) {
      if (typeof saved.policy !== 'string' || typeof saved.up !== 'string' || typeof saved.down !== 'string') return data;
      // Older frames used a mode token before the separator. Never rewrite user-supplied group or node names.
      data.policy = cardLabel(saved.policy).replace(/^(rule|global|direct)(?= \/ |$)/i,
        (mode: string): string => cardPolicy(mode.toLowerCase(), '', '')) || EMPTY;
      data.up = rateLabel(saved.up);
      data.down = rateLabel(saved.down);
    }
    data.groupCount = countLabel(saved.groups);
    data.activeCount = countLabel(saved.active);
    data.ruleCount = countLabel(saved.rules);
    data.nodeCount = countLabel(saved.nodes);
  } else if (!terminal && saved.phase !== '正在连接' && saved.phase !== '正在断开') return data;
  data.phase = data.blocked ? '内核已阻断' : saved.phase;
  data.sampled = saved.sampled;
  const date = new Date(saved.sampled);
  const clock = two(date.getHours()) + ':' + two(date.getMinutes());
  // The publisher stops after teardown. Label the dated outcome, not a live session.
  if (terminal) {
    data.stamp = '上次 ' + two(date.getMonth() + 1) + '-' + two(date.getDate()) + ' ' + clock;
  } else {
    data.validUntil = saved.sampled + MAX_AGE;
    data.stamp = 'VPN / ' + clock + ':' + two(date.getSeconds());
  }
  if (data.refreshAck !== undefined) data.refreshAck = `${request}:${data.validUntil}`;
  return data;
}
