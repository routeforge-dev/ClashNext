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
  launchId?: string;
  phase: string;
  block?: string;
}

export function publicationPhase(record: VpnPublication, now: number): string {
  if (typeof record.session !== 'string' || !record.session || !Number.isSafeInteger(record.sampled) ||
    record.sampled <= 0 || record.sampled > now) return '状态未确认';
  // A completed release is not a heartbeat and does not become a running VPN when it ages.
  if (record.phase === '未连接' || record.phase === '连接失败' || record.phase === '断开失败') return record.phase;
  if (!fresh(record.sampled, now)) return '采样已过期';
  if (record.phase === '已连接' || record.phase === '正在连接' || record.phase === '正在断开') return record.phase;
  return '状态未确认';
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
  policy: string = EMPTY;
  up: string = EMPTY;
  down: string = EMPTY;
}

class CardDisplay extends CardFrame {
  checked: number = 0;
  validUntil: number = 0;
  stamp: string = '点此刷新';
}

function two(n: number): string {
  return n < 10 ? '0' + n : n.toString();
}

// checked acknowledges a refresh even when the sample has not changed. It must never extend its lifetime.
export function cardDisplay(saved: CardFrame | null, now: number, readFailed: boolean = false): CardDisplay {
  const data = new CardDisplay();
  data.checked = now;
  if (readFailed) {
    data.phase = '读取失败';
    return data;
  }
  if (!saved || !Number.isSafeInteger(saved.sampled) || saved.sampled <= 0 || saved.sampled > now) return data;
  if (!fresh(saved.sampled, now)) {
    data.phase = '采样已过期';
    return data;
  }
  if (saved.phase === '已连接') {
    if (typeof saved.policy !== 'string' || typeof saved.up !== 'string' || typeof saved.down !== 'string') return data;
    data.policy = saved.policy;
    data.up = saved.up;
    data.down = saved.down;
  } else if (saved.phase !== '正在连接' && saved.phase !== '正在断开' && saved.phase !== '未连接' &&
    saved.phase !== '连接失败' && saved.phase !== '断开失败') return data;
  data.phase = saved.phase;
  data.sampled = saved.sampled;
  data.validUntil = saved.sampled + MAX_AGE;
  const date = new Date(saved.sampled);
  data.stamp = two(date.getHours()) + ':' + two(date.getMinutes()) + ':' + two(date.getSeconds());
  return data;
}
