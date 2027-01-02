// A command is private to one exchange. Only this projection reaches ArkUI.
export class TunCaptureView {
  phase: string = '';
  packets: number = 0;
  busy: boolean = false;
  message: string = '';
  reason: string = '';
}

interface CaptureReply {
  status: string;
  revision: string;
  packets: number;
  reason?: string | null;
  pcap_hex?: string;
}

interface Operation { op: string; revision?: string }
interface StartRequest extends Operation {
  revision: string;
  peer: string;
  port: number;
  protocol: string;
  direction: string;
}

export interface CaptureLease { session: string; revision: string; packets: number }
type Channel = (session: string, request: string) => Promise<string>;
type Publisher = (directory: string, name: string, file: ArrayBuffer, lease: CaptureLease) => Promise<void>;

const STALE = '抓包状态已变化或操作未确认，请刷新当前会话。';
const OFFLINE = '无可用的本机 TUN 会话。不会自动连接 VPN，可改用下方隔离样例。';
const INVALID = '请输入一个明确的 IPv4 或 IPv6 单播地址和 1–65535 的端口。不要填写域名、网段或范围。';

function ipv4(address: string): boolean {
  const parts = address.split('.');
  return parts.length === 4 && parts.every((n: string): boolean => /^(0|[1-9][0-9]{0,2})$/.test(n) && Number(n) <= 255) &&
    address !== '0.0.0.0' && address !== '255.255.255.255' && (Number(parts[0]) < 224 || Number(parts[0]) > 239);
}

function numericPeer(address: string): boolean {
  if (!address || address.length > 45 || /[^0-9a-fA-F:.]/.test(address)) return false;
  if (!address.includes(':')) return ipv4(address);
  if (address.includes('.')) {
    const pos = address.lastIndexOf(':') + 1;
    if (!ipv4(address.slice(pos))) return false;
    address = address.slice(0, pos) + '1:1';
  }
  const halves = address.split('::');
  if (halves.length > 2 || /^ff[0-9a-f]{2}:/i.test(address) || !/[1-9a-f]/i.test(address)) return false;
  let count = 0;
  for (const half of halves) {
    if (!half) continue;
    const words = half.split(':');
    if (words.some((word: string): boolean => !/^[0-9a-f]{1,4}$/i.test(word))) return false;
    count += words.length;
  }
  return halves.length === 2 ? count < 8 : count === 8;
}

export function validCaptureFilter(peer: string, port: string, protocol: string, direction: string): boolean {
  return numericPeer(peer) && /^[1-9][0-9]{0,4}$/.test(port) && Number(port) <= 65535 &&
    (protocol === 'tcp' || protocol === 'udp') && (direction === 'out' || direction === 'in' || direction === 'both');
}

function state(text: string): CaptureReply {
  const result = JSON.parse(text) as CaptureReply;
  if (result.status === 'invalid') throw new Error(INVALID);
  if (result.status === 'unavailable') throw new Error(OFFLINE);
  if (typeof result.revision !== 'string' || !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(result.revision) ||
    result.pcap_hex !== undefined || !Number.isInteger(result.packets) || result.packets < 0 || result.packets > 256 ||
    (result.status !== 'idle' && result.status !== 'recording' && result.status !== 'stopped') ||
    (result.status === 'idle' && result.packets !== 0) || (result.status === 'recording' && result.packets === 256) ||
    (result.reason != null && (result.status !== 'stopped' || !['timeout', 'limit', 'user'].includes(result.reason)))) {
    throw new Error(STALE);
  }
  return result;
}

// Check again after the taskpool wait and after opening the picked folder.
export function verifyCaptureLease(text: string, lease: CaptureLease): void {
  const live = state(text);
  if (live.status !== 'stopped' || live.revision !== lease.revision || live.packets !== lease.packets || !live.packets) {
    throw new Error(STALE);
  }
}

// Validate every captured length, not just the global snap length. There must
// be no body, extension, fragment, TCP option or extra record in this export.
export function headerFile(text: string, count: number): ArrayBuffer {
  const reply = JSON.parse(text) as CaptureReply;
  const hex = reply.pcap_hex;
  if (reply.status !== 'exported' || !Number.isInteger(count) || count < 1 || count > 256 || reply.packets !== count ||
    typeof hex !== 'string' || hex.length % 2 || hex.length < 2 * (24 + count * 44) || hex.length > 2 * (24 + count * 76) ||
    /[^0-9a-f]/i.test(hex)) throw new Error(STALE);
  const file = new ArrayBuffer(hex.length / 2);
  const bytes = new Uint8Array(file);
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  const view = new DataView(file);
  try {
    if (view.getUint32(0, true) !== 0xa1b2c3d4 || view.getUint32(4, true) !== 0x00040002 ||
      view.getUint32(16, true) !== 60 || view.getUint32(20, true) !== 101) throw new Error(STALE);
    let cursor = 24;
    for (let i = 0; i < count; i++) {
      const length = view.getUint32(cursor + 8, true);
      const wire = view.getUint32(cursor + 12, true);
      cursor += 16;
      const v4 = bytes[cursor] === 0x45;
      const ip = v4 ? 20 : 40;
      const protocol = bytes[cursor + (v4 ? 9 : 6)];
      if (wire < length || (v4 ? (view.getUint16(cursor + 6) & 0xbfff) !== 0 || view.getUint16(cursor + 2) !== wire :
        bytes[cursor] >> 4 !== 6 || view.getUint16(cursor + 4) + 40 !== wire)) throw new Error(STALE);
      if (protocol === 17) {
        if (length !== ip + 8 || view.getUint16(cursor + ip + 4) !== wire - ip) throw new Error(STALE);
      } else {
        const tcp = (bytes[cursor + ip + 12] >> 4) * 4;
        if (protocol !== 6 || length !== ip + 20 || tcp < 20 || tcp > wire - ip) throw new Error(STALE);
      }
      cursor += length;
    }
    if (cursor !== bytes.length) throw new Error(STALE);
    return file;
  } catch {
    bytes.fill(0);
    throw new Error(STALE);
  }
}

export class TunCapture {
  private readonly call: Channel;
  private readonly display: (view: TunCaptureView) => void;
  private readonly now: () => number;
  private session: string = '';
  private epoch: number = 0;
  private snapshot?: CaptureReply;
  private cleanup: string = '';
  private review?: StartRequest;
  private reviewed: number = 0;
  private busy: boolean = false;

  constructor(call: Channel, display: (view: TunCaptureView) => void, now: () => number) {
    this.call = call;
    this.display = display;
    this.now = now;
  }

  private show(message: string = ''): void {
    const view = new TunCaptureView();
    view.phase = this.snapshot?.status ?? '';
    view.packets = this.snapshot?.packets ?? 0;
    view.reason = this.snapshot?.reason === 'timeout' ? '时间已到' : this.snapshot?.reason === 'limit' ? '已达包数上限' : '';
    view.busy = this.busy || !!this.review;
    view.message = message;
    this.display(view);
  }

  private async discard(session: string, revision: string): Promise<void> {
    const request: Operation = { op: 'clear', revision: revision };
    try {
      await this.call(session, JSON.stringify(request));
    } catch { /* A closed or replaced handle already revokes the old recording. */ }
  }

  // Detach before waiting. A late start must clear its own returned revision,
  // never issue a new status and accidentally clear the replacement recording.
  async attach(session: string): Promise<void> {
    const old = this.session;
    const previous = this.cleanup;
    this.cleanup = '';
    const epoch = ++this.epoch;
    this.session = session;
    this.review = undefined;
    this.snapshot = undefined;
    if (old === session) this.cleanup = previous;
    this.busy = !!session;
    this.show(session ? '正在读取当前抓包状态…' : OFFLINE);
    if (previous && old !== session) await this.discard(old, previous);
    if (epoch !== this.epoch || !session) return;
    this.busy = false;
    await this.refresh();
  }

  refresh(): Promise<void> {
    return this.command({ op: 'status' });
  }

  begin(peer: string, port: string, protocol: string, direction: string): number {
    if (this.busy || this.review || this.snapshot?.status !== 'idle') return 0;
    if (!validCaptureFilter(peer, port, protocol, direction)) {
      this.show(INVALID);
      return 0;
    }
    this.review = { op: 'start', peer: peer, port: Number(port), direction: direction, protocol: protocol,
      revision: this.snapshot.revision };
    this.reviewed = this.now();
    this.show();
    return ++this.epoch;
  }

  cancel(token: number): void {
    if (!this.review || token !== this.epoch) return;
    this.review = undefined;
    this.show('已取消。未开启抓包。');
  }

  async confirm(token: number, session: string): Promise<void> {
    const request = this.review;
    if (!request || token !== this.epoch) return;
    this.review = undefined;
    const age = this.now() - this.reviewed;
    if (age < 0 || age >= 30000 || session !== this.session || this.snapshot?.revision !== request.revision) {
      this.show('确认已过期，请刷新后重新核对。');
      return;
    }
    await this.command(request);
  }

  async stop(): Promise<void> {
    if (this.snapshot?.status === 'recording') await this.command({ op: 'stop', revision: this.snapshot.revision });
  }

  async clear(): Promise<void> {
    if (this.snapshot && this.snapshot.status !== 'idle') await this.command({ op: 'clear', revision: this.snapshot.revision });
  }

  private async command(request: Operation): Promise<void> {
    if (!this.session || this.busy || this.review) return;
    const epoch = ++this.epoch;
    const session = this.session;
    this.busy = true;
    this.show();
    try {
      const next = state(await this.call(session, JSON.stringify(request)));
      if (epoch !== this.epoch) {
        if (request.op === 'start' && next.status === 'recording') await this.discard(session, next.revision);
        return;
      }
      if ((request.op === 'start' && (next.status !== 'recording' || next.revision === request.revision)) ||
        (request.op === 'stop' && next.status !== 'stopped') ||
        (request.op === 'clear' && (next.status !== 'idle' || next.revision === request.revision))) throw new Error(STALE);
      const changed = request.op === 'status' && this.snapshot && next.revision !== this.snapshot.revision;
      this.snapshot = next;
      this.cleanup = next.status === 'idle' ? '' : next.revision;
      this.busy = false;
      this.show(changed ? '原记录已失效，已读取新状态。' : request.op === 'clear' ? '已清除包头。' : '');
    } catch (e) {
      if (epoch !== this.epoch) return;
      this.busy = false;
      this.snapshot = undefined;
      const reason = (e as Error).message;
      this.show(reason === INVALID ? INVALID : reason === OFFLINE ? OFFLINE : request.op === 'status' ?
        '无法确认当前 TUN 抓包状态。请刷新；若仍不可用，可改用下方隔离样例。' : STALE);
    }
  }

  async save(choose: () => Promise<string>, current: () => string, publish: Publisher): Promise<void> {
    const recording = this.snapshot;
    if (this.busy || !recording || recording.status !== 'stopped' || !recording.packets) return;
    this.busy = true;
    const epoch = ++this.epoch;
    this.show('请选择本机私有文件夹。文件含 IP 和端口，不会覆盖或分享。');
    let message = '已取消导出。';
    let file: ArrayBuffer | undefined;
    try {
      const directory = await choose();
      if (epoch !== this.epoch) return;
      if (directory) {
        if (!directory.startsWith('file://') || current() !== this.session) throw new Error(STALE);
        const request: Operation = { op: 'export', revision: recording.revision };
        const reply = await this.call(this.session, JSON.stringify(request));
        if (epoch !== this.epoch || current() !== this.session) throw new Error(STALE);
        file = headerFile(reply, recording.packets);
        const name = `ClashNext-TUN-${Date.now()}.pcap`;
        const lease: CaptureLease = { session: this.session, revision: recording.revision, packets: recording.packets };
        await publish(directory, name, file, lease);
        message = '已另存为 ' + name;
      }
    } catch {
      message = '导出未确认。请刷新当前会话并选择可写的本地文件夹。';
    } finally {
      if (file && file.byteLength) new Uint8Array(file).fill(0);
    }
    if (epoch !== this.epoch) return;
    this.busy = false;
    this.show(message);
  }
}
