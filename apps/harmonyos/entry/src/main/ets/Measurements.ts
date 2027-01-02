// One foreground panel, one current VPN. Revisions and reviewed inputs stay out
// of persistent state, the VPN heartbeat, and the serializable display model.
type Channel = (session: string, request: string, expires: number) => Promise<string>;
interface Request {
  op: string;
  offset?: number;
  revision?: string;
  url?: string;
  target?: string;
  all?: boolean;
  exit_url?: string;
  timeout_ms?: number;
}
interface Sample {
  index: number;
  result: string;
  delay_ms: number | null;
  handshake_ms: number | null;
  exit_observed: boolean;
}
export interface MeasurementRow extends Sample {
  name: string;
  exit_ip: string | null;
}
interface Summary {
  phase: string;
  total: number;
  completed: number;
  exit_requested: boolean;
}
interface Page extends Summary {
  status: string;
  revision: string;
  results: MeasurementRow[];
}
interface Report extends Summary {
  schema_version: number;
  kind: string;
  samples: Sample[];
}
interface ReportReply { status: string; report: Report }

export const MEASUREMENT_PAGE = 8;
const STALE = '未确认操作。请刷新当前连接的测试状态；如需立即中止且无法停止，请断开 VPN。';
const INVALID = '请核对节点和 HTTP(S) 地址。地址限 1024 字节，不能含账号、空白或片段，超时为 50–30000 毫秒。';
const EXPIRED = '确认已失效，请重新核对。';
const NO_NODES = '当前没有代理节点，请选择直连。';
const OVER_LIMIT = '批量限 256 个代理节点，名称限 256 字节。请选择单个节点。';
const OFFLINE = '需连接 VPN 并取得当前控制权限。可在下方离线模拟路由或进行本地 DNS 自测。';

export class MeasurementView {
  phase: string = '';
  total: number = 0;
  completed: number = 0;
  offset: number = 0;
  rows: MeasurementRow[] = [];
  exitRequested: boolean = false;
  busy: boolean = false;
  message: string = '';
  report: string = '';
}

export function measurementLabel(result: string): string {
  switch (result) {
    case 'ok': return '成功';
    case 'timeout': return '超时';
    case 'tls': return 'TLS 握手失败';
    case 'rejected': return '连接被拒绝';
    case 'connect': return '连接失败';
    case 'invalid': return '目标无效';
    case 'http': return 'HTTP 响应异常';
    default: return '';
  }
}

function duration(value: number | null): boolean {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function validSample(row: Sample, index: number, exit: boolean): boolean {
  return row.index === index && !!measurementLabel(row.result) && typeof row.exit_observed === 'boolean' &&
    (!row.exit_observed || exit) && (row.result === 'ok' ? duration(row.handshake_ms) && duration(row.delay_ms) :
      row.handshake_ms === null && row.delay_ms === null && !row.exit_observed);
}

function pageFrom(text: string, offset: number): Page {
  const page = JSON.parse(text) as Page;
  if (page.status === 'invalid') throw new Error(INVALID);
  if (page.status === 'empty') throw new Error(NO_NODES);
  if (page.status === 'limit') throw new Error(OVER_LIMIT);
  if (page.status !== 'ok' || typeof page.revision !== 'string' ||
    !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(page.revision) ||
    !Number.isInteger(page.total) || page.total < 0 || page.total > 256 ||
    !Number.isInteger(page.completed) || page.completed < offset || page.completed > page.total ||
    typeof page.exit_requested !== 'boolean' || !Array.isArray(page.results) ||
    page.results.length !== Math.min(MEASUREMENT_PAGE, page.completed - offset) ||
    (page.total === 0 ? page.phase !== 'idle' || page.exit_requested : page.completed === page.total ?
      page.phase !== 'complete' : page.phase !== 'running' && page.phase !== 'cancelled')) throw new Error(STALE);
  for (let i = 0; i < page.results.length; i++) {
    const row = page.results[i];
    if (!validSample(row, offset + i, page.exit_requested) || typeof row.name !== 'string' || !row.name ||
      (row.exit_observed ? typeof row.exit_ip !== 'string' || !/^[0-9a-f:.]{2,45}$/i.test(row.exit_ip) :
        row.exit_ip !== null)) throw new Error(STALE);
  }
  return page;
}

// Rebuild both levels. In particular, never stringify the engine's report
// object, even when it has the expected schema version and result count.
function redacted(text: string, page: Page): string {
  const reply = JSON.parse(text) as ReportReply;
  const value = reply.report;
  if (reply.status !== 'ok' || value.schema_version !== 1 || value.kind !== 'latency' ||
    (value.phase !== 'complete' && value.phase !== 'cancelled') || value.phase !== page.phase ||
    value.total !== page.total || value.completed !== page.completed || value.exit_requested !== page.exit_requested ||
    !Array.isArray(value.samples) || !value.completed || value.samples.length !== value.completed) throw new Error(STALE);
  const samples: Sample[] = [];
  for (let i = 0; i < value.samples.length; i++) {
    const row = value.samples[i];
    if (!validSample(row, i, value.exit_requested)) throw new Error(STALE);
    samples.push({ index: i, result: row.result, delay_ms: row.delay_ms,
      handshake_ms: row.handshake_ms, exit_observed: row.exit_observed });
  }
  const safe: Report = { schema_version: 1, kind: 'latency', phase: value.phase, total: value.total,
    completed: value.completed, exit_requested: value.exit_requested, samples: samples };
  return JSON.stringify(safe);
}

function address(value: string): boolean {
  return value.length <= 1024 && /^https?:\/\/[^/?#@]+/i.test(value) &&
    !/[\s\x00-\x1f\x7f-\x9f#\\]/.test(value) && !/^https?:\/\/[^/?]*@/i.test(value);
}

export class Measurements {
  private call: Channel;
  private display: (view: MeasurementView) => void;
  private current: (refresh: boolean) => string;
  private now: () => number;
  private session: string = '';
  private page?: Page;
  private runningRevision: string = '';
  private offset: number = 0;
  private busy: boolean = false;
  private epoch: number = 0;
  private pending?: Request;
  private reviewed: number = 0;
  private preview: string = '';
  private previewAt: number = 0;

  constructor(call: Channel, display: (view: MeasurementView) => void, current: (refresh: boolean) => string, now: () => number) {
    this.call = call;
    this.display = display;
    this.current = current;
    this.now = now;
  }

  private show(message: string = ''): void {
    const view = new MeasurementView();
    if (this.page) {
      view.phase = this.page.phase;
      view.total = this.page.total;
      view.completed = this.page.completed;
      view.exitRequested = this.page.exit_requested;
      view.rows = this.page.results;
      view.offset = this.offset;
    }
    view.report = this.preview;
    view.busy = this.busy || !!this.pending;
    view.message = message;
    this.display(view);
  }

  private async abandon(session: string, revision: string): Promise<void> {
    const request: Request = { op: 'cancel', revision: revision };
    try {
      await this.call(session, JSON.stringify(request), this.now() + 3000);
    } catch { /* A replaced or stopped VPN cannot be controlled with the old session. */ }
  }

  async attach(session: string): Promise<void> {
    const old = this.session;
    const previous = this.runningRevision;
    if (old !== session) this.runningRevision = '';
    const epoch = ++this.epoch;
    this.session = session;
    this.page = undefined;
    this.pending = undefined;
    this.preview = '';
    this.busy = false;
    this.show(session ? '正在读取本次测试…' : OFFLINE);
    if (old !== session && previous) await this.abandon(old, previous);
    if (session && epoch === this.epoch) await this.refresh(0);
  }

  private live(refresh: boolean = false): boolean {
    if (this.session && this.current(refresh) === this.session) return true;
    this.attach('');
    return false;
  }

  private validTime(start: number): boolean {
    const elapsed = this.now() - start;
    return elapsed >= 0 && elapsed < 30000;
  }

  review(target: string, all: boolean, url: string, exit: string, timeout: string): number {
    if (this.busy || this.pending || !this.page || this.page.phase === 'running' || !this.live()) return 0;
    if (!address(url) || (exit && !address(exit)) || (!all && !target) ||
      !/^\d{2,5}$/.test(timeout) || Number(timeout) < 50 || Number(timeout) > 30000) {
      this.show(INVALID);
      return 0;
    }
    const request: Request = { op: 'begin', revision: this.page.revision, url: url, timeout_ms: Number(timeout) };
    if (all) request.all = true;
    else request.target = target;
    if (exit) request.exit_url = exit;
    this.preview = '';
    return this.reserve(request);
  }

  private reserve(request: Request): number {
    this.pending = request;
    this.reviewed = this.now();
    this.show();
    return ++this.epoch;
  }

  dismiss(token: number): void {
    if (!this.pending || token !== this.epoch) return;
    this.pending = undefined;
    this.show('已取消本次确认。');
  }

  private take(token: number, op: string): Request | undefined {
    const request = this.pending;
    if (!request || token !== this.epoch || request.op !== op) return undefined;
    this.pending = undefined;
    if (!this.live(true)) return undefined;
    if (!this.validTime(this.reviewed) || request.revision !== this.page?.revision) {
      this.preview = '';
      this.show(EXPIRED);
      return undefined;
    }
    return request;
  }

  async confirm(token: number): Promise<void> {
    const request = this.take(token, 'begin');
    if (request) await this.command(request, this.reviewed + 30000);
  }

  async refresh(offset: number = this.offset): Promise<void> {
    if (offset < 0 || (offset !== 0 && offset >= (this.page?.completed ?? 0)) || offset % MEASUREMENT_PAGE !== 0) return;
    await this.command({ op: 'status', offset: offset });
  }

  async stop(): Promise<void> {
    if (this.page?.phase === 'running') await this.command({ op: 'cancel', revision: this.page.revision });
  }

  async clear(): Promise<void> {
    if (this.page && this.page.phase !== 'idle') await this.command({ op: 'clear', revision: this.page.revision });
  }

  private async command(request: Request, expires: number = this.now() + 3000): Promise<void> {
    if (this.busy || this.pending || !this.live()) return;
    const epoch = ++this.epoch;
    const session = this.session;
    const offset = request.offset ?? 0;
    this.busy = true;
    this.preview = '';
    this.show();
    try {
      const next = pageFrom(await this.call(session, JSON.stringify(request), expires), offset);
      if (epoch !== this.epoch || !this.live()) {
        // A begin reply can arrive after blur. Cancel only that returned revision.
        if (request.op === 'begin' && next.phase === 'running') await this.abandon(session, next.revision);
        return;
      }
      if (next.revision === request.revision || (request.op === 'begin' && (next.phase !== 'running' ||
        next.exit_requested !== !!request.exit_url || (!request.all && next.total !== 1))) ||
        (request.op === 'cancel' && next.phase !== 'cancelled') || (request.op === 'clear' && next.phase !== 'idle')) {
        throw new Error(STALE);
      }
      const replaced = request.op === 'status' && this.page && this.page.revision !== next.revision;
      this.page = next;
      this.runningRevision = next.phase === 'running' ? next.revision : '';
      this.offset = offset;
      this.busy = false;
      this.show(replaced ? '上次结果已失效，已读取当前测试。' : request.op === 'clear' ? '已清空结果。' : '');
    } catch (e) {
      if (epoch !== this.epoch) return;
      this.busy = false;
      const message = (e as Error).message;
      if (request.op === 'begin' && (message === INVALID || message === NO_NODES || message === OVER_LIMIT)) {
        this.show(message);
        return;
      }
      this.offset = 0;
      this.page = undefined;
      this.show(STALE);
    }
  }

  expirePreview(): void {
    if (this.preview && !this.busy && !this.validTime(this.previewAt)) {
      this.pending = undefined;
      this.preview = '';
      this.show(EXPIRED);
    }
  }

  reviewCopy(): number {
    this.expirePreview();
    if (this.busy || this.pending || !this.page || !this.preview || !this.live()) return 0;
    return this.reserve({ op: 'report', revision: this.page.revision });
  }

  async copy(token: number, publish: (safe: string) => Promise<void>): Promise<void> {
    if (this.take(token, 'report')) await this.report(publish);
  }

  async previewReport(): Promise<void> {
    await this.report();
  }

  private async report(publish?: (safe: string) => Promise<void>): Promise<void> {
    const page = this.page;
    if (this.busy || this.pending || !page || !page.completed || page.phase === 'running' || !this.live()) return;
    const epoch = ++this.epoch;
    const request: Request = { op: 'report', revision: page.revision };
    const expires = publish ? this.previewAt + 30000 : this.now() + 3000;
    this.busy = true;
    this.show();
    try {
      if (publish && !this.validTime(this.previewAt)) throw new Error(EXPIRED);
      const safe = redacted(await this.call(this.session, JSON.stringify(request), expires), page);
      if (epoch !== this.epoch || !this.live(true)) return;
      if (publish) {
        if (safe !== this.preview || !this.validTime(this.previewAt)) throw new Error(EXPIRED);
        await publish(safe);
        if (epoch !== this.epoch || !this.live()) return;
        this.preview = '';
      } else {
        this.previewAt = this.now();
        this.preview = safe;
      }
      this.busy = false;
      this.show(publish ? '已复制脱敏报告。' : '仅含进度、结果、耗时与出口观测标记，不含地址、名称或 IP。');
    } catch {
      if (epoch !== this.epoch) return;
      this.preview = '';
      this.busy = false;
      this.show('报告已失效或操作失败，请刷新后重新预览。');
    }
  }
}
