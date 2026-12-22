// The VPN heartbeat carries only the switch. Rows travel in a single-use, session-bound reply.
export const REQUEST_REPLY = '/vpn-request-reply.json';
export const START_CAPTURE = 'request-start';
export const STOP_CAPTURE = 'request-stop';
export const READ_CAPTURE = 'request-read';
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE'];
const RULE_KINDS = ['DOMAIN', 'DOMAIN-WILDCARD', 'DOMAIN-SET', 'SRC-IP', 'IN-PORT', 'AND', 'OR', 'NOT',
  'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'DOMAIN-REGEX', 'GEOSITE', 'IP-CIDR', 'IP-CIDR6', 'GEOIP', 'IP-ASN',
  'PROCESS-NAME', 'PROCESS-PATH', 'DST-PORT', 'SRC-PORT', 'NETWORK', 'PROTOCOL', 'URL-REGEX', 'USER-AGENT',
  'RULE-SET', 'TAILSCALE-MAGIC', 'SUBNET', 'MATCH'];

export interface RequestSample {
  seq: number;
  unix_ms: number;
  connection_id: number;
  protocol: string;
  method?: string | null;
  status?: number | null;
  failure?: string | null;
  upload: number;
  download: number;
  rule: string;
  chains: string[];
}

export interface CaptureCapabilities { requests: boolean }
export interface CaptureSnapshot {
  schema_version: number;
  capabilities?: CaptureCapabilities;
  requests?: RequestSample[];
}

export interface RequestReply {
  session: string;
  id: string;
  sampled: number;
  rows: RequestSample[];
}

export function captureState(s: CaptureSnapshot): boolean | undefined {
  if (s.schema_version !== 3 || typeof s.capabilities?.requests !== 'boolean') return undefined;
  return s.capabilities.requests;
}

function ruleLabel(rule: string): string {
  if (rule === 'DIRECT' || rule === 'GLOBAL') return rule;
  if (typeof rule !== 'string') return '';
  const match = /^([A-Z0-9-]+)\[([0-9]{1,10})\]$/.exec(rule);
  return match && RULE_KINDS.includes(match[1]) ? rule : '';
}

function counter(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0;
}

// Pick fields explicitly on both sides of the sandbox mailbox. Never forward raw request objects.
function summaries(samples?: RequestSample[]): RequestSample[] {
  const rows: RequestSample[] = [];
  if (!Array.isArray(samples)) return rows;
  for (let i = Math.max(0, samples.length - 64); i < samples.length; i++) {
    const r = samples[i];
    if (!r || !counter(r.seq) || !counter(r.connection_id) || !counter(r.unix_ms) || r.unix_ms > 8640000000000000 ||
      !counter(r.upload) || !counter(r.download) || (r.protocol !== 'http' && r.protocol !== 'https')) continue;
    const status = r.status;
    const validChain = Array.isArray(r.chains) && r.chains.length <= 64 && r.chains.every((hop: string): boolean =>
      typeof hop === 'string' && /^(DIRECT|REJECT|(NODE|GROUP)-[0-9a-f]{8})$/.test(hop));
    const row: RequestSample = { seq: r.seq, unix_ms: r.unix_ms, connection_id: r.connection_id, protocol: r.protocol,
      method: typeof r.method === 'string' && METHODS.includes(r.method) ? r.method : null,
      status: typeof status === 'number' && Number.isInteger(status) && status >= 100 && status <= 999 ? status : null,
      upload: r.upload, download: r.download, rule: ruleLabel(r.rule), chains: validChain ? r.chains : [] };
    if ((status === undefined || status === null) && transportReason(r.failure)) row.failure = r.failure;
    rows.push(row);
  }
  return rows;
}

export function requestReply(snapshot: CaptureSnapshot, session: string, id: string, sampled: number): RequestReply | null {
  if (!session || !id || captureState(snapshot) !== true) return null;
  return { session: session, id: id, sampled: sampled, rows: summaries(snapshot.requests) };
}

export function requestStatus(row: RequestSample): string {
  const status = row.status;
  if (status === null || status === undefined) return '未观测';
  return (status >= 400 ? 'HTTP 错误 ' : '已观测 ') + status;
}

function transportReason(failure?: string | null): string {
  switch (failure) {
    case 'upstream_reset': return '上游连接重置';
    case 'upstream_timeout': return '上游连接超时';
    case 'upstream_io': return '上游传输错误';
    default: return '';
  }
}

function requestReason(row: RequestSample): string {
  const status = row.status;
  if (status === null || status === undefined) return transportReason(row.failure);
  switch (status) {
    case 400: return '请求无效';
    case 401: return '需要认证';
    case 403: return '拒绝访问';
    case 404: return '未找到';
    case 429: return '请求过多';
    case 500: return '服务端错误';
    case 502: return '网关错误';
    case 503: return '服务暂不可用';
    case 504: return '网关超时';
    default: return status >= 400 && status < 500 ? '客户端请求错误' :
      status >= 500 && status < 600 ? '服务端错误' : '';
  }
}

export function requestDetail(row: RequestSample): string {
  const reason = requestReason(row);
  return `连接 #${row.connection_id} / ${requestStatus(row)}${reason ? ' ' + reason : ''}\n连接上传 ${row.upload} B / 下载 ${row.download} B\n` +
    `规则 / ${row.rule || '未观测'}\n策略链（叶子在前） / ${row.chains.join(' ← ') || '未观测'}`;
}

export interface CaptureReview { session: string }

// Kept only by the request page. A dialog, a control acknowledgement and a row reply each have a distinct lifetime.
export class RequestInspector {
  private session: string = '';
  private review: CaptureReview | null = null;
  private readId: string = '';
  private readAt: number = 0;
  enabled: boolean | undefined = undefined;
  authorized: boolean = false;
  pending: string = '';
  message: string = '';
  protocol: string = '';
  outcome: string = '';
  selected: number = -1;
  rows: RequestSample[] = [];

  // A restarted page cannot inherit an authorization, even if the VPN extension survived it.
  observe(session: string, enabled?: boolean): boolean {
    if (this.session !== session) {
      this.pending = '';
      this.session = session;
    } else if (this.enabled === enabled) {
      return false;
    }
    this.clear();
    this.enabled = enabled;
    this.authorized = false;
    return enabled === true && this.pending !== START_CAPTURE;
  }

  clear(): void {
    this.review = null;
    this.readId = '';
    this.message = '';
    this.protocol = '';
    this.outcome = '';
    this.selected = -1;
    this.rows = [];
  }

  beginReview(): CaptureReview | null {
    if (!this.session || this.enabled !== false || this.pending) return null;
    this.review = { session: this.session };
    return this.review;
  }

  cancel(review: CaptureReview): void {
    if (this.review === review) this.review = null;
  }

  confirm(review: CaptureReview): boolean {
    if (this.review !== review || review.session !== this.session) return false;
    this.review = null;
    return this.enabled === false && !this.pending;
  }

  submitted(op: string): void {
    this.clear();
    this.authorized = false;
    this.pending = op;
  }

  completed(accepted: boolean): void {
    if (!this.pending) return;
    this.authorized = accepted && this.pending === START_CAPTURE && this.enabled === true;
    if (!accepted || this.enabled !== (this.pending === START_CAPTURE)) {
      this.message = '未确认切换成功，请核对当前状态后重试。';
    }
    this.pending = '';
  }

  needsRead(now: number, maxAge: number): boolean {
    return this.authorized && this.enabled === true && !this.pending &&
      (!this.readId || now - this.readAt > maxAge || now < this.readAt);
  }

  reading(id: string, issued: number): void {
    if (this.readId) {
      this.rows = [];
      this.selected = -1;
      this.message = '摘要已过期，正在重新读取。';
    }
    this.readId = id;
    this.readAt = issued;
  }

  receive(reply: RequestReply): void {
    if (!this.authorized || !this.enabled || this.pending || !this.readId ||
      reply.id !== this.readId || reply.session !== this.session) return;
    this.readId = '';
    this.message = '';
    this.rows = summaries(reply.rows).reverse();
    if (!this.rows.some((row: RequestSample): boolean => row.seq === this.selected)) this.selected = -1;
  }

  visible(): RequestSample[] {
    if (!this.protocol && !this.outcome) return this.rows;
    return this.rows.filter((row: RequestSample): boolean => {
      if (this.protocol && row.protocol !== this.protocol) return false;
      if (this.outcome === 'error') return (row.status ?? 0) >= 400;
      if (this.outcome === 'unknown') return row.status === null || row.status === undefined;
      return true;
    });
  }
}
