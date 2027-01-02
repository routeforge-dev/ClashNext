// A picker grants access, never permission to write. Keep URIs and review tokens
// out of reactive state. Re-read the selected document for both native calls.
const MAX_OUTPUT = 8 * 1024 * 1024;
const REVIEW_MS = 120000;
const STALE = '预览已失效，请重新选择文件并预览。';

interface ProfileRequest {
  from: string;
  to: string;
  profile: string;
}

interface RuleEncoding { format: string }
interface RuleTemplate { artifact: RuleEncoding }

export interface DocumentReply {
  status: string;
  category?: string;
  revision: string;
  nodes: number;
  rules: number;
  groups?: number;
  kind?: string;
  jsonRules?: boolean;
  bytes: number;
  document?: string;
}

export function documentRequest(text: string, artifact: boolean, from: string, to: string): string {
  if (artifact) return text;
  const request: ProfileRequest = { from: from, to: to, profile: text };
  return JSON.stringify(request);
}

export function documentReply(raw: string, template: string): DocumentReply {
  const reply = JSON.parse(raw) as DocumentReply;
  if (reply.kind === 'rule-set') {
    // The native reply identifies the kind, but the reviewed template determines the file extension.
    reply.jsonRules = (JSON.parse(template) as RuleTemplate).artifact.format === 'json';
  }
  return reply;
}

export class DocumentView {
  from: string = 'clash';
  to: string = 'singbox';
  busy: boolean = false;
  summary: string = '';
  ready: boolean = false;
  message: string = '';
}

type Pick = () => Promise<string>;
type ReadDocument = (uri: string, artifact: boolean, from: string, to: string, expected: string) => Promise<DocumentReply>;
type WriteDocument = (folder: string, name: string, document: string, size: number, expires: number) => Promise<void>;

function loss(category?: string): string {
  switch (category) {
    case 'providers': return '外部节点或规则提供方';
    case 'source_options': return 'Surge 来源选项';
    case 'encoding': return '目标格式不支持的内容';
    case 'size': return '输出超过 8 MiB';
    case 'readback': return '目标格式无法回读';
    case 'nodes': return '节点';
    case 'groups': return '策略组';
    case 'rules': return '路由规则';
    case 'dns': return 'DNS 设置';
    case 'takeover': return '接管或嗅探设置';
    case 'settings': return '其他配置项';
    default: return '无法核对的配置项';
  }
}

function failure(reply: DocumentReply, artifact: boolean): string {
  if (reply.status === 'conflict') return STALE;
  if (!artifact && reply.status === 'unsupported') return '无法无损转换 / ' + loss(reply.category) + '。未写入文件。';
  return artifact ? '模板无效，请检查 JSON 版本、产物类型和规则。' : '请检查来源格式及完整配置，未写入文件。';
}

function count(value?: number): boolean {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function summary(reply: DocumentReply, artifact: boolean): string {
  if (reply.status !== 'preview' || reply.document !== undefined || typeof reply.revision !== 'string' ||
    !/^[a-f0-9]{64}$/.test(reply.revision) || !count(reply.nodes) || !count(reply.rules) ||
    !count(reply.bytes) || !reply.bytes || reply.bytes > MAX_OUTPUT) return '';
  const size = `规则 ${reply.rules} / ${reply.bytes} 字节`;
  if (!artifact) {
    if (reply.kind !== undefined || !count(reply.groups)) return '';
    return `节点 ${reply.nodes} / 策略组 ${reply.groups} / ${size}`;
  }
  if (reply.groups !== undefined) return '';
  switch (reply.kind) {
    case 'rule-set': return `规则集（${reply.jsonRules ? 'JSON' : '文本'}） / ${size}`;
    case 'module': return '模块 / ' + size;
    case 'subscription': return `Clash 订阅 / 节点 ${reply.nodes} / ${size}`;
    default: return '';
  }
}

function suffix(reply: DocumentReply, to: string): string {
  switch (reply.kind) {
    case 'rule-set': return reply.jsonRules ? '.json' : '.txt';
    case 'module': return '.sgmodule';
    case 'subscription': return '.yaml';
    default: return to === 'singbox' ? '.json' : '.yaml';
  }
}

export class ReviewedDocuments {
  private readonly artifact: boolean;
  private readonly clock: () => number;
  private readonly display: (view: DocumentView) => void;
  private epoch: number = 0;
  private from: string = 'clash';
  private to: string = 'singbox';
  private source: string = '';
  private folder: string = '';
  private review?: DocumentReply;
  private expires: number = 0;
  private timeout: number = -1;
  private busy: boolean = false;
  private picking: boolean = false;

  constructor(artifact: boolean, clock: () => number, display: (view: DocumentView) => void) {
    this.artifact = artifact;
    this.clock = clock;
    this.display = display;
  }

  private show(message: string): void {
    const view = new DocumentView();
    view.from = this.from;
    view.to = this.to;
    view.busy = this.busy;
    view.summary = this.review ? summary(this.review, this.artifact) : '';
    view.ready = !!this.folder && !!this.review && !this.busy;
    view.message = message;
    this.display(view);
  }

  cancel(message: string = ''): void {
    this.epoch++;
    clearTimeout(this.timeout);
    this.timeout = -1;
    this.picking = false;
    this.busy = false;
    this.source = '';
    this.folder = '';
    this.review = undefined;
    this.show(message);
  }

  inPicker(): boolean {
    return this.picking;
  }

  format(source: boolean, code: string): void {
    if (this.artifact) return;
    if (source) this.from = code;
    else this.to = code;
    this.cancel();
  }

  private expired(): boolean {
    const remaining = this.expires - this.clock();
    if (remaining > 0 && remaining <= REVIEW_MS) return false;
    this.cancel(STALE);
    return true;
  }

  async preview(choose: Pick, read: ReadDocument): Promise<void> {
    if (this.busy) return;
    this.cancel();
    const epoch = this.epoch;
    this.busy = true;
    this.picking = true;
    this.show('请选择一份本地文件。');
    try {
      const uri = await choose();
      if (epoch !== this.epoch) return;
      this.picking = false;
      if (!uri) return this.cancel('已取消选择。');
      if (!uri.startsWith('file://')) throw new Error('invalid selection');
      this.show('正在本机校验…');
      const reply = await read(uri, this.artifact, this.from, this.to, '');
      if (epoch !== this.epoch) return;
      if (!summary(reply, this.artifact)) return this.cancel(failure(reply, this.artifact));
      this.source = uri;
      this.review = reply;
      this.expires = this.clock() + REVIEW_MS;
      this.timeout = setTimeout(() => {
        if (epoch === this.epoch && this.review) this.cancel(STALE);
      }, REVIEW_MS);
      this.busy = false;
      this.show('');
    } catch {
      if (epoch === this.epoch) this.cancel('无法预览。请检查本地文件权限、UTF-8 编码和大小。');
    }
  }

  async destination(choose: Pick): Promise<void> {
    if (this.busy || !this.review || this.expired()) return;
    const epoch = this.epoch;
    this.busy = true;
    this.picking = true;
    this.show('请选择私密的本地文件夹。');
    try {
      const folder = await choose();
      if (epoch !== this.epoch || this.expired()) return;
      this.picking = false;
      if (!folder) return this.cancel('已取消导出，请重新预览。');
      if (!folder.startsWith('file://')) throw new Error('invalid selection');
      this.folder = folder;
      this.busy = false;
      this.show('已选择文件夹，尚未写入。');
    } catch {
      if (epoch === this.epoch) this.cancel('未获本地文件夹授权，请重新预览。');
    }
  }

  async confirm(read: ReadDocument, write: WriteDocument): Promise<void> {
    const expected = this.review;
    if (this.busy || !expected || !this.folder || this.expired()) return;
    const epoch = this.epoch;
    clearTimeout(this.timeout);
    this.timeout = -1;
    this.review = undefined;
    this.busy = true;
    this.show('正在重新核对原文件…');
    try {
      const reply = await read(this.source, this.artifact, this.from, this.to, expected.revision);
      if (epoch !== this.epoch || this.expired()) return;
      if (reply.status !== 'rendered' || reply.revision !== expected.revision || reply.bytes !== expected.bytes ||
        reply.kind !== expected.kind || reply.jsonRules !== expected.jsonRules || reply.nodes !== expected.nodes ||
        reply.groups !== expected.groups || reply.rules !== expected.rules || typeof reply.document !== 'string' ||
        !reply.document) return this.cancel(failure(reply, this.artifact));
      const name = `ClashNext-${expected.kind ?? 'profile'}-${Date.now()}` + suffix(expected, this.to);
      this.show('正在新建文件…');
      await write(this.folder, name, reply.document, reply.bytes, this.expires);
      if (epoch === this.epoch) this.cancel('已新建文件，未应用到当前配置。');
    } catch {
      if (epoch === this.epoch) this.cancel('导出未确认。请重新预览并选择可写的本地文件夹，不会覆盖同名文件。');
    }
  }
}
