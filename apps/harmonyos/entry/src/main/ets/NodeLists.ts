// Only sizes and the reviewed counts belong in the UI. Source text, the exact
// serialized request and the revision live for one visit to the converter.
const LIMIT = 8 * 1024 * 1024;
const STALE = '预览已失效，请重新预览。';

export class NodeOptions {
  from: string = 'uri-list';
  to: string = 'clash';
  filter: string = '';
  exclude: string = '';
  sort: boolean = false;
  deduplicate: boolean = false;
  name: string = 'ClashNext-nodes';
}

export interface NodeInput {
  text: string;
  bytes: number;
}

interface NodeRequest {
  from: string;
  to: string;
  inputs: string[];
  filter?: string;
  exclude?: string;
  sort: boolean;
  deduplicate: boolean;
}

export interface NodeReply {
  status: string;
  revision: string;
  sources: number;
  nodes: number;
  filtered: number;
  duplicates: number;
  bytes: number;
  document?: string;
  reason?: string;
  input?: number;
  line?: number;
  node?: number;
}

interface NodeReview {
  request: string;
  options: string;
  report: NodeReply;
}

type Convert = (request: string, expected: string) => Promise<NodeReply>;
type Publish = (folder: string, name: string, document: string, bytes: number) => Promise<void>;

function count(value: number, minimum: number = 0): boolean {
  return Number.isSafeInteger(value) && value >= minimum;
}

function failure(reply: NodeReply): string {
  if (reply.status === 'conflict') return STALE;
  let where = '';
  if (reply.input !== undefined && count(reply.input, 1)) where += `列表 ${reply.input} / `;
  if (reply.line !== undefined && count(reply.line, 1)) where += `第 ${reply.line} 行 / `;
  if (reply.node !== undefined && count(reply.node, 1)) where += `节点 ${reply.node} / `;
  switch (reply.reason) {
    case 'filter': return '包含或排除的正则表达式无效。';
    case 'size': return '节点列表或转换结果超过大小限制。';
    case 'link': return where + '链接格式错误或不支持。';
    case 'input': return where + '请检查节点列表和来源格式，不支持完整配置。';
    case 'duplicate': return where + '存在同名节点。仅内容相同的节点可去重。';
    case 'empty': return '没有选中节点，请检查筛选条件。';
    case 'unsupported': return where + '目标格式不支持此节点。';
    case 'lossy_conversion': return '转换会改变节点或依赖关系，已停止导出。';
    case 'request': return '请检查格式，转换请求不能超过 16 MiB。';
    default: return '未能确认转换结果，请重新预览。';
  }
}

export class NodeLists {
  private sources: NodeInput[] = [];
  private epoch: number = 0;
  private review?: NodeReview;

  cancel(): void {
    this.epoch++;
    this.review = undefined;
  }

  clear(): void {
    this.cancel();
    this.sources = [];
  }

  sizes(): number[] {
    return this.sources.map((source: NodeInput): number => source.bytes);
  }

  remaining(): number {
    return LIMIT - this.sources.reduce((total: number, source: NodeInput): number => total + source.bytes, 0);
  }

  add(source: NodeInput): void {
    this.cancel();
    if (!count(source.bytes, 1) || source.bytes > this.remaining()) throw new Error('size');
    this.sources.push(source);
  }

  remove(index: number): void {
    this.cancel();
    this.sources.splice(index, 1);
  }

  moveUp(index: number): void {
    this.cancel();
    if (index <= 0 || index >= this.sources.length) return;
    const item = this.sources[index];
    this.sources[index] = this.sources[index - 1];
    this.sources[index - 1] = item;
  }

  summary(): string {
    const report = this.review?.report;
    if (!report) return '';
    return `来源 ${report.sources} / 节点 ${report.nodes} / 已过滤 ${report.filtered} / 已去重 ${report.duplicates} / ${report.bytes} 字节`;
  }

  async preview(options: NodeOptions, convert: Convert): Promise<string> {
    this.cancel();
    const epoch = this.epoch;
    if (!this.sources.length) return '请先添加本地节点列表。';
    if (options.from === 'uri-list' && this.sources.some((item: NodeInput): boolean => item.bytes > LIMIT / 2)) {
      return '每份 URI 列表不能超过 4 MiB。';
    }
    if (!options.name.trim() || options.name.startsWith('.') || /[\\/:*?"<>|\x00-\x1f]/.test(options.name)) {
      return '请填写有效的新文件名，不含路径和扩展名。';
    }
    const fields: NodeRequest = { from: options.from, to: options.to,
      inputs: this.sources.map((source: NodeInput): string => source.text), sort: options.sort, deduplicate: options.deduplicate };
    if (options.filter) fields.filter = options.filter;
    if (options.exclude) fields.exclude = options.exclude;
    const snapshot = JSON.stringify(options);
    const request = JSON.stringify(fields);
    try {
      const report = await convert(request, '');
      if (this.epoch !== epoch || snapshot !== JSON.stringify(options)) return STALE;
      if (report.status !== 'preview' || report.document !== undefined || typeof report.revision !== 'string' ||
        !/^[0-9a-f]{64}$/.test(report.revision) || report.sources !== this.sources.length ||
        !count(report.nodes, 1) || !count(report.filtered) || !count(report.duplicates) ||
        !count(report.bytes, 1) || report.bytes > LIMIT) return failure(report);
      this.review = { request: request, options: snapshot, report: report };
      return '';
    } catch {
      return '转换失败，请检查节点列表和格式，转换请求不能超过 16 MiB。';
    }
  }

  // Consume approval before presenting the system picker. Neither a dismissed
  // picker nor a delayed worker can grant a later conversion permission to save.
  async confirm(options: NodeOptions, choose: () => Promise<string>, convert: Convert, publish: Publish): Promise<string> {
    const review = this.review;
    if (!review) return STALE;
    this.review = undefined;
    const epoch = this.epoch;
    const current = (): boolean => epoch === this.epoch && review.options === JSON.stringify(options);
    if (!current()) return STALE;
    try {
      const folder = await choose();
      if (!folder) return '已取消导出，请重新预览。';
      if (!current()) return STALE;
      const expected = review.report;
      const result = await convert(review.request, expected.revision);
      if (!current()) return STALE;
      if (result.status !== 'rendered' || result.revision !== expected.revision || result.bytes !== expected.bytes ||
        result.nodes !== expected.nodes || result.sources !== expected.sources || result.filtered !== expected.filtered ||
        result.duplicates !== expected.duplicates || typeof result.document !== 'string' || !result.document) return failure(result);
      const name = options.name + (options.to === 'surge-list' ? '.list' :
        options.to === 'uri-list' ? '.txt' : options.to === 'clash' ? '.yaml' : '.json');
      await publish(folder, name, result.document, result.bytes);
      return '已导出到新文件，未应用到当前配置。';
    } catch {
      return '导出未确认，请检查文件名是否已存在，或另选可写的本地文件夹。';
    }
  }
}
