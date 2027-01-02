// Only sizes and the reviewed counts belong in the UI. Source text, the exact
// serialized request and the revision live for one visit to the converter.
const LIMIT = 8 * 1024 * 1024;
const STALE = '预览已失效，请重新预览。';

export interface NodeFormat {
  value: string;
  code: string;
}

const QX: NodeFormat = { value: 'Quantumult X', code: 'qx' };
const LOON: NodeFormat = { value: 'Loon', code: 'loon' };
export const NODE_SOURCES: NodeFormat[] = [
  { value: 'URI 列表（含 Base64）', code: 'uri-list' }, { value: 'Clash', code: 'clash' },
  { value: 'Surge 节点列表', code: 'surge-list' }, { value: 'sing-box', code: 'singbox' },
  { value: '逐文件自动识别', code: 'auto' }, QX, LOON
];
export const NODE_TARGETS: NodeFormat[] = [NODE_SOURCES[1], NODE_SOURCES[3], { value: 'URI 列表', code: 'uri-list' }, NODE_SOURCES[2],
  { value: 'Surge Mac', code: 'surge-mac' }, LOON, QX,
  { value: 'Surfboard', code: 'surfboard' }, { value: 'Egern', code: 'egern' }, { value: 'Shadowrocket', code: 'shadowrocket' },
  { value: 'Stash', code: 'stash' }, { value: 'Clash.Meta / Mihomo', code: 'mihomo' }, { value: 'JSON', code: 'json' },
  { value: 'V2Ray / Base64', code: 'v2ray' }];

export const RECIPE_LIMIT = 65536;
export const RECIPE_OPS = ['keep', 'remove', 'prefix', 'suffix', 'rename', 'priority', 'sort', 'set', 'flag', 'deduplicate'];
export const RECIPE_LABELS = ['保留匹配', '移除匹配', '添加前缀', '添加后缀', '名称替换', '优先匹配', '排序', '设置 UDP / TFO', '地区旗帜', '按配置去重'];
export const RECIPE_REGIONS = ['HK', 'TW', 'SG', 'JP', 'US', 'KR', 'GB', 'DE', 'CA', 'FR', 'AU', 'CN'];
const SORT_KEYS = ['name', 'protocol', 'port', 'source'];

interface RecipeCondition {
  name?: string;
  protocols?: string[];
  min_port?: number;
  max_port?: number;
  source?: number;
  tls?: boolean;
  udp?: boolean;
  ipv6?: boolean;
  regions?: string[];
  endpoint_valid?: boolean;
}

interface RecipeStep {
  op: string;
  when?: RecipeCondition;
  text?: string;
  pattern?: string;
  replacement?: string;
  patterns?: string[];
  by?: string;
  descending?: boolean;
  udp?: boolean;
  tfo?: boolean;
  remove?: boolean;
  keep_last?: boolean;
}

interface Recipe {
  version: number;
  steps: RecipeStep[];
}

interface StepCounts {
  step: number;
  before: number;
  removed: number;
  changed: number;
  after: number;
}

// Keep the model usable by both ArkTS and the host N-API tests. Reject lone
// surrogates instead of silently replacing them during UTF-8 encoding.
function fits(text: string, limit: number): boolean {
  if (typeof text !== 'string' || text.length > limit) return false;
  for (let i = 0; i < text.length; i++) {
    const code = text.codePointAt(i) as number;
    if (code >= 0xd800 && code <= 0xdfff) return false;
    if (code > 0xffff) i++;
    limit -= code < 128 ? 1 : code < 2048 ? 2 : code < 65536 ? 3 : 4;
    if (limit < 0) return false;
  }
  return true;
}

export function recipeFilename(name: string): string {
  if (!/^[a-zA-Z0-9_\-\u4e00-\u9fff]{1,40}$/.test(name)) throw new Error('invalid recipe name');
  return 'node-recipe-' + name + '.json';
}

function flagIndex(value?: boolean): number {
  return value === undefined ? 0 : value ? 1 : 2;
}

function positive(value: string, max: number): boolean {
  return /^[0-9]+$/.test(value) && Number(value) >= 1 && Number(value) <= max;
}

function plain(value: string): boolean {
  return fits(value, 256) && !/[\x00-\x1f\x7f-\x9f]/.test(value);
}

// Preserve partially typed fields in the editor, never in a conversion or file.
// Boolean selectors use 0 = unspecified, 1 = true, 2 = false.
export class RecipeDraft {
  op: string;
  name: string = '';
  protocols: string = '';
  minPort: string = '';
  maxPort: string = '';
  source: string = '';
  tls: number = 0;
  udp: number = 0;
  ipv6: number = 0;
  regions: string = '';
  endpointValid: number = 0;
  setUdp: number = 0;
  setTfo: number = 0;
  text: string = '';
  pattern: string = '';
  patterns: string[] = [''];
  sortKey: number = 0;
  descending: boolean = false;
  remove: boolean = false;
  keepLast: boolean = false;

  constructor(op: string) {
    this.op = op;
  }

  static restore(step: RecipeStep): RecipeDraft {
    const draft = new RecipeDraft(step.op);
    const when = step.when;
    if (when) {
      draft.name = when.name ?? '';
      draft.protocols = when.protocols?.join(', ') ?? '';
      draft.minPort = when.min_port?.toString() ?? '';
      draft.maxPort = when.max_port?.toString() ?? '';
      draft.source = when.source?.toString() ?? '';
      draft.tls = flagIndex(when.tls);
      draft.udp = flagIndex(when.udp);
      draft.ipv6 = flagIndex(when.ipv6);
      draft.regions = when.regions?.join(', ') ?? '';
      draft.endpointValid = flagIndex(when.endpoint_valid);
    }
    draft.setUdp = flagIndex(step.udp);
    draft.setTfo = flagIndex(step.tfo);
    draft.text = step.text ?? step.replacement ?? '';
    draft.pattern = step.pattern ?? '';
    draft.patterns = step.patterns ?? [''];
    draft.sortKey = SORT_KEYS.indexOf(step.by ?? 'name');
    draft.descending = step.descending ?? false;
    draft.remove = step.remove ?? false;
    draft.keepLast = step.keep_last ?? false;
    return draft;
  }

  private entries(text: string): string[] {
    return text.split(/[,，]/).map((value: string): string => value.trim());
  }

  issue(): string {
    switch (this.op) {
      case 'keep': case 'remove': case 'set': {
        if (!this.name && !this.protocols && !this.minPort && !this.maxPort && !this.source && !this.tls && !this.udp && !this.ipv6 &&
          !this.regions && !this.endpointValid) {
          return '请设置至少一个匹配条件。';
        }
        if (!fits(this.name, 1024)) return '名称正则不能超过 1024 字节。';
        if (this.protocols) {
          const badges = this.entries(this.protocols);
          if (badges.length > 32 || badges.some((value: string): boolean => !value || !plain(value))) {
            return '请用逗号分隔 1–32 个协议标记，每项最多 256 字节。';
          }
        }
        if (this.regions) {
          const codes = this.entries(this.regions);
          if (codes.length > 32 || codes.some((code: string): boolean =>
            !/^[A-Za-z]{2}$/.test(code) || !RECIPE_REGIONS.includes(code.toUpperCase()))) {
            return '请用逗号分隔 1–32 个支持的两位地区代码。';
          }
        }
        if (this.endpointValid !== 0 && this.endpointValid !== 1 && this.endpointValid !== 2) return '请选择端点格式条件。';
        if ((this.minPort && !positive(this.minPort, 65535)) || (this.maxPort && !positive(this.maxPort, 65535)) ||
          (this.minPort && this.maxPort && Number(this.minPort) > Number(this.maxPort))) {
          return '端口须为 1–65535 的整数，起始端口不能大于结束端口。';
        }
        if (this.source && !positive(this.source, Number.MAX_SAFE_INTEGER)) return '来源列表编号须为从 1 开始的整数。';
        if (this.op === 'set' && !this.setUdp && !this.setTfo) return '请指定 UDP 或 TFO 的新状态。';
        return '';
      }
      case 'prefix': case 'suffix': case 'rename':
        if (this.op === 'rename' && (!this.pattern || !fits(this.pattern, 1024))) return '请输入名称正则，最多 1024 字节。';
        if (this.op !== 'rename' && !this.text) return '请输入要添加的文字。';
        return plain(this.text) ? '' : '文字不能包含控制字符，最多 256 字节。';
      case 'priority':
        return Array.isArray(this.patterns) && this.patterns.length >= 1 && this.patterns.length <= 16 &&
          this.patterns.every((value: string): boolean => !!value && fits(value, 1024)) ? '' : '请设置 1–16 条优先正则，每条最多 1024 字节。';
      case 'sort': return SORT_KEYS[this.sortKey] && typeof this.descending === 'boolean' ? '' : '请选择排序字段和方向。';
      case 'flag': return typeof this.remove === 'boolean' ? '' : '请选择添加或移除旗帜前缀。';
      case 'deduplicate': return typeof this.keepLast === 'boolean' ? '' : '请选择保留首个或末个节点。';
      default: return '不支持此操作。';
    }
  }

  step(): RecipeStep {
    const step: RecipeStep = { op: this.op };
    switch (this.op) {
      case 'keep': case 'remove': case 'set': {
        const when: RecipeCondition = {};
        if (this.name) when.name = this.name;
        if (this.protocols) when.protocols = this.entries(this.protocols);
        if (this.minPort) when.min_port = Number(this.minPort);
        if (this.maxPort) when.max_port = Number(this.maxPort);
        if (this.source) when.source = Number(this.source);
        if (this.tls) when.tls = this.tls === 1;
        if (this.udp) when.udp = this.udp === 1;
        if (this.ipv6) when.ipv6 = this.ipv6 === 1;
        if (this.regions) when.regions = this.entries(this.regions);
        if (this.endpointValid) when.endpoint_valid = this.endpointValid === 1;
        step.when = when;
        if (this.op === 'set' && this.setUdp) step.udp = this.setUdp === 1;
        if (this.op === 'set' && this.setTfo) step.tfo = this.setTfo === 1;
        break;
      }
      case 'prefix': case 'suffix': step.text = this.text; break;
      case 'rename': step.pattern = this.pattern; step.replacement = this.text; break;
      case 'priority': step.patterns = this.patterns; break;
      case 'sort': step.by = SORT_KEYS[this.sortKey]; step.descending = this.descending; break;
      case 'flag': step.remove = this.remove; break;
      case 'deduplicate': step.keep_last = this.keepLast; break;
    }
    return step;
  }
}

function recipeIssue(steps: RecipeDraft[]): string {
  if (!steps.length || steps.length > 32) return '处理链须包含 1–32 步。';
  for (let i = 0; i < steps.length; i++) {
    const issue = steps[i].issue();
    if (issue) return `处理链第 ${i + 1} 步 / ${issue}`;
  }
  return '';
}

function recipeOf(steps: RecipeDraft[]): Recipe {
  return { version: 1, steps: steps.map((draft: RecipeDraft): RecipeStep => draft.step()) };
}

export class NodeOptions {
  suffix(): string {
    if (['surge-list', 'surge-mac', 'loon', 'surfboard', 'qx'].includes(this.to)) return '.list';
    if (['uri-list', 'v2ray'].includes(this.to)) return '.txt';
    if (['singbox', 'json'].includes(this.to)) return '.json';
    return '.yaml';
  }
  from: string = 'uri-list';
  to: string = 'clash';
  filter: string = '';
  exclude: string = '';
  sort: boolean = false;
  deduplicate: boolean = false;
  name: string = 'ClashNext-nodes';
  steps: RecipeDraft[] = [];
  useRecipe: boolean = false;

  addStep(op: string): void {
    if (this.steps.length >= 32 || !RECIPE_OPS.includes(op)) return;
    this.steps = this.steps.concat(new RecipeDraft(op));
    this.useRecipe = true;
  }

  moveStep(index: number, destination: number): void {
    if (!this.steps[index] || !this.steps[destination]) return;
    const next = this.steps.slice();
    next.splice(destination, 0, next.splice(index, 1)[0]);
    this.steps = next;
  }

  removeStep(index: number): void {
    const next = this.steps.slice();
    next.splice(index, 1);
    this.steps = next;
    if (!next.length) this.useRecipe = false;
  }

  clearRecipe(): void {
    this.steps = [];
    this.useRecipe = false;
  }

  recipeIssue(): string {
    const issue = recipeIssue(this.steps);
    if (issue) return issue;
    return fits(this.recipeDocument(), RECIPE_LIMIT) ? '' : '处理链不能超过 64 KiB。';
  }

  recipeDocument(): string {
    return JSON.stringify(recipeOf(this.steps));
  }

  loadRecipe(text: string): string {
    const invalid = '无法读取本机处理链，请检查版本和内容。';
    if (!fits(text, RECIPE_LIMIT)) return '处理链不能超过 64 KiB。';
    try {
      const saved = JSON.parse(text) as Recipe;
      if (saved.version !== 1 || !Array.isArray(saved.steps) || !saved.steps.length || saved.steps.length > 32) return invalid;
      const steps = saved.steps.map((step: RecipeStep): RecipeDraft => RecipeDraft.restore(step));
      const issue = recipeIssue(steps);
      if (issue) return issue;
      // Only our own private, canonical files: never ignore foreign fields,
      // duplicate keys or unsupported instructions while loading a chain.
      if (JSON.stringify(recipeOf(steps)) !== text) return invalid;
      this.steps = steps;
      this.useRecipe = true;
      return '';
    } catch {
      return invalid;
    }
  }
}

export interface NodeInput {
  text: string;
  bytes: number;
}

interface NodeRequest {
  from: string;
  to: string;
  inputs: string[];
  recipe?: Recipe;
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
  steps?: StepCounts[];
  step?: number;
}

interface NodeReview {
  request: string;
  options: string;
  report: NodeReply;
  operations: string[];
}

type Convert = (request: string, expected: string) => Promise<NodeReply>;
type Publish = (folder: string, name: string, document: string, bytes: number) => Promise<void>;

function count(value: number, minimum: number = 0): boolean {
  return Number.isSafeInteger(value) && value >= minimum;
}

function validSteps(report: NodeReply, request: NodeRequest): boolean {
  const recipe = request.recipe;
  const steps = report.steps;
  if (!recipe) return steps === undefined;
  if (!Array.isArray(steps) || steps.length !== recipe.steps.length) return false;
  let after = report.nodes;
  let filtered = report.filtered;
  let duplicates = report.duplicates;
  for (let i = steps.length - 1; i >= 0; i--) {
    const row = steps[i];
    if (!row || row.step !== i + 1 || row.after !== after || !count(row.before, 1) || !count(row.removed) ||
      !count(row.changed) || row.changed > after || row.before - row.removed !== after) return false;
    const op = recipe.steps[i].op;
    if (op === 'deduplicate') duplicates -= row.removed;
    else if (op === 'keep' || op === 'remove') {
      if (row.changed !== 0) return false;
      filtered -= row.removed;
    } else if (row.removed !== 0) return false;
    after = row.before;
  }
  // Only the merge and ordinary filters can account for removals before step one.
  return filtered >= 0 && duplicates >= 0 && (filtered === 0 || !!request.filter || !!request.exclude) &&
    (duplicates === 0 || request.deduplicate);
}

function failure(reply: NodeReply, recipe?: Recipe): string {
  if (reply.status === 'conflict') return STALE;
  let where = '';
  if (reply.input !== undefined && count(reply.input, 1)) where += `列表 ${reply.input} / `;
  if (reply.line !== undefined && count(reply.line, 1)) where += `第 ${reply.line} 行 / `;
  if (reply.node !== undefined && count(reply.node, 1)) where += `节点 ${reply.node} / `;
  switch (reply.reason) {
    case 'recipe': {
      if (!recipe || !reply.step || !count(reply.step, 1) || reply.step > recipe.steps.length) return '请检查处理链版本和步骤数量。';
      const op = recipe.steps[reply.step - 1].op;
      const at = `处理链第 ${reply.step} 步 / `;
      if (op === 'keep' || op === 'remove') return at + '请检查匹配正则和筛选后保留的节点依赖。';
      if (op === 'priority') return at + '请检查优先正则。';
      if (op === 'flag') return at + '请检查调整旗帜后是否出现重名、空名或超长名称。';
      if (op === 'deduplicate') return at + '请检查去重后节点的依赖关系。';
      if (op === 'set') return at + '请检查匹配正则和 UDP / TFO 设置。';
      return at + '请检查正则，名称不能重复、为空、过长或使用保留名。';
    }
    case 'filter': return '包含或排除的正则表达式无效。';
    case 'size': return '节点列表或转换结果超过大小限制。';
    case 'link': return where + '链接格式错误或不支持。';
    case 'input': return where + '请检查节点列表和来源格式，不支持完整配置。';
    case 'duplicate': return where + '存在同名节点。仅内容相同的节点可去重。';
    case 'empty': return recipe && reply.step && count(reply.step, 1) && reply.step <= recipe.steps.length ?
      `处理链第 ${reply.step} 步 / 筛选后没有节点，请检查匹配条件。` : '没有选中节点，请检查筛选条件。';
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

  stepSummary(): string[] {
    const review = this.review;
    if (!review?.report.steps) return [];
    return review.report.steps.map((row: StepCounts, i: number): string => {
      const label = RECIPE_LABELS[RECIPE_OPS.indexOf(review.operations[i])];
      return `${row.step} / ${label}　${row.before} → ${row.after}　增 ${row.after + row.removed - row.before} / 删 ${row.removed} / 改 ${row.changed}`;
    });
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
    if (options.useRecipe) {
      const issue = options.recipeIssue();
      if (issue) return issue;
      fields.sort = false;
      fields.recipe = recipeOf(options.steps);
    }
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
        !count(report.bytes, 1) || report.bytes > LIMIT || !validSteps(report, fields)) return failure(report, fields.recipe);
      this.review = { request: request, options: snapshot, report: report,
        operations: fields.recipe?.steps.map((step: RecipeStep): string => step.op) ?? [] };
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
        result.duplicates !== expected.duplicates || JSON.stringify(result.steps) !== JSON.stringify(expected.steps) ||
        typeof result.document !== 'string' || !result.document) return failure(result, options.useRecipe ? recipeOf(options.steps) : undefined);
      const name = options.name + options.suffix();
      await publish(folder, name, result.document, result.bytes);
      return '已导出到新文件，未应用到当前配置。';
    } catch {
      return '导出未确认，请检查文件名是否已存在，或另选可写的本地文件夹。';
    }
  }
}
