export const EDIT_LIMIT = 256 * 1024;
export const PAGE_SIZE = 32;

export interface EditField {
  path: string;
  kind: string;
  label: string;
  rule?: string;
}

export interface FieldPage {
  fields: EditField[];
  total: number;
  next: number | null;
}

function fieldInfo(path: string): EditField {
  if (typeof path !== 'string' || path.length > 32) throw new Error('invalid path');
  switch (path) {
    case 'mode': return { path: path, kind: 'mode', label: '路由模式' };
    case 'mixed-port': return { path: path, kind: 'port', label: '混合端口' };
    case 'allow-lan': return { path: path, kind: 'bool', label: '局域网访问' };
    case 'ipv6': return { path: path, kind: 'bool', label: 'IPv6' };
    case 'log-level': return { path: path, kind: 'level', label: '日志级别' };
    case 'dns.enable': return { path: path, kind: 'bool', label: 'DNS 开关' };
    case 'dns.ipv6': return { path: path, kind: 'bool', label: 'DNS 解析 IPv6' };
    case 'dns.enhanced-mode': return { path: path, kind: 'dns-mode', label: 'DNS 解析模式' };
  }
  const parts = path.split('.');
  const n = Number(parts[1]);
  if (!Number.isInteger(n) || n < 0 || n >= EDIT_LIMIT || String(n) !== parts[1]) throw new Error('invalid index');
  if (path === `rule.${n}`) return { path: path, kind: 'rule', label: `第 ${n + 1} 条规则` };
  if (path === `node.${n}.server` || path === `node.${n}.port`) {
    return { path: path, kind: parts[2], label: `节点 ${n + 1} · ${parts[2] === 'port' ? '端口' : '地址'}` };
  }
  const m = Number(parts[3]);
  if (Number.isInteger(m) && m >= 0 && m < EDIT_LIMIT && path === `group.${n}.member.${m}`) {
    return { path: path, kind: 'member', label: `策略组 ${n + 1} · 成员 ${m + 1}` };
  }
  throw new Error('invalid path');
}

export function readFieldPage(json: string, offset: number): FieldPage {
  const page = JSON.parse(json) as FieldPage;
  if (!Number.isInteger(offset) || offset < 0 || offset % PAGE_SIZE !== 0 ||
      !Number.isInteger(page.total) || page.total < offset || page.total > EDIT_LIMIT ||
      (offset > 0 && page.total === offset) || !Array.isArray(page.fields) ||
      page.fields.length !== Math.min(PAGE_SIZE, page.total - offset) ||
      page.next !== (offset + PAGE_SIZE < page.total ? offset + PAGE_SIZE : null)) {
    throw new Error('invalid page');
  }
  const fields: EditField[] = [];
  const seen = new Set<string>();
  for (const item of page.fields) {
    const field = fieldInfo(item.path);
    if (seen.has(field.path) || field.kind !== item.kind) throw new Error('invalid field');
    seen.add(field.path);
    fields.push(field);
  }
  return { fields: fields, total: page.total, next: page.next };
}

interface Span { start: number; end: number }
interface ScalarPatch extends Span { replacement: string }
interface RulePatch extends Span { parts: (Span | string)[] }
interface RulePage { rules: Span[]; total: number; next: number | null }
type PatchRequest = (draft: ArrayBuffer, field: ArrayBuffer, value: ArrayBuffer) => string;

function checkedSpan(bytes: Uint8Array, span: Span): void {
  if (!span || !Number.isInteger(span.start) || !Number.isInteger(span.end) || span.start < 0 ||
      span.end < span.start || span.end > bytes.length || (bytes[span.start] & 0xc0) === 0x80 ||
      (bytes[span.end] & 0xc0) === 0x80) throw new Error('invalid range');
}

// Copy from the original bytes only. A move can reorder multiple lines, comments and CRLFs.
function spliceRule(draft: ArrayBuffer, plan: RulePatch, action: string, value: string,
  encode: (s: string) => ArrayBuffer, decode: (b: ArrayBuffer) => string): string {
  const source = new Uint8Array(draft);
  checkedSpan(source, plan);
  if (!Array.isArray(plan.parts) || plan.parts.length > 3 ||
      (action === 'move' && plan.parts.length !== 3) ||
      (action === 'delete' && plan.parts.length !== 0 &&
        (plan.parts.length !== 2 || plan.parts[0] !== ' []' || typeof plan.parts[1] !== 'object'))) {
    throw new Error('invalid rule edit');
  }
  let size = source.length - (plan.end - plan.start);
  const pieces: Uint8Array[] = [];
  let inserted = false;
  for (const part of plan.parts) {
    let piece: Uint8Array;
    if (typeof part === 'string') {
      if (action === 'move' || part.length > EDIT_LIMIT) {
        throw new Error('invalid literal');
      }
      if (action === 'insert' && part.includes(value)) inserted = true;
      const literal = encode(part);
      if (decode(literal) !== part) throw new Error('encoding');
      piece = new Uint8Array(literal);
    } else {
      checkedSpan(source, part);
      if (part.start < plan.start || part.end > plan.end) throw new Error('invalid copy');
      piece = source.subarray(part.start, part.end);
    }
    size += piece.length;
    if (size > EDIT_LIMIT) throw new Error('size');
    pieces.push(piece);
  }
  if ((action === 'insert' && (!inserted || size <= source.length)) ||
      (action === 'move' && size !== source.length) || (action === 'delete' && size >= source.length)) {
    throw new Error('invalid rule edit');
  }
  const bytes = new Uint8Array(size);
  bytes.set(source.subarray(0, plan.start));
  let at = plan.start;
  for (const piece of pieces) {
    bytes.set(piece, at);
    at += piece.length;
  }
  bytes.set(source.subarray(plan.end), at);
  if (sameBytes(bytes.buffer, draft)) throw new Error('unchanged');
  return decode(bytes.buffer);
}

export function routingLabel(mode: string): string {
  switch (mode) {
    case 'rule': return '规则';
    case 'global': return '全局';
    case 'direct': return '直连';
    case 'follow': return '跟随配置';
    default: return '未确认';
  }
}

function validScalar(key: string, value: string): boolean {
  const kind = fieldInfo(key).kind;
  if (kind === 'port') return /^[1-9][0-9]{0,4}$/.test(value) && Number(value) <= 65535;
  if (kind === 'mode') return ['rule', 'global', 'direct'].includes(value);
  if (kind === 'bool') return value === 'true' || value === 'false';
  if (kind === 'level') return ['debug', 'info', 'warning', 'error', 'silent'].includes(value);
  if (kind === 'dns-mode') return value === 'fake-ip' || value === 'redir-host';
  return value.length > 0 && value.trim() === value && !/[\x00-\x1f\x7f-\x9f]/.test(value);
}

interface RuleCounts {
  old_count: number;
  new_count: number;
  equal?: boolean;
  order_changed?: boolean;
  added_lines?: string[];
  removed_lines?: string[];
}

function ruleChange(rules: RuleCounts): string {
  const added = rules.added_lines;
  const removed = rules.removed_lines;
  if ((added !== undefined && !Array.isArray(added)) || (removed !== undefined && !Array.isArray(removed)) ||
      (rules.equal !== undefined && typeof rules.equal !== 'boolean') ||
      (rules.order_changed !== undefined && typeof rules.order_changed !== 'boolean')) throw new Error('invalid diff');
  // The bounded lists indicate a change. Never include their private rule text.
  const edited = (added !== undefined && added.length > 0) || (removed !== undefined && removed.length > 0);
  if (rules.equal === true) {
    if (rules.order_changed || edited || rules.old_count !== rules.new_count) throw new Error('invalid diff');
    return '（未变）';
  }
  if (rules.order_changed) return edited || rules.old_count !== rules.new_count ? '（内容和顺序改变）' : '（顺序改变）';
  return rules.equal === false || edited ? '（内容改变）' : '';
}

interface ChangeSet {
  added: Object[];
  removed: Object[];
  changed: Object[];
}

function changeSummary(label: string, items?: ChangeSet): string {
  if (items === undefined) return '';
  if (!items || !Array.isArray(items.added) || !Array.isArray(items.removed) || !Array.isArray(items.changed)) {
    throw new Error('invalid diff');
  }
  return `\n${label}：新增 ${items.added.length} / 移除 ${items.removed.length} / 修改 ${items.changed.length}`;
}

interface SourceRange {
  old_lines: number;
  new_lines: number;
  first_line: number | null;
  old_span: number;
  new_span: number;
}

// The native comparison includes comments and line terminators. Do not split the
// decoded text again: that would both lose byte distinctions and expose private lines.
function sourceSummary(range: SourceRange | undefined, before: ArrayBuffer, after: ArrayBuffer): string {
  if (range === undefined) return '原文对照：未提供行范围';
  if (!range || !Number.isSafeInteger(range.old_lines) || range.old_lines < 1 || range.old_lines > before.byteLength ||
      !Number.isSafeInteger(range.new_lines) || range.new_lines < 1 || range.new_lines > after.byteLength ||
      !Number.isSafeInteger(range.old_span) || range.old_span < 0 || range.old_span > range.old_lines ||
      !Number.isSafeInteger(range.new_span) || range.new_span < 0 || range.new_span > range.new_lines ||
      range.old_lines - range.old_span !== range.new_lines - range.new_span) throw new Error('invalid diff');
  const first = range.first_line;
  if (first === null) {
    if (range.old_span || range.new_span || !sameBytes(before, after)) throw new Error('invalid diff');
    return `原文对照：一致，共 ${range.old_lines} 行`;
  }
  // The unchanged prefix and suffix have the same lengths on both sides.
  // At EOF the insertion point can be one past the final line of the old file.
  if (!Number.isSafeInteger(first) || first < 1 || first - 1 > range.old_lines - range.old_span ||
      (!range.old_span && !range.new_span)) throw new Error('invalid diff');
  return `原文对照：${range.old_lines} 行 → ${range.new_lines} 行\n首处差异：第 ${first} 行` +
    `\n原范围 ${range.old_span} 行 → 新范围 ${range.new_span} 行\n范围含注释和换行，不代表改动行数。`;
}

interface Comparison {
  schema_version: number;
  origin: string;
  status: string;
  old_mode: string;
  new_mode: string;
  rules: RuleCounts;
  source_range?: SourceRange;
  nodes?: ChangeSet;
  groups?: ChangeSet;
  setting_changes?: Record<string, string[]>;
}

export function verifiedLaunch(data: ArrayBuffer, expected: string,
  digest: (bytes: ArrayBuffer) => string): ArrayBuffer {
  if (!data.byteLength || !/^[0-9a-f]{64}$/.test(expected) || digest(data) !== expected) {
    throw new Error('stale launch');
  }
  return data;
}

export function sameBytes(a: ArrayBuffer, b: ArrayBuffer): boolean {
  if (a.byteLength !== b.byteLength) return false;
  const left = new Uint8Array(a);
  const right = new Uint8Array(b);
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) return false;
  }
  return true;
}

export const SELECTION_LIMIT = 65536;

export function checkedScope(scope: string): string {
  if (typeof scope !== 'string' || !/^[a-f0-9]{64}$/.test(scope)) throw new Error('invalid source');
  return scope;
}

// The picker URI and the user-confirmed copy slot are identities, not file revisions.
export function selectionScope(kind: string, id: string, hash: (text: string) => string): string {
  if (!(kind === 'document' && id.length > 0 || kind === 'copy' && /^[a-z0-9_-]{0,48}$/.test(id) ||
      kind === 'legacy' && !id)) throw new Error('invalid source');
  return checkedScope(hash('clashnext:' + kind + ':' + id));
}

export interface ImportedProfile { scope: string; data: ArrayBuffer }

// A NUL cannot begin a Clash document. Legacy raw caches have their own isolated slot.
export function unpackImport(bytes: ArrayBuffer, hash: (text: string) => string,
  decode: (bytes: ArrayBuffer) => string): ImportedProfile {
  if (new Uint8Array(bytes)[0] !== 0) return { scope: selectionScope('legacy', '', hash), data: bytes };
  if (bytes.byteLength <= 65) throw new Error('truncated import');
  return { scope: checkedScope(decode(bytes.slice(1, 65))), data: bytes.slice(65) };
}

export interface SelectedGroup { name: string; kind: string; now: string; all: string[] }

function validSelectionName(name: string): boolean {
  return typeof name === 'string' && name.trim().length > 0 &&
    !/[\x00-\x1f\x7f-\x9f]|:\/\/|(?:password|token|secret|authorization)\s*[:=]/i.test(name);
}

export function checkedSelection(group: SelectedGroup, name: string, member: string): void {
  if (!group || group.name !== name || group.kind !== 'select' || group.now !== member || !group.all.includes(member)) {
    throw new Error('selection not applied');
  }
}

export class Selections {
  readonly scope: string;
  readonly bytes: ArrayBuffer;
  readonly valid: boolean;
  readonly names: string[];
  private readonly values: Record<string, string>;

  constructor(scope: string, bytes: ArrayBuffer, decode: (data: ArrayBuffer) => string) {
    this.scope = checkedScope(scope);
    this.bytes = bytes;
    // Retain exact malformed bytes for a version-checked, explicit offline reset only.
    let values: Record<string, string> = {};
    let valid = false;
    if (bytes.byteLength > 0 && bytes.byteLength <= SELECTION_LIMIT) {
      try {
        const text = decode(bytes);
        const parsed = JSON.parse(text) as Record<string, string>;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && JSON.stringify(parsed) === text &&
          Object.keys(parsed).every((key: string): boolean => validSelectionName(key) && validSelectionName(parsed[key]))) {
          values = parsed;
          valid = true;
        }
      } catch {
        // Invalid UTF-8 or JSON must never become an empty launch.
      }
    }
    this.values = values;
    this.valid = valid;
    this.names = Object.keys(values);
  }

  member(name: string): string {
    return typeof this.values[name] === 'string' ? this.values[name] : '';
  }

  launch(): ArrayBuffer {
    if (!this.valid) throw new Error('invalid selections');
    return this.bytes;
  }

  verify(groups: Record<string, SelectedGroup>): void {
    this.launch();
    for (const name of this.names) checkedSelection(groups[name], name, this.values[name]);
  }

  pin(name: string, member: string, encode: (text: string) => ArrayBuffer): ArrayBuffer {
    if (!this.valid || !validSelectionName(name) || !validSelectionName(member)) throw new Error('invalid selection');
    const updated = JSON.parse(JSON.stringify(this.values)) as Record<string, string>;
    updated[name] = member;
    if (updated[name] !== member) throw new Error('unsupported group');
    const data = encode(JSON.stringify(updated));
    if (data.byteLength > SELECTION_LIMIT) throw new Error('selections too large');
    return data;
  }

  matches(other: Selections): boolean {
    return this.scope === other.scope && sameBytes(this.bytes, other.bytes);
  }

  save(next: Selections, current: () => boolean, read: () => Selections,
    replace: (data: ArrayBuffer) => void): Selections {
    if (next.scope !== this.scope || !next.valid || (!this.valid && next.names.length > 0) ||
        !current() || !this.matches(read())) throw new Error('stale selections');
    replace(next.bytes);
    const result = read();
    if (!next.matches(result) || !current()) throw new Error('selection readback failed');
    return result;
  }
}

export interface ModuleAction {
  op: string;
  index?: number;
  enabled?: boolean;
  to?: number;
  source?: string;
  arguments?: string[][];
}

interface ModuleEntry {
  index: number;
  digest: string;
  remote_host?: string;
  format: string;
  enabled: boolean;
  arguments: number;
  rules: number;
  hosts: number;
  host_overrides: number;
  duplicate_rule_selectors: number;
  deferred: Record<string, number>;
  mitm_hostnames: number;
}

interface ModuleReport {
  status: string;
  applied: boolean;
  revision: string;
  can_rollback: boolean;
  entries: ModuleEntry[];
  profile?: string;
}

export interface ModuleRow {
  index: number;
  digest: string;
  remoteHost?: string;
  enabled: boolean;
  summary: string;
}

export interface ModuleList {
  revision: string;
  rollback: boolean;
  rows: ModuleRow[];
}

type ModuleCall = (operation: ArrayBuffer, expected: string) => string;

export function importModule(source: string, args: string, index: number, encode: (s: string) => ArrayBuffer): ModuleAction {
  if (!source.trim() || source.length > 1048576 || encode(source).byteLength > 1048576) {
    throw new Error('invalid module');
  }
  const pairs = moduleArguments(args, encode);
  if (index === -1) return { op: 'add', source: source, arguments: pairs };
  return { op: 'update', index: index, source: source, arguments: pairs };
}

function moduleArguments(args: string, encode: (s: string) => ArrayBuffer): string[][] {
  if (args.length > 2097152) throw new Error('invalid arguments');
  const pairs: string[][] = [];
  const names = new Set<string>();
  if (args.length) {
    for (const line of args.replace(/\r\n/g, '\n').split('\n')) {
      const at = line.indexOf('=');
      const name = line.slice(0, at).trim();
      const value = line.slice(at + 1);
      if (at < 1 || !name || names.has(name) || pairs.length >= 128 || encode(name).byteLength > 128 ||
          encode(value).byteLength > 4096 || value.includes('\r')) throw new Error('invalid arguments');
      names.add(name);
      pairs.push([name, value]);
    }
  }
  return pairs;
}

function moduleHost(host: string): string {
  if (typeof host !== 'string' || host.length > 253 || !/\.[a-z][a-z0-9-]*$/.test(host)) {
    throw new Error('invalid module host');
  }
  for (const label of host.split('.')) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) throw new Error('invalid module host');
  }
  return host;
}

function moduleCount(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error('invalid module count');
  return value;
}

function moduleRows(report: ModuleReport): ModuleList {
  if (!Array.isArray(report.entries) || report.entries.length > 64 || typeof report.can_rollback !== 'boolean') {
    throw new Error('invalid modules');
  }
  const rows = report.entries.map((entry: ModuleEntry, index: number): ModuleRow => {
    if (entry.index !== index || typeof entry.enabled !== 'boolean' || !['surge', 'egern'].includes(entry.format) ||
        !entry.deferred || typeof entry.deferred !== 'object' || Array.isArray(entry.deferred)) throw new Error('invalid module');
    const digest = checkedScope(entry.digest);
    const sections = Object.keys(entry.deferred);
    let ignored = 0;
    for (const section of sections) ignored += moduleCount(entry.deferred[section]);
    const host = entry.remote_host === undefined ? undefined : moduleHost(entry.remote_host);
    const origin = host ? `\n来源 ${host}\nSHA-256 ${digest}` : ` / ${digest.slice(0, 12)}`;
    const summary = `${index + 1}. ${entry.format} / ${entry.enabled ? '已启用' : '已停用'}${origin}` +
      `\n参数 ${moduleCount(entry.arguments)} / 规则 ${moduleCount(entry.rules)} / 主机 ${moduleCount(entry.hosts)}` +
      `\n重复规则 ${moduleCount(entry.duplicate_rule_selectors)} / 主机覆盖 ${moduleCount(entry.host_overrides)}` +
      `\n不生效 ${sections.length} 段 ${ignored} 项 / MITM 域名 ${moduleCount(entry.mitm_hostnames)}`;
    return { index: index, digest: digest, remoteHost: host, enabled: entry.enabled, summary: summary };
  });
  return { revision: checkedScope(report.revision), rollback: report.can_rollback, rows: rows };
}

function moduleReport(json: string, status: string): ModuleReport {
  const result = JSON.parse(json) as ModuleReport;
  if (result.status === 'conflict' || result.status === 'busy' || result.status === 'no_history') throw new Error(result.status);
  if (result.status !== status || result.applied !== false || (status !== 'rendered' && result.profile !== undefined)) {
    throw new Error('invalid module report');
  }
  return result;
}

export function readModules(call: ModuleCall, encode: (s: string) => ArrayBuffer): ModuleList {
  return moduleRows(moduleReport(call(encode('{"op":"list"}'), ''), 'ok'));
}

interface RemoteOperation {
  op: string;
  url: string;
  index?: number;
  arguments: string[][];
}

// The worker gets the same immutable JSON twice. Only the native remote entry point may fetch it.
export class RemoteModuleReview {
  private download: ((expected: string) => Promise<string>) | null;
  private read: () => ModuleList;
  private current: ModuleList;
  private host: string;
  private index: number;
  private reviewed: ModuleList | null = null;
  private started: boolean = false;

  constructor(url: string, args: string, index: number, current: ModuleList, encode: (s: string) => ArrayBuffer,
    read: () => ModuleList, remote: (request: string, expected: string) => Promise<string>) {
    if (url.length > 8192 || encode(url).byteLength > 8192) throw new Error('invalid module address');
    const match = /^https:\/\/([a-z0-9.-]+)(?::443)?(?:\/[^\\\s?#\x00-\x1f\x7f-\x9f]*)?$/.exec(url);
    if (!match || !Number.isSafeInteger(index) || index < -1 || index >= current.rows.length ||
        (index === -1 && current.rows.length >= 64)) throw new Error('invalid module request');
    this.host = moduleHost(match[1]);
    this.index = index;
    this.read = read;
    this.current = current;
    const operation: RemoteOperation = { op: index < 0 ? 'remote_add' : 'remote_update', url: url,
      arguments: moduleArguments(args, encode) };
    if (index >= 0) operation.index = index;
    const request = JSON.stringify(operation);
    this.download = (expected: string): Promise<string> => remote(request, expected);
  }

  cancel(): void {
    this.download = null;
    this.reviewed = null;
  }

  async preview(): Promise<ModuleList> {
    if (this.started || !this.download) throw new Error('conflict');
    this.started = true;
    try {
      const result = await this.download('');
      if (!this.download || this.read().revision !== this.current.revision) throw new Error('conflict');
      const list = moduleRows(moduleReport(result, 'preview'));
      const adding = this.index < 0;
      const row = list.rows[adding ? this.current.rows.length : this.index];
      if (list.rows.length !== this.current.rows.length + (adding ? 1 : 0) || !row || row.remoteHost !== this.host ||
          row.enabled !== (adding ? false : this.current.rows[this.index].enabled)) throw new Error('conflict');
      this.reviewed = list;
      return list;
    } catch {
      this.cancel();
      throw new Error('remote preview failed');
    }
  }

  async save(): Promise<ModuleList> {
    const preview = this.reviewed;
    if (!preview || !this.download) throw new Error('conflict');
    this.reviewed = null;
    try {
      if (this.read().revision !== this.current.revision) throw new Error('conflict');
      const result = await this.download(preview.revision);
      if (!this.download) throw new Error('conflict');
      const confirmed = moduleRows(moduleReport(result, 'saved'));
      const rows = JSON.stringify(preview.rows);
      if (confirmed.revision !== preview.revision || JSON.stringify(confirmed.rows) !== rows) throw new Error('conflict');
      const saved = this.read();
      if (JSON.stringify(saved.rows) !== rows) throw new Error('conflict');
      return saved;
    } catch {
      throw new Error('remote save failed');
    } finally {
      this.cancel();
    }
  }
}

interface RewriteOperation { op: string; url?: string }
interface RewriteCounts { map_local: number; url: number; header: number; body: number }
interface RewriteEligible { request_headers: number[]; response_headers: number[]; response_bodies: number[] }
interface RewriteMatch {
  action: string;
  index?: number;
  status?: number;
  eligible?: RewriteEligible;
}
interface RewriteReport {
  status: string;
  origin: string;
  applied: boolean;
  modules: number;
  counts: RewriteCounts;
  match?: RewriteMatch;
  profile?: string;
  entries?: ModuleEntry[];
  revision?: string;
}

function eligibleCount(indices: number[], total: number): number {
  if (!Array.isArray(indices)) throw new Error('invalid eligibility');
  let previous = -1;
  for (const index of indices) {
    if (!Number.isSafeInteger(index) || index <= previous || index >= total) throw new Error('invalid rule index');
    previous = index;
  }
  return indices.length;
}

function describeMatch(match: RewriteMatch, counts: RewriteCounts): string {
  let label: string;
  switch (match.action) {
    case 'map_local': label = '命中本地映射'; break;
    case 'redirect': label = '命中重定向'; break;
    case 'synthetic': label = '命中合成响应'; break;
    case 'retarget': label = '命中目标重写'; break;
    case 'ignored_retarget': label = '命中目标重写，已忽略'; break;
    case 'forward': label = '未命中本地映射或 URL 规则，原样转发'; break;
    default: throw new Error('invalid rewrite action');
  }
  if (match.action !== 'forward') {
    const total = match.action === 'map_local' ? counts.map_local : counts.url;
    if (match.index === undefined || moduleCount(match.index) >= total) throw new Error('invalid index');
    label += ` / 索引 ${match.index}（从 0 开始）`;
  } else if (match.index !== undefined) throw new Error('unexpected index');
  if (match.action === 'map_local' || match.action === 'redirect' || match.action === 'synthetic') {
    if (match.status === undefined || moduleCount(match.status) < 100 || match.status > 599 ||
        match.eligible !== undefined) throw new Error('invalid status');
    return `${label} / 状态码 ${match.status}`;
  }
  const eligible = match.eligible;
  if (!eligible || match.status !== undefined) throw new Error('invalid eligibility');
  const request = eligibleCount(eligible.request_headers, counts.header);
  const response = eligibleCount(eligible.response_headers, counts.header);
  const bodies = eligibleCount(eligible.response_bodies, counts.body);
  return `${label}\n可匹配：请求头 ${request} / 响应头 ${response} / 响应正文 ${bodies}`;
}

// A rewrite reply is independent of the library list. Only validated counts and fixed labels leave the worker.
export function reviewRewrites(url: string | null, revision: string, call: ModuleCall,
  encode: (s: string) => ArrayBuffer): string {
  try {
    const operation: RewriteOperation = { op: 'rewrite_inspect' };
    if (url !== null) {
      if (url.length > 8192 || !/^https?:\/\/[^/?#@]+(?:[/?#]|$)/.test(url) ||
          /[\\\s\x00-\x1f\x7f-\x9f]/.test(url) || encode(url).byteLength > 8192) {
        return '请输入单个不含用户信息的 HTTP 或 HTTPS 地址，最多 8192 字节。';
      }
      operation.op = 'rewrite_test';
      operation.url = url;
    }
    const bytes = encode(JSON.stringify(operation));
    let report: RewriteReport;
    try {
      report = JSON.parse(call(bytes, '')) as RewriteReport;
    } finally {
      new Uint8Array(bytes).fill(0);
    }
    if (report.status !== 'ok' || report.origin !== 'offline_profile' || report.applied !== false ||
        report.profile !== undefined || report.entries !== undefined || report.revision !== undefined ||
        (url === null) !== (report.match === undefined)) throw new Error('invalid rewrite report');
    const counts = report.counts;
    const summary = `离线检查，未生效 / 已启用 ${moduleCount(report.modules)} 个模块` +
      `\n本地映射 ${moduleCount(counts.map_local)} / URL ${moduleCount(counts.url)}` +
      ` / 头部 ${moduleCount(counts.header)} / 正文 ${moduleCount(counts.body)}`;
    const result = report.match === undefined ? summary : summary + '\n' + describeMatch(report.match, counts);
    const list = moduleReport(call(encode('{"op":"list"}'), ''), 'ok');
    if (!Array.isArray(list.entries) || list.entries.length > 64) throw new Error('invalid list');
    let enabled = 0;
    for (const entry of list.entries) {
      if (typeof entry.enabled !== 'boolean') throw new Error('invalid entry');
      if (entry.enabled) enabled++;
    }
    if (list.revision !== revision || report.modules !== enabled) return '模块库已变化，请重新读取后再检查。';
    return result;
  } catch {
    return url === null ? '重写检查失败，请重新读取模块库并检查已启用的模块。' :
      '试匹配失败，请检查地址和已启用的模块。';
  }
}

export class RewriteReview {
  message: string = '';
  pending: boolean = false;
  private generation: number = 0;

  clear(): void {
    this.generation++;
    this.message = '';
  }

  async run(check: () => Promise<string>): Promise<void> {
    if (this.pending) return;
    this.pending = true;
    this.message = '';
    const generation = this.generation;
    try {
      const result = await check();
      if (generation === this.generation) this.message = result;
    } catch {
      if (generation === this.generation) this.message = '无法检查，请重新打开当前配置和模块库。';
    } finally {
      this.pending = false;
    }
  }
}

// The token covers the exact operation, base, collection and rendered bytes. Do not rebuild
// the operation from editable fields on confirmation or keep private bytes in display rows.
export class ModuleReview {
  readonly preview: ModuleList;
  readonly render: boolean;
  private operation: ArrayBuffer;
  private call: ModuleCall;
  private encode: (s: string) => ArrayBuffer;
  private active: boolean = true;

  constructor(action: ModuleAction, current: ModuleList, call: ModuleCall, encode: (s: string) => ArrayBuffer) {
    this.call = call;
    this.encode = encode;
    this.render = action.op === 'render';
    this.operation = encode(JSON.stringify(action));
    if (this.operation.byteLength > 2097152) throw new Error('invalid module request');
    try {
      this.preview = moduleRows(moduleReport(call(this.operation, ''), 'preview'));
      // Reject an index selected before another writer reordered or replaced the collection.
      if (readModules(call, encode).revision !== current.revision) throw new Error('conflict');
    } catch (error) {
      this.cancel();
      throw error;
    }
  }

  cancel(): void {
    this.active = false;
    new Uint8Array(this.operation).fill(0);
  }

  private confirm(status: string): ModuleReport {
    if (!this.active) throw new Error('conflict');
    const result = moduleReport(this.call(this.operation, this.preview.revision), status);
    if (result.revision !== this.preview.revision) throw new Error('conflict');
    return result;
  }

  save(): ModuleList {
    if (this.render) throw new Error('invalid operation');
    try {
      this.confirm('saved');
      const saved = readModules(this.call, this.encode);
      if (JSON.stringify(saved.rows) !== JSON.stringify(this.preview.rows)) throw new Error('conflict');
      return saved;
    } finally {
      this.cancel();
    }
  }

  candidate(): ArrayBuffer {
    if (!this.render) throw new Error('invalid operation');
    const result = this.confirm('rendered');
    if (typeof result.profile !== 'string' || !result.profile.trim()) throw new Error('invalid candidate');
    const bytes = this.encode(result.profile);
    if (bytes.byteLength > 8388608) throw new Error('invalid candidate');
    return bytes;
  }

  saveCandidate(reviewed: ArrayBuffer, save: (bytes: ArrayBuffer) => void): void {
    try {
      const actual = this.candidate();
      if (!sameBytes(actual, reviewed)) throw new Error('conflict');
      save(actual);
    } finally {
      this.cancel();
    }
  }
}

interface SaveResult {
  status: string;
  revision: string;
}

export class ProfileSession {
  readonly data: ArrayBuffer;
  readonly sample: boolean;
  private revision: string = '';

  constructor(data: ArrayBuffer, sample: boolean) {
    this.data = data;
    this.sample = sample;
  }

  managed(): boolean {
    return this.revision !== '';
  }

  static reopen(data: ArrayBuffer, digest: (bytes: ArrayBuffer) => string,
    read: () => ArrayBuffer, offline: () => boolean): ProfileSession {
    const revision = digest(data);
    if (!/^[0-9a-f]{64}$/.test(revision) || !sameBytes(data, read()) || !offline()) {
      throw new Error('stale copy');
    }
    const session = new ProfileSession(data, false);
    session.revision = revision;
    return session;
  }

  // An editor opens on the saved bytes, never on a session that predates an external replacement.
  refreshed(read: () => ArrayBuffer, digest: (bytes: ArrayBuffer) => string, offline: () => boolean): ProfileSession {
    if (this.sample) return this;
    const data = read();
    if (sameBytes(data, this.data)) return this;
    return this.managed() ? ProfileSession.reopen(data, digest, read, offline) : new ProfileSession(data, false);
  }

  save(candidate: ArrayBuffer, confirmed: boolean, offline: () => boolean,
    write: (data: ArrayBuffer, expected: string) => string): ProfileSession {
    if (!confirmed) return this;
    if (this.sample || (this.managed() ? sameBytes(candidate, this.data) : candidate !== this.data) ||
        !offline()) throw new Error('invalid save');
    const result = JSON.parse(write(candidate, this.revision)) as SaveResult;
    if (result.status === 'conflict' || result.status === 'busy') throw new Error('save ' + result.status);
    if (result.status !== 'saved' || typeof result.revision !== 'string' ||
        !/^[0-9a-f]{64}$/.test(result.revision)) throw new Error('save failed');
    // Creating a copy never grants an external session update rights.
    if (!this.managed()) return this;
    const updated = new ProfileSession(candidate, false);
    updated.revision = result.revision;
    return updated;
  }
}

// What the editor tells the user when a confirmed draft was not written.
export function editFailure(error: Error, managed: boolean): string {
  switch (error.message) {
    case 'stale source':
    case 'save conflict':
      return '草稿未保存。已保存的配置在编辑期间被外部替换，新内容未被覆盖。请点「保留原配置」放弃这份草稿，再重新打开「编辑源文本」读取最新内容。';
    case 'save busy':
      return '草稿未保存。另一项保存正在进行，请稍后再确认。';
    default:
      return managed ? '版本冲突或保存失败，已保留草稿与原会话。' : '无法应用，请检查连接状态和本地配置。';
  }
}

interface DraftChange {
  before: string;
  after: string;
}

export class SourceEdit {
  private base: ArrayBuffer;
  private sample: boolean;
  private candidate: ArrayBuffer | null = null;
  private change: DraftChange | null = null;
  private revision: number = 0;
  private pageText: string = '';
  private paths: string[] = [];
  private ruleTotal: number = -1;
  private ruleOffset: number = 0;
  private ruleSpans: Span[] = [];

  constructor(base: ArrayBuffer, sample: boolean) {
    if (base.byteLength > EDIT_LIMIT) throw new Error('size');
    this.base = base;
    this.sample = sample;
  }

  invalidate(): void {
    this.candidate = null;
    this.clearPage();
  }

  // Keep one transition per editor, not per field page. Text input can be
  // temporarily invalid (including an empty draft) and must still be reversible.
  replaceDraft(before: string, after: string): void {
    if (before === after) return;
    this.invalidate();
    this.change = { before: before, after: after };
  }

  private checkSource(offline: boolean, current: ArrayBuffer | undefined, read: () => ArrayBuffer): void {
    if (!offline || current !== this.base) throw new Error('stale edit');
    if (!this.sample && !sameBytes(this.base, read())) throw new Error('stale source');
  }

  undoDraft(text: string, offline: boolean, current: ArrayBuffer | undefined, read: () => ArrayBuffer): string {
    const change = this.change;
    const revision = this.revision;
    if (!change || text !== change.after) throw new Error('stale undo');
    this.checkSource(offline, current, read);
    if (revision !== this.revision || this.change !== change) throw new Error('stale undo');
    this.invalidate();
    this.change = null;
    return change.before;
  }

  clearPage(): void {
    this.revision++;
    this.pageText = '';
    this.paths = [];
    this.ruleTotal = -1;
    this.ruleSpans = [];
  }

  page(text: string, offset: number, encode: (s: string) => ArrayBuffer, decode: (b: ArrayBuffer) => string,
    request: (draft: ArrayBuffer, offset: number) => string): FieldPage {
    this.clearPage();
    const revision = this.revision;
    if (!text.length || text.length > EDIT_LIMIT || !Number.isInteger(offset) || offset < 0 ||
        offset > EDIT_LIMIT || offset % PAGE_SIZE !== 0) throw new Error('invalid page');
    const draft = encode(text);
    if (draft.byteLength > EDIT_LIMIT || decode(draft) !== text) throw new Error('encoding');
    const page = readFieldPage(request(draft, offset), offset);
    if (revision !== this.revision) throw new Error('stale page');
    this.pageText = text;
    this.paths = page.fields.map((field: EditField): string => field.path);
    return page;
  }

  rulePage(text: string, offset: number, encode: (s: string) => ArrayBuffer, decode: (b: ArrayBuffer) => string,
    request: PatchRequest): FieldPage {
    this.invalidate();
    const revision = this.revision;
    if (!text.length || text.length > EDIT_LIMIT || !Number.isInteger(offset) || offset < 0 ||
        offset > EDIT_LIMIT || offset % PAGE_SIZE !== 0) throw new Error('invalid page');
    const draft = encode(text);
    if (draft.byteLength > EDIT_LIMIT || decode(draft) !== text) throw new Error('encoding');
    const page = JSON.parse(request(draft, encode('rule.list'), encode(String(offset)))) as RulePage;
    if (revision !== this.revision) throw new Error('stale page');
    if (!Number.isInteger(page.total) || page.total > draft.byteLength || page.total < offset ||
        (offset > 0 && offset === page.total) || !Array.isArray(page.rules) ||
        page.rules.length !== Math.min(PAGE_SIZE, page.total - offset) ||
        page.next !== (offset + PAGE_SIZE < page.total ? offset + PAGE_SIZE : null)) throw new Error('invalid page');
    const source = new Uint8Array(draft);
    const fields: EditField[] = [];
    let last = 0;
    for (const span of page.rules) {
      checkedSpan(source, span);
      if (span.start < last || span.end === span.start) throw new Error('invalid range');
      const rule = decode(draft.slice(span.start, span.end));
      if (/[\x00-\x1f\x7f-\x9f]/.test(rule)) throw new Error('invalid rule');
      const item = fieldInfo(`rule.${offset + fields.length}`);
      item.rule = rule;
      fields.push(item);
      last = span.end;
    }
    this.pageText = text;
    this.ruleOffset = offset;
    this.ruleTotal = page.total;
    this.ruleSpans = page.rules;
    this.paths = fields.map((field: EditField): string => field.path);
    if (page.next === null) fields.push({ path: `rule.${page.total}`, kind: 'append', label: '在末尾添加规则' });
    return { fields: fields, total: page.total, next: page.next };
  }

  changeRule(text: string, index: number, action: string, value: string, encode: (s: string) => ArrayBuffer,
    decode: (b: ArrayBuffer) => string, request: PatchRequest): string {
    this.candidate = null;
    const revision = this.revision;
    const append = action === 'insert' && index === this.ruleTotal && index === this.ruleOffset + this.ruleSpans.length;
    if (this.ruleTotal < 0 || this.pageText !== text || !Number.isInteger(index) ||
        (!append && !this.paths.includes(`rule.${index}`))) throw new Error('stale page');
    if (action === 'move') {
      const to = Number(value);
      if (!Number.isInteger(to) || String(to) !== value || to < 0 || to >= this.ruleTotal || to === index) {
        throw new Error('invalid destination');
      }
    } else if (action === 'insert') {
      if (value.length > 1024 || !validScalar(`rule.${index}`, value)) throw new Error('invalid rule');
    } else if (action !== 'delete' || value !== 'delete') throw new Error('invalid operation');
    const input = encode(value);
    if (input.byteLength > 1024 || decode(input) !== value) throw new Error('invalid rule');
    const draft = encode(text);
    const plan = JSON.parse(request(draft, encode(`rule.${action}.${index}`), input)) as RulePatch;
    if (revision !== this.revision) throw new Error('stale page');
    const selected = this.ruleSpans[index - this.ruleOffset];
    if (!append && (plan.start > selected.start || (action === 'insert' ? plan.end > selected.start :
        plan.end < selected.end))) throw new Error('invalid target');
    const result = spliceRule(draft, plan, action, value, encode, decode);
    this.clearPage();
    return result;
  }

  patch(text: string, key: string, value: string, encode: (s: string) => ArrayBuffer,
    decode: (b: ArrayBuffer) => string, request: PatchRequest): string {
    this.candidate = null;
    const revision = this.revision;
    if ((key.includes('.') || this.pageText.length > 0) && (this.pageText !== text || !this.paths.includes(key))) {
      throw new Error('stale page');
    }
    if (!text.length || text.length > EDIT_LIMIT || value.length > 1024 || !validScalar(key, value)) {
      throw new Error('invalid field');
    }
    const draft = encode(text);
    if (draft.byteLength > EDIT_LIMIT || decode(draft) !== text) throw new Error('encoding');
    const replacement = encode(value);
    if (!replacement.byteLength || replacement.byteLength > 1024 || decode(replacement) !== value) {
      throw new Error('invalid replacement');
    }
    const result = JSON.parse(request(draft, encode(key), replacement)) as ScalarPatch;
    if (revision !== this.revision) throw new Error('stale page');
    const start = result.start;
    const end = result.end;
    if (result.replacement !== value || !Number.isInteger(start) || !Number.isInteger(end) ||
        start < 0 || end <= start || end > draft.byteLength) throw new Error('invalid range');
    if (this.ruleTotal >= 0) {
      const span = this.ruleSpans[this.paths.indexOf(key)];
      if (start !== span.start || end !== span.end) throw new Error('invalid target');
    }
    const old = decode(draft.slice(start, end));
    if ((!key.includes('.') && !validScalar(key, old)) || /[\r\n]/.test(old) || old === value) {
      throw new Error('invalid scalar');
    }
    const size = draft.byteLength - (end - start) + replacement.byteLength;
    if (size > EDIT_LIMIT) throw new Error('size');
    const bytes = new Uint8Array(size);
    bytes.set(new Uint8Array(draft, 0, start));
    bytes.set(new Uint8Array(replacement), start);
    bytes.set(new Uint8Array(draft, end), start + replacement.byteLength);
    const updated = decode(bytes.buffer);
    if (!sameBytes(bytes.buffer, encode(updated))) throw new Error('encoding');
    this.clearPage();
    return updated;
  }

  preview(data: ArrayBuffer, compare: (a: ArrayBuffer, b: ArrayBuffer) => string): string {
    this.invalidate();
    const revision = this.revision;
    if (!data.byteLength || data.byteLength > EDIT_LIMIT || sameBytes(this.base, data)) {
      throw new Error('invalid draft');
    }
    const summary = SourceEdit.describe(compare(this.base, data), this.base, data);
    if (revision !== this.revision) throw new Error('stale edit');
    this.candidate = data;
    return summary;
  }

  static describe(json: string, before: ArrayBuffer, after: ArrayBuffer): string {
    const result = JSON.parse(json) as Comparison;
    if (result.origin !== 'offline_profile' || result.status !== 'ok' ||
        (result.schema_version !== 2 && result.schema_version !== 3)) throw new Error('invalid diff');
    if (!validScalar('mode', result.old_mode) || !validScalar('mode', result.new_mode) ||
        !Number.isSafeInteger(result.rules.old_count) || !Number.isSafeInteger(result.rules.new_count) ||
        result.rules.old_count < 0 || result.rules.new_count < 0) {
      throw new Error('invalid diff');
    }
    let summary = sourceSummary(result.source_range, before, after) +
      `\n路由模式：${routingLabel(result.old_mode)} → ${routingLabel(result.new_mode)}` +
      ` │ 规则数：${result.rules.old_count} → ${result.rules.new_count}`;
    summary += ruleChange(result.rules);
    summary += changeSummary('策略组', result.groups) + changeSummary('节点', result.nodes);
    const changes = result.setting_changes;
    if (changes !== undefined) {
      if (!changes || typeof changes !== 'object' || Array.isArray(changes)) throw new Error('invalid diff');
      for (const key of ['mixed-port', 'allow-lan', 'ipv6', 'log-level', 'dns.enable', 'dns.ipv6', 'dns.enhanced-mode']) {
        const pair = changes[key];
        if (pair === undefined) continue;
        if (!Array.isArray(pair) || pair.length !== 2) throw new Error('invalid diff');
        for (const scalar of pair) {
          if (typeof scalar !== 'string' || (!validScalar(key, scalar) && !(key === 'mixed-port' && scalar === '0') &&
              !(key === 'log-level' && scalar === 'unknown'))) {
            throw new Error('invalid diff');
          }
        }
        if (pair[0] !== pair[1]) summary += `\n${key}  ${pair[0]} → ${pair[1]}`;
        else if (key === 'log-level' && pair[0] === 'unknown') summary += '\nlog-level  未识别的级别有变化';
      }
    }
    return summary;
  }

  resolve(apply: boolean, offline: boolean, current: ArrayBuffer | undefined,
    read: () => ArrayBuffer, publish: (data: ArrayBuffer, save: boolean) => void): void {
    if (apply) {
      const candidate = this.candidate;
      const revision = this.revision;
      if (!candidate) throw new Error('stale edit');
      this.checkSource(offline, current, read);
      if (revision !== this.revision || candidate !== this.candidate) throw new Error('stale edit');
      publish(candidate, !this.sample);
    }
    this.change = null;
    this.invalidate();
  }
}
