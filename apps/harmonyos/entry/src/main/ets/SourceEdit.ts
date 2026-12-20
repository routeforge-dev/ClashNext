export const EDIT_LIMIT = 256 * 1024;
export const PAGE_SIZE = 32;

export interface EditField {
  path: string;
  kind: string;
  label: string;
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
    case 'dns.enhanced-mode': return { path: path, kind: 'dns-mode', label: 'DNS 增强模式' };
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

interface ScalarPatch {
  start: number;
  end: number;
  replacement: string;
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
}

interface Comparison {
  schema_version: number;
  origin: string;
  status: string;
  old_mode: string;
  new_mode: string;
  rules: RuleCounts;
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

export class SourceEdit {
  private base: ArrayBuffer;
  private sample: boolean;
  private candidate: ArrayBuffer | null = null;
  private revision: number = 0;
  private pageText: string = '';
  private paths: string[] = [];

  constructor(base: ArrayBuffer, sample: boolean) {
    if (base.byteLength > EDIT_LIMIT) throw new Error('size');
    this.base = base;
    this.sample = sample;
  }

  invalidate(): void {
    this.candidate = null;
    this.clearPage();
  }

  clearPage(): void {
    this.revision++;
    this.pageText = '';
    this.paths = [];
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

  patch(text: string, key: string, value: string, encode: (s: string) => ArrayBuffer,
    decode: (b: ArrayBuffer) => string,
    request: (draft: ArrayBuffer, field: ArrayBuffer, scalar: ArrayBuffer) => string): string {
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
    const summary = SourceEdit.describe(compare(this.base, data));
    if (revision !== this.revision) throw new Error('stale edit');
    this.candidate = data;
    return summary;
  }

  static describe(json: string): string {
    const result = JSON.parse(json) as Comparison;
    if (result.origin !== 'offline_profile' || result.status !== 'ok' ||
        (result.schema_version !== 2 && result.schema_version !== 3)) throw new Error('invalid diff');
    if (!validScalar('mode', result.old_mode) || !validScalar('mode', result.new_mode) ||
        !Number.isSafeInteger(result.rules.old_count) || !Number.isSafeInteger(result.rules.new_count)) {
      throw new Error('invalid diff');
    }
    let summary = `模式 ${result.old_mode} → ${result.new_mode} · 规则 ${result.rules.old_count} → ${result.rules.new_count}`;
    const changes = result.setting_changes;
    if (changes !== undefined) {
      if (!changes || typeof changes !== 'object' || Array.isArray(changes)) throw new Error('invalid diff');
      for (const key of ['mixed-port', 'allow-lan', 'ipv6', 'log-level', 'dns.enable', 'dns.ipv6', 'dns.enhanced-mode']) {
        const pair = changes[key];
        if (pair === undefined) continue;
        if (!Array.isArray(pair) || pair.length !== 2) throw new Error('invalid diff');
        for (const scalar of pair) {
          if (typeof scalar !== 'string' || (!validScalar(key, scalar) && !(key === 'mixed-port' && scalar === '0'))) {
            throw new Error('invalid diff');
          }
        }
        if (pair[0] !== pair[1]) summary += `\n${key}  ${pair[0]} → ${pair[1]}`;
      }
    }
    return summary;
  }

  resolve(apply: boolean, offline: boolean, current: ArrayBuffer | undefined,
    read: () => ArrayBuffer, publish: (data: ArrayBuffer, save: boolean) => void): void {
    if (apply) {
      const candidate = this.candidate;
      const revision = this.revision;
      if (!offline || !candidate || current !== this.base) throw new Error('stale edit');
      if (!this.sample && !sameBytes(this.base, read())) throw new Error('stale source');
      if (revision !== this.revision || candidate !== this.candidate) throw new Error('stale edit');
      publish(candidate, !this.sample);
    }
    this.invalidate();
  }
}
