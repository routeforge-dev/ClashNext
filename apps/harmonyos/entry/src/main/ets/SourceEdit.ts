export const EDIT_LIMIT = 256 * 1024;

interface ScalarPatch {
  start: number;
  end: number;
  replacement: string;
}

function validScalar(key: string, value: string): boolean {
  if (key === 'mixed-port') return /^[1-9][0-9]{0,4}$/.test(value) && Number(value) <= 65535;
  if (key === 'mode') return ['rule', 'global', 'direct'].includes(value);
  if (key === 'ipv6' || key === 'allow-lan') return value === 'true' || value === 'false';
  return key === 'log-level' && ['debug', 'info', 'warning', 'error', 'silent'].includes(value);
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

export function sameBytes(a: ArrayBuffer, b: ArrayBuffer): boolean {
  if (a.byteLength !== b.byteLength) return false;
  const left = new Uint8Array(a);
  const right = new Uint8Array(b);
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) return false;
  }
  return true;
}

export class SourceEdit {
  private base: ArrayBuffer;
  private sample: boolean;
  private candidate: ArrayBuffer | null = null;

  constructor(base: ArrayBuffer, sample: boolean) {
    if (base.byteLength > EDIT_LIMIT) throw new Error('size');
    this.base = base;
    this.sample = sample;
  }

  invalidate(): void {
    this.candidate = null;
  }

  patch(text: string, key: string, value: string, encode: (s: string) => ArrayBuffer,
    decode: (b: ArrayBuffer) => string,
    request: (draft: ArrayBuffer, field: ArrayBuffer, scalar: ArrayBuffer) => string): string {
    this.invalidate();
    if (!text.length || text.length > EDIT_LIMIT || !validScalar(key, value)) throw new Error('invalid field');
    const draft = encode(text);
    if (draft.byteLength > EDIT_LIMIT || decode(draft) !== text) throw new Error('encoding');
    const replacement = encode(value);
    const result = JSON.parse(request(draft, encode(key), replacement)) as ScalarPatch;
    const start = result.start;
    const end = result.end;
    if (result.replacement !== value || !Number.isInteger(start) || !Number.isInteger(end) ||
        start < 0 || end <= start || end > draft.byteLength || end - start > 16) throw new Error('invalid range');
    const old = decode(draft.slice(start, end));
    if (!validScalar(key, old) || old === value) throw new Error('invalid scalar');
    const size = draft.byteLength - (end - start) + replacement.byteLength;
    if (size > EDIT_LIMIT) throw new Error('size');
    const bytes = new Uint8Array(size);
    bytes.set(new Uint8Array(draft, 0, start));
    bytes.set(new Uint8Array(replacement), start);
    bytes.set(new Uint8Array(draft, end), start + replacement.byteLength);
    const updated = decode(bytes.buffer);
    if (!sameBytes(bytes.buffer, encode(updated))) throw new Error('encoding');
    return updated;
  }

  preview(data: ArrayBuffer, compare: (a: ArrayBuffer, b: ArrayBuffer) => string): string {
    this.candidate = null;
    if (!data.byteLength || data.byteLength > EDIT_LIMIT || sameBytes(this.base, data)) {
      throw new Error('invalid draft');
    }
    const result = JSON.parse(compare(this.base, data)) as Comparison;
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
      for (const key of ['mixed-port', 'allow-lan', 'ipv6', 'log-level']) {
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
    this.candidate = data;
    return summary;
  }

  resolve(apply: boolean, offline: boolean, current: ArrayBuffer | undefined,
    read: () => ArrayBuffer, publish: (data: ArrayBuffer, save: boolean) => void): void {
    if (apply) {
      if (!offline || !this.candidate || current !== this.base ||
          (!this.sample && !sameBytes(this.base, read()))) throw new Error('stale edit');
      publish(this.candidate, !this.sample);
    }
    this.candidate = null;
  }
}
