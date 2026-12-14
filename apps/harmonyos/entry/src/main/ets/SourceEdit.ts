export const EDIT_LIMIT = 256 * 1024;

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

  preview(data: ArrayBuffer, compare: (a: ArrayBuffer, b: ArrayBuffer) => string): string {
    this.candidate = null;
    if (!data.byteLength || data.byteLength > EDIT_LIMIT || sameBytes(this.base, data)) {
      throw new Error('invalid draft');
    }
    const result = JSON.parse(compare(this.base, data)) as Comparison;
    if (result.origin !== 'offline_profile' || result.status !== 'ok' ||
        (result.schema_version !== 2 && result.schema_version !== 3)) throw new Error('invalid diff');
    const summary = `模式 ${result.old_mode} → ${result.new_mode} · 规则 ${result.rules.old_count} → ${result.rules.new_count}`;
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
