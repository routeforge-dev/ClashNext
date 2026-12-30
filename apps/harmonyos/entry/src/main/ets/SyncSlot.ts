// A slot contains one selected YAML, never a composed runtime. The Rust transport
// sees only a disposable directory; even its backup/conflict files stay there.
const YAML = '/profile.yaml';
const STATE = YAML + '.sync.json';
const PREVIOUS = YAML + '.bak';
const HEAD = '/current';
const LIMIT = 8 * 1024 * 1024;

export interface SyncFiles {
  exists(path: string): boolean;
  directory(path: string): void;
  create(path: string): void;
  discard(path: string): void;
  replace(path: string, data: ArrayBuffer | string): void;
  read(path: string, limit: number): ArrayBuffer;
  text(data: ArrayBuffer): string;
  digest(data: ArrayBuffer): string;
  unique(): string;
  locked(root: string, write: () => void): void;
}

// Only the in-memory form owns these values. An account edit invalidates
// both secrets, even if a user subsequently types the original account again.
export class SyncCredentials {
  user: string = '';
  secret: string = '';
  password: string = '';

  setUser(value: string): void {
    if (this.user === value) return;
    this.clear();
    this.user = value;
  }

  clear(): void {
    this.user = '';
    this.secret = '';
    this.password = '';
  }
}

interface NativeReply {
  status?: string;
  error?: string;
  code?: string;
}

// Never propagate an exception, provider response or unrecognised text to the UI.
export function syncStatus(json: string): string {
  const reply = JSON.parse(json) as NativeReply;
  if (reply.code === 'access_denied') return 'access_denied';
  if (reply.error !== undefined) return reply.error === 'busy' ? 'busy' : 'failed';
  const status = reply.status ?? '';
  return ['unchanged', 'local_changed', 'remote_changed', 'conflict', 'pushed', 'pulled'].includes(status) ? status : 'failed';
}

interface Baseline {
  local_sha256: string;
}

interface Version {
  dir: string;
  data?: ArrayBuffer;
  state?: ArrayBuffer;
  revision: string;
  baseline: string;
}

export interface SyncOutcome {
  status: string;
  local?: ArrayBuffer;
  candidate?: ArrayBuffer;
}

type Transfer = (dir: string, action: string) => Promise<string>;

export class SyncSlot {
  private readonly io: SyncFiles;
  private readonly root: string;
  private readonly cache: string;
  private original?: Version;
  private remote?: Version;
  private pending?: SyncOutcome;
  private cancelled: boolean = false;
  private denied: boolean = false;

  accessDenied(): boolean { return this.denied; }

  constructor(io: SyncFiles, files: string, cache: string, slot: string) {
    if (!/^[a-z0-9_-]{1,48}$/.test(slot)) throw new Error('invalid slot');
    this.io = io;
    this.root = files + '/sync-' + slot;
    this.cache = cache;
  }

  // Existing managed copies are read in place until the first reviewed replacement.
  directory(): string {
    if (!this.io.exists(this.root)) return this.root;
    this.io.directory(this.root);
    if (!this.io.exists(this.root + HEAD)) return this.root;
    const id = this.io.text(this.io.read(this.root + HEAD, 36));
    if (!/^[a-f0-9-]{36}$/i.test(id)) throw new Error('invalid generation');
    const dir = this.root + '/' + id;
    this.io.directory(dir);
    return dir;
  }

  edit(save: (dir: string) => string): string {
    let result = '';
    this.io.locked(this.root, (): void => { result = save(this.directory()); });
    return result;
  }

  cancel(): void {
    this.cancelled = true;
    this.pending = undefined;
    this.original = undefined;
    this.remote = undefined;
  }

  private read(dir: string): Version {
    const data = this.io.exists(dir + YAML) ? this.io.read(dir + YAML, LIMIT) : undefined;
    const state = this.io.exists(dir + STATE) ? this.io.read(dir + STATE, 65536) : undefined;
    if ((!data && state) || (dir !== this.root && (!data || !state))) throw new Error('incomplete slot');
    return { dir: dir, data: data, state: state, revision: data ? this.io.digest(data) : '',
      baseline: state ? this.io.digest(state) : '' };
  }

  private check(current: () => boolean): void {
    const old = this.original;
    if (this.cancelled || !old || !current()) throw new Error('stale session');
    const now = this.read(this.directory());
    if (old.dir !== now.dir || old.revision !== now.revision || old.baseline !== now.baseline) {
      throw new Error('stale slot');
    }
  }

  private previous(old: Version): Version {
    if (!old.data || !old.state || (JSON.parse(this.io.text(old.state)) as Baseline).local_sha256 !== old.revision) {
      throw new Error('edited since adoption');
    }
    if (!this.io.exists(old.dir + PREVIOUS) || !this.io.exists(old.dir + '/undo')) throw new Error('no previous version');
    const data = this.io.read(old.dir + PREVIOUS, LIMIT);
    const revision = this.io.digest(data);
    const expected = this.io.text(this.io.read(old.dir + '/undo', 129));
    if (expected !== old.revision + ':' + revision) throw new Error('edited since adoption');
    return { dir: old.dir, data: data, revision: revision, state: old.state, baseline: old.baseline };
  }

  private async request(transfer: Transfer, dir: string, action: string): Promise<string> {
    const result = await transfer(dir, action);
    if (result === 'access_denied') {
      this.denied = true;
      this.cancel();
      throw new Error('storage access denied');
    }
    return result;
  }

  // Pulls only run against an unedited local base. A conflict comparison is a
  // separate authenticated pull into an empty directory and can never be adopted.
  private async stage(action: string, old: Version, transfer: Transfer, current: () => boolean): Promise<string> {
    this.remote = undefined;
    const dir = this.cache + '/review-' + this.io.unique();
    this.io.create(dir);
    try {
      if (action !== 'compare') {
        if (old.data) this.io.replace(dir + YAML, old.data);
        if (old.state) this.io.replace(dir + STATE, old.state);
      }
      if (action === 'pull' || action === 'status') {
        const status = await this.request(transfer, dir, 'status');
        if (!['remote_changed', 'local_changed', 'unchanged', 'conflict', 'busy', 'failed'].includes(status)) {
          throw new Error('unexpected status');
        }
        if (action === 'status' || (status !== 'remote_changed' && status !== 'unchanged')) return status;
        this.check(current);
      }
      const result = await this.request(transfer, dir, action === 'compare' ? 'pull' : action);
      if (result === 'conflict' || result === 'busy' || result === 'failed') return result;
      if (action === 'push' ? result !== 'pushed' && result !== 'unchanged' : result !== 'pulled') {
        throw new Error('unexpected result');
      }
      const version = this.read(dir);
      if (!version.state || (JSON.parse(this.io.text(version.state)) as Baseline).local_sha256 !== version.revision ||
          (action === 'push' && version.revision !== old.revision)) throw new Error('unverified snapshot');
      this.remote = version;
      return result;
    } finally {
      this.io.discard(dir);
    }
  }

  async begin(action: string, transfer: Transfer, current: () => boolean): Promise<SyncOutcome> {
    if (this.original || this.cancelled || !current() || !['status', 'push', 'pull', 'compare', 'undo'].includes(action)) {
      throw new Error('invalid operation');
    }
    const old = this.read(this.directory());
    this.original = old;
    if (action === 'push' && !old.data) throw new Error('missing profile');
    if (action === 'undo') {
      this.remote = this.previous(old);
    } else {
      const status = await this.stage(action, old, transfer, current);
      this.check(current);
      if (!this.remote) return { status: status };
      if (action === 'push') {
        this.publish(old, this.remote, current);
        return { status: status };
      }
    }
    const outcome: SyncOutcome = { status: action, local: old.data, candidate: this.remote.data };
    if (action !== 'compare') this.pending = outcome;
    return outcome;
  }

  async confirm(review: SyncOutcome, transfer: Transfer, current: () => boolean): Promise<void> {
    const old = this.original;
    const seen = this.remote;
    if (review !== this.pending || !old || !seen) throw new Error('expired review');
    this.pending = undefined;
    if (!review.candidate || this.io.digest(review.candidate) !== seen.revision ||
        (old.data && this.io.digest(old.data) !== old.revision)) throw new Error('stale review');
    this.check(current);
    if (review.status === 'undo') {
      // Consume the pair and restore the YAML with one pointer change. Re-editing
      // back to the downloaded bytes must not resurrect a spent confirmation.
      this.publish(old, seen, current, true);
      return;
    }
    const result = await this.stage('pull', old, transfer, current);
    const fresh = this.remote;
    if (result !== 'pulled' || !fresh || seen.revision !== fresh.revision || seen.baseline !== fresh.baseline) {
      throw new Error('remote changed');
    }
    this.publish(old, fresh, current);
  }

  private publish(old: Version, next: Version, current: () => boolean, undo: boolean = false): void {
    this.io.locked(this.root, (): void => {
      if (!next.state || !next.data) throw new Error('missing snapshot');
      if (undo && this.previous(old).revision !== next.revision) throw new Error('stale previous');
      if (next.revision === old.revision) {
        this.check(current);
        if (old.baseline !== next.baseline) this.io.replace(old.dir + STATE, next.state);
        return;
      }
      // One atomic pointer rename publishes the YAML, sidecar and undo pair together.
      const id = this.io.unique();
      const dir = this.root + '/' + id;
      this.io.create(dir);
      try {
        this.io.replace(dir + YAML, next.data);
        this.io.replace(dir + STATE, next.state);
        if (old.data && !undo) {
          this.io.replace(dir + PREVIOUS, old.data);
          this.io.replace(dir + '/undo', next.revision + ':' + old.revision);
        }
        this.check(current);
        this.io.replace(this.root + HEAD, id);
      } catch (error) {
        this.io.discard(dir);
        throw error;
      }
      if (old.dir !== this.root) this.io.discard(old.dir);
    });
  }
}
