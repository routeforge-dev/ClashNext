// Keep addresses, request objects and pending Clash bytes out of the view and the index.
export const SUBSCRIPTION_LIMIT = 8 * 1024 * 1024;
export const REFRESH_INTERVAL = 60 * 60 * 1000;
const MAX_SOURCES = 8;
const DIGEST = /^[0-9a-f]{64}$/;

export function checkAddress(address: string): void {
  // Require an unambiguous public DNS authority; tokens may occur in either path or query.
  if (address.length > 8192 || /[^\x21-\x7e]|[\\#]|%(?![0-9a-f]{2})/i.test(address)) throw new Error('address');
  const match = /^https:\/\/([a-z0-9.-]+)(?::443)?(?:[/?].*)?$/i.exec(address);
  if (!match || match[1].length > 253 || !/\.[a-z]{2,63}$/i.test(match[1]) ||
    /\.(local|localhost|internal|lan|home|arpa)$/i.test(match[1]) ||
    match[1].split('.').some((part: string): boolean => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))) {
    throw new Error('address');
  }
}

export class SubscriptionBody {
  private bytes: Uint8Array = new Uint8Array(0);
  private size: number = 0;

  append(chunk: ArrayBuffer): boolean {
    if (this.size < 0 || chunk.byteLength > SUBSCRIPTION_LIMIT - this.size) {
      this.size = -1;
      return false;
    }
    const end = this.size + chunk.byteLength;
    if (end > this.bytes.length) {
      const next = new Uint8Array(Math.min(SUBSCRIPTION_LIMIT, Math.max(end, 4096, this.bytes.length * 2)));
      next.set(this.bytes.subarray(0, this.size));
      this.bytes = next;
    }
    this.bytes.set(new Uint8Array(chunk), this.size);
    this.size = end;
    return true;
  }

  finish(status: number): ArrayBuffer {
    if (status !== 200 || this.size <= 0) throw new Error('response');
    return this.bytes.length === this.size ? this.bytes.buffer : this.bytes.buffer.slice(0, this.size);
  }
}

interface SourceRecord {
  scope: string;
  automatic: boolean;
  attempted: number;
  confirmed: string;
  previous: string;
  good: string;
}

export interface SubscriptionRow {
  scope: string;
  selected: boolean;
  secure: boolean;
  automatic: boolean;
  health: string;
  candidate: string;
  confirmed: string;
  previous: string;
  good: string;
}

export interface SubscriptionStore {
  index(): string;
  // Atomically replace the index and, on explicit confirmation only, the checked local import.
  save(expected: string, next: string, review?: SubscriptionReview): void;
  remember(scope: string, address: string): boolean;
  address(scope: string): string;
  forget(scope: string): void;
  read(scope: string, revision: string): ArrayBuffer;
  discard(scope: string, revision: string): void;
  digest(bytes: ArrayBuffer): string;
}

class Feed {
  record: SourceRecord;
  temporary: string = '';
  candidate: string = '';
  data: ArrayBuffer | null = null;
  health: string = '尚未刷新';

  constructor(record: SourceRecord) {
    this.record = record;
    if (record.confirmed) this.health = '可离线打开';
  }
}

export interface SubscriptionReview {
  scope: string;
  revision: string;
  data: ArrayBuffer;
  candidate: boolean;
}

export class Subscriptions {
  private store: SubscriptionStore;
  private index: string;
  private feeds: Feed[] = [];
  private selected: string = '';
  private review: SubscriptionReview | null = null;
  private downloading: Feed | null = null;
  private epoch: number = 0;
  private active: boolean = false;

  constructor(store: SubscriptionStore) {
    this.store = store;
    this.index = store.index();
    const records = JSON.parse(this.index) as SourceRecord[];
    if (!Array.isArray(records) || records.length > MAX_SOURCES) throw new Error('index');
    for (const record of records) {
      if (typeof record.scope !== 'string' || !DIGEST.test(record.scope) || this.find(record.scope) ||
          typeof record.automatic !== 'boolean' || !Number.isSafeInteger(record.attempted) || record.attempted < 0 ||
          [record.confirmed, record.previous, record.good].some((v: string): boolean =>
            typeof v !== 'string' || (v !== '' && !DIGEST.test(v)))) throw new Error('index');
      this.feeds.push(new Feed(record));
    }
    this.selected = records[0]?.scope ?? '';
  }

  private find(scope: string): Feed | undefined {
    return this.feeds.find((feed: Feed): boolean => feed.record.scope === scope);
  }

  private current(scope: string): Feed {
    const feed = this.find(scope);
    if (!this.active || !feed || scope !== this.selected) throw new Error('stale');
    return feed;
  }

  private persist(review?: SubscriptionReview): void {
    const records: SourceRecord[] = [];
    for (const feed of this.feeds) if (!feed.temporary) records.push(feed.record);
    const next = JSON.stringify(records);
    this.store.save(this.index, next, review);
    this.index = next;
  }

  rows(): SubscriptionRow[] {
    return this.feeds.map((feed: Feed): SubscriptionRow => {
      const r = feed.record;
      return { scope: r.scope, selected: this.selected === r.scope, secure: !feed.temporary,
        automatic: r.automatic, health: feed.health, candidate: feed.candidate,
        confirmed: r.confirmed, previous: r.previous, good: r.good };
    });
  }

  foreground(active: boolean): void {
    this.active = active;
    if (active) return;
    this.epoch++;
    this.review = null;
    for (let i = this.feeds.length - 1; i >= 0; i--) {
      const feed = this.feeds[i];
      if (!feed.temporary) continue;
      this.feeds.splice(i, 1);
      feed.temporary = '';
      this.prune(feed.record, null);
    }
    if (!this.find(this.selected)) this.selected = this.feeds[0]?.record.scope ?? '';
  }

  add(scope: string, address: string): void {
    checkAddress(address);
    if (!this.active || !DIGEST.test(scope) || this.find(scope) || this.feeds.length >= MAX_SOURCES) throw new Error('source');
    const feed = new Feed({ scope: scope, automatic: false, attempted: 0, confirmed: '', previous: '', good: '' });
    if (!this.store.remember(scope, address)) feed.temporary = address;
    this.feeds.push(feed);
    try {
      if (!feed.temporary) this.persist();
    } catch {
      this.feeds.pop();
      this.store.forget(scope);
      throw new Error('index');
    }
    this.select(scope);
  }

  select(scope: string): void {
    if (!this.active || !this.find(scope)) throw new Error('source');
    this.review = null;
    this.selected = scope;
  }

  remove(scope: string): void {
    const feed = this.current(scope);
    const at = this.feeds.indexOf(feed);
    this.feeds.splice(at, 1);
    try {
      if (!feed.temporary) {
        this.persist();
        this.store.forget(scope);
      }
    } catch {
      this.feeds.splice(at, 0, feed);
      this.persist();
      throw new Error('remove');
    }
    this.review = null;
    feed.temporary = '';
    this.selected = this.feeds[0]?.record.scope ?? '';
    this.prune(feed.record, null);
  }

  toggle(scope: string): void {
    const feed = this.current(scope);
    feed.record.automatic = !feed.record.automatic;
    try { if (!feed.temporary) this.persist(); } catch {
      feed.record.automatic = !feed.record.automatic;
      throw new Error('index');
    }
  }

  due(now: number): string {
    if (!this.active || this.downloading || this.review) return '';
    for (const feed of this.feeds) {
      if (feed.record.automatic && now - feed.record.attempted >= REFRESH_INTERVAL) return feed.record.scope;
    }
    return '';
  }

  busy(scope: string = ''): boolean {
    return !!this.downloading && (!scope || this.downloading.record.scope === scope);
  }

  async refresh(scope: string, now: number, automatic: boolean, fetch: (url: string) => Promise<ArrayBuffer>,
    inspect: (data: ArrayBuffer) => void): Promise<void> {
    const feed = this.find(scope);
    if (!this.active || !feed || this.downloading || (automatic ? this.due(now) !== scope : this.selected !== scope)) return;
    if (this.review?.scope === scope) this.review = null;
    const epoch = this.epoch;
    this.downloading = feed;
    feed.record.attempted = now;
    feed.health = '正在刷新';
    let failure = '无法保存刷新时间';
    try {
      if (!feed.temporary) this.persist();
      failure = '地址不可用，请解锁后重试';
      const address = feed.temporary || this.store.address(scope);
      checkAddress(address);
      failure = '下载失败，请检查网络、地址和文件大小';
      const data = await fetch(address);
      if (epoch !== this.epoch || this.find(scope) !== feed || (automatic && !feed.record.automatic)) {
        feed.health = '刷新已取消';
        return;
      }
      if (!data.byteLength || data.byteLength > SUBSCRIPTION_LIMIT) throw new Error('size');
      failure = 'Clash 配置校验失败';
      inspect(data);
      const revision = this.store.digest(data);
      if (!DIGEST.test(revision)) throw new Error('digest');
      let intact = false;
      if (revision === feed.record.confirmed) {
        try { intact = this.store.digest(this.store.read(scope, revision)) === revision; } catch {
          // A new explicit review can restore a damaged or missing private copy.
        }
      }
      feed.candidate = intact ? '' : revision;
      feed.data = feed.candidate ? data : null;
      feed.health = feed.candidate ? '校验通过，待审阅' : '与已确认版本一致';
    } catch {
      feed.health = epoch === this.epoch ? failure : '刷新已取消';
    } finally {
      this.downloading = null;
    }
  }

  begin(scope: string, revision: string, candidate: boolean): SubscriptionReview {
    this.review = null;
    const feed = this.current(scope);
    const r = feed.record;
    if (this.downloading === feed || !revision || (candidate ? revision !== feed.candidate :
      ![r.confirmed, r.previous, r.good].includes(revision))) throw new Error('stale');
    const data = candidate ? feed.data : this.store.read(scope, revision);
    if (!data || this.store.digest(data) !== revision) throw new Error('stale');
    this.review = { scope: scope, revision: revision, data: data, candidate: candidate };
    return this.review;
  }

  cancel(review: SubscriptionReview, rejected: boolean = false): void {
    if (this.review !== review) return;
    this.review = null;
    if (rejected) this.current(review.scope).health = '无法恢复配置或手选策略';
  }

  confirm(review: SubscriptionReview, validate: () => void): void {
    if (this.review !== review) throw new Error('stale');
    this.review = null;
    const feed = this.current(review.scope);
    const old = feed.record;
    try {
      if (this.store.digest(review.data) !== review.revision || (!review.candidate &&
        this.store.digest(this.store.read(old.scope, review.revision)) !== review.revision)) throw new Error('changed');
      validate();
      feed.record = { scope: old.scope, automatic: old.automatic, attempted: old.attempted, confirmed: review.revision,
        previous: old.confirmed === review.revision ? old.previous : old.confirmed, good: old.good };
      this.persist(review);
    } catch {
      feed.record = old;
      feed.health = '未应用，请重新审阅配置和策略';
      throw new Error('apply');
    }
    if (review.candidate) {
      feed.data = null;
      feed.candidate = '';
    }
    feed.health = '已导入，待连接验证';
    this.prune(old, feed.record);
  }

  // An import or VPN start request is not evidence of a working version.
  observed(scope: string, revision: string): boolean {
    const feed = this.find(scope);
    if (!feed || !revision || feed.record.confirmed !== revision || feed.record.good === revision) return false;
    const r = feed.record;
    const old = r.good;
    r.good = revision;
    try { if (!feed.temporary) this.persist(); } catch {
      r.good = old;
      return false;
    }
    if (old && old !== r.previous) this.store.discard(scope, old);
    if (feed.health === '已导入，待连接验证') feed.health = '已验证连接';
    return true;
  }

  private prune(old: SourceRecord, next: SourceRecord | null): void {
    const keep = next ? [next.confirmed, next.previous, next.good] : [];
    for (const revision of [old.previous, old.confirmed, old.good]) {
      if (revision && !keep.includes(revision)) this.store.discard(old.scope, revision);
    }
  }
}
