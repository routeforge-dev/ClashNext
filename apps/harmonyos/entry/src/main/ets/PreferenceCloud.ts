import type { DnsSettings, PreferenceState, SettingsPreview } from './DnsSettings';
import type { PreferenceDocuments, PreferenceReview } from './BackupDocuments';
import type { SyncCredentials } from './SyncSlot';

interface SyncRequest {
  action: string;
  provider: string;
  endpoint: string;
  username: string;
  secret: string;
  password: string;
  region: string;
  bucket: string;
  key: string;
  path_style: boolean;
}

// The two forms share formatting, never a destination or a default object key.
export class SyncTarget {
  s3: boolean = false;
  endpoint: string = '';
  region: string = '';
  bucket: string = '';
  objectKey: string = '';
  pathStyle: boolean = false;

  valid(auth: SyncCredentials): boolean {
    const endpoint = this.endpoint.trim();
    return endpoint.startsWith('https://') && !/[@?#\\\s]/.test(endpoint) && !!auth.user && !!auth.secret && !!auth.password &&
      (!this.s3 || (!!this.region.trim() && !!this.bucket.trim() && !!this.objectKey.trim()));
  }

  request(action: string, auth: SyncCredentials): SyncRequest {
    return { action: action, provider: this.s3 ? 's3' : 'webdav', endpoint: this.endpoint.trim(),
      username: auth.user, secret: auth.secret, password: auth.password,
      region: this.s3 ? this.region.trim() : '', bucket: this.s3 ? this.bucket.trim() : '',
      key: this.s3 ? this.objectKey.trim() : '', path_style: this.s3 && this.pathStyle };
  }

  label(): string {
    const host = this.endpoint.trim().split('/')[2].split(':')[0];
    const suffix = host.slice(host.lastIndexOf('.') + 1);
    const masked = /^[a-z0-9-]+\.[a-z0-9.-]+$/i.test(host) && /^[a-z]{2,12}$/i.test(suffix) ?
      host.charAt(0) + '….' + suffix : '…';
    return (this.s3 ? 'S3' : 'WebDAV') + ' / ' + masked;
  }
}

export interface CloudInput {
  target: SyncTarget;
  auth: SyncCredentials;
  keys: string[];
  state: PreferenceState;
  source: string;
  session: string;
  vpn: string;
}

interface Transfer {
  storage: SyncRequest;
  selection: string[];
  local: string;
  context: string;
  expect_revision?: string;
}

interface Reply {
  status?: string;
  error?: string;
  code?: string;
  revision?: string;
  before?: Record<string, string | boolean>;
  selected?: Record<string, string | boolean>;
  changed?: boolean;
  applied?: boolean;
}

interface Receipt {
  reply: Reply;
  input: CloudInput;
}

export interface CloudReview {
  readonly push: boolean;
  readonly target: string;
  readonly before: string;
  readonly selected: string;
  readonly expires: number;
  readonly local?: PreferenceReview;
}

// Only canonical, validated portable values reach the review. A fresh push has no remote values yet.
function subset(settings: DnsSettings, keys: string[], values: Record<string, string | boolean> | undefined,
  sparse: boolean): string {
  if (!values) throw new Error('missing values');
  return settings.withPreferences(keys, JSON.stringify(values), sparse).preferences(keys, !sparse);
}

// One instance per approval. The worker gets a projection, not the session, settings file or profile.
export class PreferenceCloud {
  private revision: string = '';
  private binding: string = '';
  private pending?: CloudReview;
  private cancelled: boolean = false;
  private readonly read: () => CloudInput;
  private readonly digest: (text: string) => string;
  private readonly send: (request: string) => Promise<string>;
  private readonly documents: PreferenceDocuments;

  constructor(read: () => CloudInput, digest: (text: string) => string, send: (request: string) => Promise<string>,
    documents: PreferenceDocuments) {
    this.read = read;
    this.digest = digest;
    this.send = send;
    this.documents = documents;
  }

  cancel(): void {
    this.cancelled = true;
    this.pending = undefined;
    this.binding = '';
    this.revision = '';
  }

  private request(push: boolean, input: CloudInput): Transfer {
    if (!input.target.valid(input.auth)) throw new Error('incomplete target');
    const request: Transfer = { storage: input.target.request(push ? 'push' : 'pull', input.auth),
      selection: input.keys, local: input.state.settings.preferences(input.keys, push),
      context: this.digest(JSON.stringify([input.source, input.session, input.vpn, input.state.revision || 'absent'])) };
    // Private comparison only. Never send the credential-dependent digest as context.
    const binding = this.digest(JSON.stringify(request));
    if (this.binding && this.binding !== binding) throw new Error('changed inputs');
    this.binding = binding;
    return request;
  }

  private async exchange(push: boolean, revision: string): Promise<Receipt> {
    if (this.cancelled) throw new Error('cancelled');
    const initial = this.read();
    const request = this.request(push, initial);
    if (revision) request.expect_revision = revision;
    const raw = await this.send(JSON.stringify(request));
    if (this.cancelled) throw new Error('cancelled');
    const reply = JSON.parse(raw) as Reply;
    if (reply.code === 'access_denied') {
      initial.auth.clear();
      this.cancel();
      throw new Error('access_denied');
    }
    if (reply.error !== undefined || reply.code !== undefined || reply.applied !== false || JSON.stringify(reply) !== raw) {
      throw new Error('invalid result');
    }
    const input = this.read();
    this.request(push, input);
    return { reply: reply, input: input };
  }

  async preview(push: boolean, preview: (settings: DnsSettings) => SettingsPreview): Promise<CloudReview | undefined> {
    if (this.binding) throw new Error('already requested');
    const receipt = await this.exchange(push, '');
    const reply = receipt.reply;
    if (reply.status !== 'preview' || typeof reply.revision !== 'string' || !/^[0-9a-f]{64}$/.test(reply.revision)) {
      throw new Error('invalid preview');
    }
    const input = receipt.input;
    const before = subset(input.state.settings, input.keys, reply.before, !push ||
      (reply.before !== undefined && Object.keys(reply.before).length === 0));
    const selected = subset(input.state.settings, input.keys, reply.selected, false);
    if ((push ? selected : before) !== input.state.settings.preferences(input.keys, push) ||
      reply.changed !== (before !== selected)) {
      throw new Error('unexpected values');
    }
    if (!reply.changed) return undefined;
    this.revision = reply.revision;
    const local = push ? undefined : this.documents.review(input.state, input.keys, selected, this.revision, preview, this.digest);
    this.pending = { push: push, target: input.target.label(), before: before, selected: selected,
      expires: local ? local.expires : Date.now() + 120000, local: local };
    return this.pending;
  }

  async confirm(review: CloudReview, save: (pending: PreferenceReview) => boolean): Promise<string> {
    if (this.pending !== review) throw new Error('expired review');
    this.pending = undefined;
    const current = (): boolean => !this.cancelled && Date.now() < review.expires;
    const recheck = async (): Promise<string> => {
      if (!current()) throw new Error('expired review');
      const receipt = await this.exchange(review.push, this.revision);
      const reply = receipt.reply;
      const input = receipt.input;
      if (!current() || subset(input.state.settings, input.keys, reply.selected, false) !== review.selected) {
        throw new Error('changed preferences');
      }
      if (review.push && (reply.status === 'pushed' || reply.status === 'unchanged')) return reply.status;
      if (!review.push && reply.status === 'pulled') return this.revision;
      throw new Error('unconfirmed');
    };
    try {
      if (review.push) return await recheck();
      if (!review.local) throw new Error('missing review');
      await this.documents.confirm(review.local, (): string[] => this.read().keys, current, recheck, save);
      return 'pulled';
    } finally {
      this.cancel();
    }
  }
}
