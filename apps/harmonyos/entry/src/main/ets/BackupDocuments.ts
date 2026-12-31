import type { ProfileSession } from './SourceEdit';
import type { DnsSettings, PreferenceState, SettingsPreview } from './DnsSettings';

export interface BackupSource {
  readonly session: ProfileSession;
  readonly scope: string;
  readonly slot: string;
  readonly temporary: boolean;
}

export interface BackupReview {
  readonly candidate: BackupSource;
  readonly undo: boolean;
}

// Only the UI owns the session and the preceding source. No URI, password,
// remote slot or checkpoint is needed to undo a document replacement.
export class BackupDocuments {
  private previous?: BackupSource;
  private replaced?: ProfileSession;
  private previousRevision: string = '';
  private pending?: BackupReview;
  private revision: string = '';
  private encrypted: string = '';
  private confirming: boolean = false;

  canUndo(session?: ProfileSession): boolean {
    return !!this.previous && !!session && this.replaced === session;
  }

  cancel(): void {
    this.pending = undefined;
    this.confirming = false;
    this.encrypted = '';
    this.revision = '';
  }

  reset(): void {
    this.cancel();
    this.previous = undefined;
    this.replaced = undefined;
    this.previousRevision = '';
  }

  review(candidate: BackupSource, encrypted: string, digest: (data: ArrayBuffer) => string): BackupReview {
    if (!candidate.temporary || candidate.session.sample || candidate.session.managed() || candidate.slot ||
      !/^[0-9a-f]{64}$/.test(encrypted) || !/^[0-9a-f]{64}$/.test(candidate.scope)) throw new Error('invalid backup');
    this.cancel();
    this.encrypted = encrypted;
    this.revision = digest(candidate.session.data);
    this.pending = { candidate: candidate, undo: false };
    return this.pending;
  }

  undo(session: ProfileSession, digest: (data: ArrayBuffer) => string): BackupReview {
    if (!this.canUndo(session) || !this.previous) throw new Error('no previous source');
    this.cancel();
    if (digest(this.previous.session.data) !== this.previousRevision) throw new Error('changed source');
    this.revision = this.previousRevision;
    this.pending = { candidate: this.previous, undo: true };
    return this.pending;
  }

  async confirm(review: BackupReview, before: BackupSource | undefined, current: () => boolean,
    reread: () => Promise<string>, digest: (data: ArrayBuffer) => string, publish: (source: BackupSource) => void): Promise<void> {
    if (review !== this.pending || this.confirming) throw new Error('expired review');
    this.confirming = true;
    try {
      if (!current() || (review.undo && !this.canUndo(before?.session))) throw new Error('stale session');
      const encrypted = review.undo ? '' : await reread();
      if (review !== this.pending || !current() || this.revision !== digest(review.candidate.session.data)) {
        throw new Error('changed review');
      }
      if (encrypted !== this.encrypted) throw new Error('changed file');
      const previous = review.undo || before?.session.sample ? undefined : before;
      const previousRevision = previous ? digest(previous.session.data) : '';
      publish(review.candidate);
      this.previous = previous;
      this.previousRevision = previousRevision;
      this.replaced = previous ? review.candidate.session : undefined;
    } finally {
      if (review === this.pending) this.cancel();
    }
  }
}

export interface PreferenceReview {
  readonly undo: boolean;
  readonly restoreMissing: boolean;
  readonly before: PreferenceState;
  readonly candidate: DnsSettings;
  readonly after: string;
  readonly preview: SettingsPreview;
  readonly selection: string;
  readonly expires: number;
}

interface PreferenceUndo {
  readonly keys: string[];
  readonly missing: boolean;
  readonly patch: string;
  readonly revision: string;
}

// Unlike profile recovery, preference imports never publish a new source. The
// single undo entry holds only the old sparse selection and a post-write digest.
export class PreferenceDocuments {
  private previous?: PreferenceUndo;
  private pending?: PreferenceReview;
  private file: string = '';
  private confirming: boolean = false;

  canUndo(): boolean { return !!this.previous; }

  cancel(): void {
    this.pending = undefined;
    this.file = '';
    this.confirming = false;
  }

  reset(): void {
    this.cancel();
    this.previous = undefined;
  }

  review(before: PreferenceState, keys: string[], patch: string, file: string,
    preview: (value: DnsSettings) => SettingsPreview, digest: (text: string) => string): PreferenceReview {
    this.cancel();
    if (!file) throw new Error('missing preference file');
    const candidate = before.settings.withPreferences(keys, patch);
    if (candidate.json() === before.settings.json()) throw new Error('unchanged preferences');
    this.pending = { undo: false, restoreMissing: false, before: before, candidate: candidate,
      after: before.version(candidate.json(), digest),
      preview: preview(candidate), selection: JSON.stringify(keys), expires: Date.now() + 120000 };
    this.file = file;
    return this.pending;
  }

  undo(before: PreferenceState, preview: (value: DnsSettings) => SettingsPreview,
    digest: (text: string) => string): PreferenceReview {
    this.cancel();
    const previous = this.previous;
    if (!previous) throw new Error('no previous preferences');
    const candidate = before.checked(previous.revision).withPreferences(previous.keys, previous.patch, true);
    this.pending = { undo: true, restoreMissing: previous.missing, before: before, candidate: candidate,
      after: before.version(previous.missing ? undefined : candidate.json(), digest),
      preview: preview(candidate), selection: JSON.stringify(previous.keys), expires: Date.now() + 120000 };
    return this.pending;
  }

  async confirm(review: PreferenceReview, selected: () => string[], current: () => boolean,
    reread: () => Promise<string>, save: (review: PreferenceReview) => boolean): Promise<void> {
    if (review !== this.pending || this.confirming) throw new Error('expired review');
    this.confirming = true;
    const valid = (): boolean => review === this.pending && Date.now() < review.expires &&
      JSON.stringify(selected()) === review.selection && current();
    try {
      if (!valid()) throw new Error('stale preferences');
      const file = review.undo ? '' : await reread();
      if (!valid() || this.file !== file) throw new Error('changed preference review');
      const keys = selected().slice();
      const previous: PreferenceUndo | undefined = review.undo ? undefined : {
        keys: keys, missing: review.before.missing, patch: review.before.settings.preferences(keys, false), revision: review.after
      };
      if (!save(review)) throw new Error('preference save failed');
      this.previous = previous;
    } finally {
      if (review === this.pending) this.cancel();
    }
  }
}
