import type { ProfileSession } from './SourceEdit';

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
