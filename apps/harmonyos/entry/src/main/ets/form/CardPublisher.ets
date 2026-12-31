import fs from '@ohos.file.fs';
import { homePolicyGroup, View } from '../Live';
import { cardPolicy, CardFrame, EMPTY, fresh } from '../ConnectionState';
import { speed } from '../DailyStats';
import { replaceFile } from '../Profile';
import { FRAME, updateAll } from './CardStore';

function policyOf(view: View): string {
  const group = homePolicyGroup(view);
  return cardPolicy(view.mode, group?.name ?? '', group?.now ?? '');
}

/** Called by the VPN extension; writes the card frame and pushes it at most every 5 s. */
export class CardPublisher {
  private session: string = '';
  private at: number = 0;
  private uploaded?: number;
  private downloaded?: number;
  private pushed: number = 0;
  private lastPolicy: string = '';
  private lastBlocked: boolean = false;
  private hadUp: boolean = false;
  private hadDown: boolean = false;

  private save(filesDir: string, cacheDir: string, frame: CardFrame, push: boolean): void {
    let failed = false;
    try {
      replaceFile(cacheDir + FRAME, JSON.stringify(frame));
    } catch (_) {
      try {
        fs.unlinkSync(cacheDir + FRAME);
      } catch (_) {
        // Expiry is also enforced on every read.
      }
      this.pushed = 0;
      failed = true;
    }
    if (push || failed) updateAll(filesDir, cacheDir, failed);
  }

  state(filesDir: string, cacheDir: string, phase: string, sampled: number = Date.now()): void {
    this.session = '';
    this.at = 0;
    this.pushed = 0;
    const frame = new CardFrame();
    frame.phase = phase;
    frame.sampled = sampled;
    this.save(filesDir, cacheDir, frame, true);
  }

  sample(filesDir: string, cacheDir: string, view: View): void {
    const now = Date.now();
    if (view.phase !== '已连接' || !view.session || !fresh(view.sampled, now)) {
      this.state(filesDir, cacheDir, EMPTY, view.sampled);
      return;
    }
    const frame = CardFrame.forSample(view, now);
    if (!frame.blocked) frame.policy = policyOf(view);
    frame.groups = view.groups.length;
    frame.active = view.active;
    frame.rules = view.rules;
    frame.nodes = view.nodeCount;
    if (!frame.blocked && view.session === this.session && this.at > 0 && fresh(this.at, view.sampled)) {
      const ms = view.sampled - this.at;
      frame.up = speed(this.uploaded, view.uploaded, ms);
      frame.down = speed(this.downloaded, view.downloaded, ms);
    }
    const hasUp = frame.up !== EMPTY;
    const hasDown = frame.down !== EMPTY;
    const push = view.session !== this.session || this.lastPolicy !== frame.policy || this.lastBlocked !== frame.blocked ||
      this.hadUp !== hasUp || this.hadDown !== hasDown || now < this.pushed || now - this.pushed >= 5000;
    this.session = view.session;
    this.at = view.sampled;
    this.uploaded = view.uploaded;
    this.downloaded = view.downloaded;
    this.lastPolicy = frame.policy;
    this.lastBlocked = frame.blocked;
    this.hadUp = hasUp;
    this.hadDown = hasDown;
    if (push) this.pushed = now;
    this.save(filesDir, cacheDir, frame, push);
  }
}
