import fs from '@ohos.file.fs';
import { View } from '../Live';
import { CardFrame, EMPTY, fresh } from '../ConnectionState';
import { replaceFile } from '../Profile';
import { FRAME, updateAll } from './CardStore';

// Rates come only from two valid byte counters of the same VPN session.
export function speed(before: number | undefined, after: number | undefined, ms: number): string {
  if (before === undefined || after === undefined || !Number.isSafeInteger(before) ||
    !Number.isSafeInteger(after) || before < 0 || after < before || ms <= 0) return EMPTY;
  const bps = (after - before) * 1000 / ms;
  if (bps >= 1048576) return (bps / 1048576).toFixed(1) + ' MiB/s';
  if (bps >= 1024) return (bps / 1024).toFixed(1) + ' KiB/s';
  return bps.toFixed(0) + ' B/s';
}

function policyOf(view: View): string {
  let label = typeof view.mode === 'string' ? view.mode.trim() : '';
  for (const g of view.groups) {
    if (typeof g.name !== 'string' || typeof g.now !== 'string' || !g.name.trim() || !g.now.trim()) continue;
    if (label.length > 0) label += ' / ';
    label += g.name + '→' + g.now;
    if (label.length > 96) return label.slice(0, 96) + '…';
  }
  return label.length > 0 ? label : EMPTY;
}

/** Called by the VPN extension; writes the card frame and pushes it at most every 5 s. */
export class CardPublisher {
  private session: string = '';
  private at: number = 0;
  private uploaded?: number;
  private downloaded?: number;
  private pushed: number = 0;
  private lastPolicy: string = '';
  private hadUp: boolean = false;
  private hadDown: boolean = false;

  private save(filesDir: string, cacheDir: string, frame: CardFrame, push: boolean): void {
    let shouldPush: boolean = push;
    try {
      replaceFile(cacheDir + FRAME, JSON.stringify(frame));
    } catch (_) {
      try {
        fs.unlinkSync(cacheDir + FRAME);
      } catch (_) {
        // Expiry is also enforced on every read.
      }
      shouldPush = true;
    }
    if (shouldPush) updateAll(filesDir, cacheDir);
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
    if (!fresh(view.sampled, now)) {
      this.state(filesDir, cacheDir, EMPTY, view.sampled);
      return;
    }
    const frame = new CardFrame();
    frame.phase = '已连接';
    frame.sampled = view.sampled;
    frame.policy = policyOf(view);
    if (view.session === this.session && this.at > 0 && fresh(this.at, view.sampled)) {
      const ms = view.sampled - this.at;
      frame.up = speed(this.uploaded, view.uploaded, ms);
      frame.down = speed(this.downloaded, view.downloaded, ms);
    }
    const hasUp = frame.up !== EMPTY;
    const hasDown = frame.down !== EMPTY;
    const push = view.session !== this.session || this.lastPolicy !== frame.policy ||
      this.hadUp !== hasUp || this.hadDown !== hasDown || now < this.pushed || now - this.pushed >= 5000;
    this.session = view.session;
    this.at = view.sampled;
    this.uploaded = view.uploaded;
    this.downloaded = view.downloaded;
    this.lastPolicy = frame.policy;
    this.hadUp = hasUp;
    this.hadDown = hasDown;
    if (push) this.pushed = now;
    this.save(filesDir, cacheDir, frame, push);
  }
}
