// The form receives both unsolicited VPN updates and replies to manual reads.
// Keep the receipt local to this instance; never put it in the shared VPN frame.
export class CardRefresh {
  private sequence: number = 0;
  private request: string = '';
  private since: number = 0;
  private validUntil: number = 0;
  timedOut: boolean = false;
  completed: boolean = false;

  get waiting(): boolean {
    return this.request !== '';
  }

  tap(now: number): string {
    if (this.waiting) {
      this.request = '';
      return '';
    }
    this.completed = false;
    this.timedOut = false;
    this.since = now;
    this.request = `${now}-${++this.sequence}`;
    return this.request;
  }

  receive(receipt: string | undefined, now: number): void {
    if (!this.waiting || !receipt || !receipt.startsWith(this.request + ':')) return;
    // The timer can be suspended while the launcher is not visible.
    this.tick(now);
    if (!this.waiting) return;
    const result = receipt.slice(this.request.length + 1);
    this.request = '';
    if (!/^[0-9]{1,16}$/.test(result)) return;
    this.validUntil = Number(result);
    // A dated terminal result has no expiry. A heartbeat may have expired in transit.
    this.completed = this.validUntil === 0 || now <= this.validUntil;
    this.since = now;
  }

  tick(now: number): void {
    const age = now - this.since;
    if (this.waiting && (age < 0 || age >= 7000)) {
      this.request = '';
      this.timedOut = true;
    } else if (this.completed && (age < 0 || age >= 2000 || (this.validUntil > 0 && now > this.validUntil))) {
      this.completed = false;
    }
  }

  label(phase: string, sampled: number): string {
    if (this.waiting) return '取消';
    if (this.timedOut || phase === '读取失败' || phase === '采样已过期') return '重试';
    return this.completed && sampled > 0 ? '已刷新' : '刷新';
  }
}
