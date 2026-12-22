export const START_PROBES = 'health-start';
export const STOP_PROBES = 'health-stop';
export const PROBE_NOTICE = '仅对 URL-Test、Fallback、LoadBalance 和 Smart 自动组测速。开启后立即访问配置指定的测速地址，之后每 300 秒一次，可能访问第三方或局域网。仅在信任当前配置时授权。停止测速、断开或成功重载后结束。';

interface ProbeCapabilities { health_probes?: boolean }
export function probeState(schema: number, capabilities?: ProbeCapabilities): boolean | undefined {
  if (schema !== 3 || typeof capabilities?.health_probes !== 'boolean') return undefined;
  return capabilities.health_probes;
}

export interface ProbeReview { session: string }

// Only a fresh capability sample is state; the command reply acknowledges the request, not the switch.
export class ProbeConsent {
  private session: string = '';
  private review: ProbeReview | null = null;
  enabled: boolean | undefined = undefined;
  eligible: boolean = false;
  pending: string = '';
  message: string = '';

  observe(session: string, enabled?: boolean, eligible: boolean = false): void {
    if (this.session !== session || this.enabled !== enabled || this.eligible !== eligible) {
      this.review = null;
      this.message = '';
    }
    if (this.session !== session) this.pending = '';
    this.session = session;
    this.enabled = enabled;
    this.eligible = eligible;
  }

  begin(): ProbeReview | null {
    if (!this.session || this.enabled !== false || !this.eligible || this.pending) return null;
    this.review = { session: this.session };
    return this.review;
  }

  cancel(): void {
    this.review = null;
  }

  confirm(review: ProbeReview): boolean {
    if (this.review !== review || this.session !== review.session) return false;
    this.review = null;
    return this.enabled === false && this.eligible && !this.pending;
  }

  submitted(op: string): void {
    this.review = null;
    this.message = '等待 VPN 扩展回读…';
    this.pending = op;
  }

  completed(accepted: boolean): void {
    if (!this.pending) return;
    const start = this.pending === START_PROBES;
    this.message = accepted && this.enabled === start ? '' :
      start ? '未确认开启，请检查自动组和测速地址。' : '未确认停止，请重试或断开 VPN。';
    this.pending = '';
  }
}
