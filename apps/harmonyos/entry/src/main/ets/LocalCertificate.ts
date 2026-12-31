interface CertificateReport {
  status: string;
  fingerprint_sha256?: string;
  revoked_sha256?: string | null;
  key_protected?: boolean;
  identity_valid?: boolean;
}

const STATUS = '{"op":"status"}';
const EXPIRED = '证书确认已过期。请刷新状态后重新核对。';

export function certificateCurrent(opened: number, now: number): boolean {
  return opened >= 0 && now >= opened && now - opened < 60000;
}
const FAILURE = '无法确认当前证书状态。请刷新后重新核对。';
const TRUST = '撤销不会移除系统信任。若曾手动信任，请在系统设置中另行移除。';

function validDigest(value?: string | null): boolean {
  return typeof value === 'string' && value.length === 64 && /^[0-9a-f]+$/.test(value);
}

export class CertificateView {
  message: string;
  fingerprint: string;
  action: string;
  busy: boolean;
  protectedIdentity: boolean = false;
  expired: boolean = false;

  constructor(message: string = '刷新以查看本机证书。', fingerprint: string = '', action: string = '', busy: boolean = false) {
    this.message = message;
    this.fingerprint = fingerprint;
    this.action = action;
    this.busy = busy;
  }

  static parse(text: string): CertificateView {
    const report = JSON.parse(text) as CertificateReport;
    if (report.status === 'expired') {
      const result = new CertificateView(EXPIRED);
      result.expired = true;
      return result;
    }
    if (report.status === 'uninitialized') return new CertificateView('尚未创建。', '', '创建');
    if (report.status === 'revoked') {
      if (report.revoked_sha256 === null) return new CertificateView('已撤销，缺少旧指纹，不能重新创建。' + TRUST);
      if (validDigest(report.revoked_sha256)) {
        return new CertificateView('已撤销。' + TRUST, report.revoked_sha256 as string, '重新创建');
      }
    }
    if (report.status === 'ready' && validDigest(report.fingerprint_sha256) &&
      typeof report.key_protected === 'boolean' && typeof report.identity_valid === 'boolean') {
      const protection = report.key_protected ? '私钥已保护' : '私钥未受保护';
      const identity = report.identity_valid ? '身份有效' : '身份无效';
      const view = new CertificateView(protection + '，' + identity + '。', report.fingerprint_sha256, '撤销');
      view.protectedIdentity = report.key_protected && report.identity_valid;
      if (!view.protectedIdentity) view.message += '请勿信任此证书。';
      return view;
    }
    return new CertificateView(FAILURE);
  }
}

export class CertificateReview {
  title: string;
  message: string;
  request: string;

  readonly opened: number;

  constructor(view: CertificateView, opened: number) {
    this.opened = opened;
    this.title = view.action + '本机证书？';
    const digest = view.fingerprint;
    const label = digest ? 'SHA-256\n' + digest + '\n' : '';
    if (view.action === '撤销') {
      this.message = label + TRUST;
      this.request = '{"op":"revoke","fingerprint_sha256":"' + digest + '"}';
    } else {
      this.message = label + '仅在本机创建，不安装、不启用，也不会更改系统信任。';
      this.request = digest ? '{"op":"init","revoked_sha256":"' + digest + '"}' : '{"op":"init"}';
    }
    this.message += '\n请在 60 秒内确认。';
  }
}

type CertificateCall = (request: string, opened: number) => Promise<string>;
type Display = (view: CertificateView) => void;

export class LocalCertificate {
  private current: CertificateView = new CertificateView();
  private pending: CertificateReview | null = null;
  private revision: number = 0;
  private readonly uptime: () => number;

  constructor(uptime: () => number) {
    this.uptime = uptime;
  }

  reset(display: Display): void {
    this.revision++;
    this.pending = null;
    this.current = new CertificateView();
    display(this.current);
  }

  review(): CertificateReview | null {
    if (!this.current.action) return null;
    this.pending = new CertificateReview(this.current, this.uptime());
    return this.pending;
  }

  cancel(review: CertificateReview): void {
    if (this.pending === review) this.pending = null;
  }

  async refresh(call: CertificateCall, display: Display): Promise<void> {
    await this.run(STATUS, call, display, -1);
  }

  async confirm(review: CertificateReview, call: CertificateCall, display: Display): Promise<void> {
    if (this.pending !== review) return;
    if (!certificateCurrent(review.opened, this.uptime())) {
      this.pending = null;
      this.current = new CertificateView(EXPIRED);
      display(this.current);
      return;
    }
    await this.run(review.request, call, display, review.opened);
  }

  private async read(request: string, call: CertificateCall, opened: number): Promise<CertificateView> {
    try {
      return CertificateView.parse(await call(request, opened));
    } catch (error) {
      return new CertificateView(FAILURE);
    }
  }

  private async run(request: string, call: CertificateCall, display: Display, opened: number): Promise<void> {
    const revision = ++this.revision;
    this.pending = null;
    const before = this.current;
    this.current = new CertificateView('正在核对本机证书…', '', '', true);
    display(this.current);
    let result = await this.read(request, call, opened);
    if (revision !== this.revision) return;
    if (request !== STATUS && !result.expired) {
      const actual = await this.read(STATUS, call, -1);
      if (revision !== this.revision) return;
      // The same certificate can outlive a permission or identity change. Keep
      // revocation available, but never confirm creation from an unsafe read.
      const expected = before.action === '撤销' ? result.action === '重新创建' && result.fingerprint === before.fingerprint :
        result.protectedIdentity && actual.protectedIdentity && result.fingerprint !== before.fingerprint;
      if (!expected || actual.action !== result.action || actual.fingerprint !== result.fingerprint) {
        actual.message = '操作未确认，请重新核对。' + actual.message;
      }
      result = actual;
    }
    this.current = result;
    display(result);
  }
}
