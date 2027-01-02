interface LabReport {
  status: string;
  mode: string;
  address: string;
  elapsed_us: number;
  packets: number;
  pcap_hex?: string;
}

// Only this redacted view reaches ArkUI. The capture belongs to one test and
// is never part of a preference, the VPN heartbeat or the request inspector.
export class DnsLabView {
  fakeIp: boolean = false;
  testing: boolean = false;
  saving: boolean = false;
  exportable: boolean = false;
  summary: string = '';
  message: string = '';
}

function readCapture(hex?: string): ArrayBuffer {
  // PCAP 2.4, little-endian, LINKTYPE_RAW. Require two complete IPv4/UDP
  // records; a truncated capture must not get a successful export action.
  if (typeof hex !== 'string' || hex.length > 2 * (24 + 2 * (16 + 65535)) ||
    hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) throw new Error('invalid capture');
  const data = new ArrayBuffer(hex.length / 2);
  const bytes = new Uint8Array(data);
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  const packet = new DataView(data);
  if (packet.getUint32(0, true) !== 0xa1b2c3d4 || packet.getUint16(4, true) !== 2 ||
    packet.getUint16(6, true) !== 4 || packet.getUint32(20, true) !== 101) throw new Error('invalid header');
  let offset = 24;
  for (let i = 0; i < 2; i++) {
    const length = packet.getUint32(offset + 8, true);
    if (length < 40 || length !== packet.getUint32(offset + 12, true)) throw new Error('invalid length');
    offset += 16;
    if (packet.getUint8(offset) !== 0x45 || packet.getUint8(offset + 9) !== 17 ||
      packet.getUint16(offset + 2) !== length || packet.getUint16(offset + 24) !== length - 20 ||
      packet.getUint16(offset + (i === 0 ? 22 : 20)) !== 53) throw new Error('invalid DNS packet');
    offset += length;
  }
  if (offset !== data.byteLength) throw new Error('invalid capture size');
  return data;
}

type RunLab = (fakeIp: boolean, capture: boolean) => Promise<string>;
type PublishLab = (folder: string, name: string, bytes: ArrayBuffer) => Promise<void>;

export class DnsLab {
  private epoch: number = 0;
  private fakeIp: boolean = false;
  private testing: boolean = false;
  private saving: boolean = false;
  private summary: string = '';
  private file?: ArrayBuffer;
  private readonly display: (view: DnsLabView) => void;

  constructor(display: (view: DnsLabView) => void) {
    this.display = display;
  }

  private show(message: string): void {
    const view = new DnsLabView();
    view.fakeIp = this.fakeIp;
    view.testing = this.testing;
    view.saving = this.saving;
    view.exportable = !!this.file && !this.saving;
    view.summary = this.summary;
    view.message = message;
    this.display(view);
  }

  private discard(): void {
    this.epoch++;
    if (this.file) new Uint8Array(this.file).fill(0);
    this.file = undefined;
    this.summary = '';
    this.testing = false;
    this.saving = false;
  }

  clear(fakeIp: boolean = this.fakeIp): void {
    this.discard();
    this.fakeIp = fakeIp;
    this.show('');
  }

  async run(capture: boolean, call: RunLab): Promise<void> {
    if (this.testing || this.saving) return;
    this.discard();
    const epoch = this.epoch;
    this.testing = true;
    this.show(capture ? '正在自测并抓取本次问答…' : '正在自测，不抓包…');
    try {
      const text = await call(this.fakeIp, capture);
      if (epoch !== this.epoch) return;
      const report = JSON.parse(text) as LabReport;
      if (report.status !== 'ok' || report.mode !== (this.fakeIp ? 'fake-ip' : 'redir-host') ||
        typeof report.address !== 'string' || !/^\d{1,3}(\.\d{1,3}){3}$/.test(report.address) ||
        report.address.split('.').some((part: string): boolean => Number(part) > 255) ||
        !Number.isSafeInteger(report.elapsed_us) || report.elapsed_us < 0 ||
        report.packets !== (capture ? 2 : 0) || (!capture && report.pcap_hex !== undefined)) {
        throw new Error('invalid DNS lab result');
      }
      if (capture) this.file = readCapture(report.pcap_hex);
      this.summary = `${this.fakeIp ? 'Fake-IP' : 'Redir-Host'} / ${report.address}\n` +
        `耗时 ${report.elapsed_us} µs │ 抓取 ${report.packets} 个包`;
      this.testing = false;
      this.show(capture ? '自测成功。抓包仅保留在内存中。' : '自测成功。未抓包。');
    } catch {
      if (epoch !== this.epoch) return;
      this.testing = false;
      this.show('本地 DNS 自测失败，请重试。');
    }
  }

  async save(choose: () => Promise<string>, publish: PublishLab): Promise<void> {
    if (!this.file || this.saving) return;
    const epoch = this.epoch;
    this.saving = true;
    this.show('请选择本地文件夹。不会覆盖已有文件。');
    let message = '已取消导出。';
    try {
      const folder = await choose();
      if (epoch !== this.epoch) return;
      if (folder) {
        if (!folder.startsWith('file://')) throw new Error('invalid folder');
        // Transfer the bytes once. Taskpool may detach the buffer on dispatch.
        const bytes = this.file;
        this.file = undefined;
        const name = `ClashNext-${this.fakeIp ? 'fake-ip' : 'redir-host'}-${Date.now()}.pcap`;
        this.show('正在写入新文件…');
        await publish(folder, name, bytes);
        message = '已另存为 ' + name;
      }
    } catch {
      message = this.file ? '未获文件夹授权，请重新选择。' : '导出未确认，请重新抓包并选择可写的文件夹。';
    }
    if (epoch !== this.epoch) return;
    this.saving = false;
    this.show(message);
  }
}
