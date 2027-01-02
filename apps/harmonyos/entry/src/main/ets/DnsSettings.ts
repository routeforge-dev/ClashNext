export const DNS_LIMIT = 65536;

export interface RuntimeConfig {
  bytes: ArrayBuffer;
  routing: string;
  vpnBlock: string;
  ipv6: boolean | undefined;
  mtu: number;
}

export interface SettingsPreview {
  revision: string;
  // Digest of the runtime bytes the next connection would load.
  runtime: string;
  routing: string;
  vpnBlock: string;
  ipv6: boolean;
  mtu: number;
  candidates: Record<string, string>;
  nextDns?: string;
}

// Reported by the running VPN session about itself: the digest of the runtime bytes it
// verified and prepared, and the mode in its latest snapshot.
export interface LiveReadback {
  runtimeRevision?: string;
  mtu?: number;
  mode: string;
}

export function dnsReading(enabled?: boolean, mode?: string | null): string | undefined {
  if (enabled === false) return '未启用';
  if (enabled !== true) return undefined;
  if (mode === 'fake-ip') return 'Fake-IP';
  if (mode === 'redir-host') return 'Redir-Host';
  return undefined;
}

function nextReading(current: string | undefined, value: string | undefined): string {
  return '下次连接：' + (value ?? '未确认') + (current && value && current !== value ? ' / 待重启 VPN' : '');
}

export function dnsSummary(current: string | undefined, settings: DnsSettings, saved: SettingsPreview | null): string {
  const local = settings.advancedDraft('dns.enhanced-mode');
  const enabled = settings.advancedDraft('dns.enable');
  const source = local === undefined ? '解析模式跟随配置' : '已保存 ' + dnsReading(true, local);
  const flag = enabled === undefined ? '开关跟随配置' : enabled === 'true' ? '已保存开启' : '已保存关闭';
  return `${source} / ${flag}\n${nextReading(current, saved?.nextDns)}`;
}

export function sniffSummary(current: boolean | undefined, settings: DnsSettings, saved: SettingsPreview | null): string {
  const local = settings.overrideDraft('sniffer.enable');
  const source = local === undefined ? '跟随配置' : local === 'true' ? '已保存开启' : '已保存关闭';
  const reading = typeof current === 'boolean' ? (current ? '开' : '关') : undefined;
  return source + ' / ' + nextReading(reading, saved?.candidates['sniffer.enable']);
}

export const SAVED_PENDING = '已保存，待重连生效。';
const ROUTE_KEYS = ['tun.auto-route', 'tun.auto-detect-interface', 'tun.strict-route'];

// The core fills defaults before returning either settings or runtime values.
function vpnBlock(value: (key: string) => SettingValue): string {
  for (const key of ROUTE_KEYS) {
    const flag = value(key);
    if (typeof flag !== 'boolean') throw new Error('invalid effective TUN route');
    if (!flag) return key;
  }
  const allowLan = value('allow-lan');
  if (typeof allowLan !== 'boolean') throw new Error('invalid effective allow-lan');
  return allowLan ? 'allow-lan' : '';
}

// Only inspect the four launch constraints; unrelated editor limits are not VPN requirements.
export function stagedVpnBlock(json: string): string {
  const report = JSON.parse(json) as SettingsResult;
  if (report.status !== 'ok' || report.applied !== false) throw new Error('invalid settings report');
  return vpnBlock((key: string): SettingValue => report.settings[key].value);
}

export function vpnBlockMessage(key: string): string {
  if (key === 'allow-lan') return '订阅要求开放局域网访问，无法启动。请在「本机覆写」中将「局域网访问」设为「仅本机」。';
  if (!ROUTE_KEYS.includes(key)) return '';
  const field = OVERRIDES.find((item: OverrideField) => item.key === key)!;
  return `${key} 已关闭，无法启动 VPN。请在「本机覆写」中将「${field.value}」设为「开」，或跟随已开启该项的配置。`;
}

export function launchFailure(id: string, reported: string, block: string = ''): string {
  if (!id || reported !== id) return '';
  return block ? vpnBlockMessage(block) : 'VPN 启动失败。请检查本机 MTU、配置和已保存的策略选择。';
}

// "已生效" is a readback from the running session, never an inference from a successful save.
export function applyStatus(saved: SettingsPreview | null, live: LiveReadback | null, failed: boolean): string {
  if (!saved) return '';
  if (saved.vpnBlock) return vpnBlockMessage(saved.vpnBlock);
  if (!live) return failed ? '已保存，尚未生效。连接失败，原因见「首页」。' : SAVED_PENDING;
  return live.runtimeRevision === saved.runtime && live.mode === saved.routing && live.mtu === saved.mtu ?
    '已生效。运行中的连接回读与已保存的版本一致。' : SAVED_PENDING + '运行中的连接仍在使用此前的版本。';
}

export const SETTINGS_CONFLICT = '未保存。本机设置已在别处更改，本次修改没有写入，新内容未被覆盖。请放弃当前输入并重新读取本机设置。';

// What the settings panels tell the user when a change was not written.
export function settingsFailure(error: Error, reviewed: boolean): string {
  switch (error.message) {
    case 'stale settings':
      return SETTINGS_CONFLICT;
    case 'stale review':
      return '未保存。预览之后配置已变化，本次修改没有写入。请重新读取本机设置后再确认。';
    case 'stale source':
      return '未保存。当前配置已被外部替换，本次修改没有写入。请到「配置」重新打开副本或重新导入后再修改。';
    case 'VPN busy':
      return '未保存。请先断开 VPN，确认停止后再保存。';
    default:
      return reviewed ? '未保存。预览或写入失败，请重新读取本机设置后再试。' :
        '未保存。请检查 DNS 值；若仍失败，请重新读取本机设置。';
  }
}

interface SettingEntry {
  source: string;
  value: SettingValue;
}

interface SettingsResult {
  status: string;
  applied: boolean;
  revision: string;
  runtime_revision: string;
  settings: Record<string, SettingEntry>;
}

export function checkedRouting(value: SettingValue, expected: string): string {
  if (typeof value !== 'string' || !['rule', 'global', 'direct'].includes(value) ||
      (expected !== 'follow' && value !== expected)) throw new Error('invalid routing mode');
  return value;
}

interface RuntimeResult {
  status: string;
  format: number;
  profile: string;
  effective: Record<string, SettingValue>;
}

type SettingValue = boolean | string | number | string[] | Record<string, string>;
const FLAGS = ['dns.enable', 'dns.x-clashnext-exclude-simple-hostnames'];
const LISTS = ['dns.direct-nameserver', 'dns.default-nameserver', 'dns.fake-ip-filter'];
const MAPS = ['hosts', 'dns.nameserver-policy'];
const SCALARS = ['dns.listen', 'dns.fake-ip-range', 'dns.fake-ip-range6', 'dns.enhanced-mode'];
const ADVANCED = FLAGS.concat(LISTS, MAPS, SCALARS);

export interface PreferenceField {
  key: string;
  label: string;
}

export const PREFERENCE_FIELDS: PreferenceField[] = [
  { key: 'mode', label: '路由模式' },
  { key: 'ipv6', label: '节点 IPv6' },
  { key: 'dns.ipv6', label: 'DNS IPv6 解析' },
  { key: 'dns.enhanced-mode', label: 'DNS 解析模式' },
  { key: 'dns.x-clashnext-exclude-simple-hostnames', label: '排除单段主机名' }
];

export function preferenceSelection(keys: string[]): string {
  if (!keys.length || keys.length > PREFERENCE_FIELDS.length || keys.some((key: string, index: number) =>
    keys.indexOf(key) !== index || !PREFERENCE_FIELDS.some((field: PreferenceField) => field.key === key))) {
    throw new Error('invalid preference selection');
  }
  // Even the full list of unique allowlisted ASCII names fits in 512 UTF-8 bytes.
  return JSON.stringify(keys);
}

export interface OverrideField {
  key: string;
  value: string;
  hint: string;
  scope: string;
}

const ROUTE_SCOPE = '鸿蒙 VPN 仅支持自动双栈路由、自动检测网卡和严格路由。任一项关闭仍可保存，但无法启动 VPN。全部开启仍需系统授权，不提供断线保护。';
export const OVERRIDES: OverrideField[] = [
  { key: 'mixed-port', value: '混合端口', hint: '1–65535', scope: '仅配置候选。鸿蒙 VPN 不监听混合端口。' },
  { key: 'allow-lan', value: '局域网访问', hint: '', scope: '鸿蒙 VPN 不对局域网提供代理。选择「仅本机」可忽略订阅的开放要求，不修改订阅原文。' },
  { key: 'log-level', value: '日志级别', hint: '', scope: '仅配置候选，不改变鸿蒙系统日志级别。' },
  { key: 'sniffer.enable', value: '域名嗅探', hint: '', scope: '连接后按策略从 TLS 或 HTTP 请求识别域名。' },
  { key: 'sniffer.protocols', value: '嗅探协议', hint: '', scope: '仅在域名嗅探开启时使用。' },
  { key: 'sniffer.skip-domain', value: '跳过嗅探的域名', hint: '每行一个域名，最多 128 行，每行最多 255 字节',
    scope: '仅在域名嗅探开启时使用。保存会替换整个列表，留空表示不跳过任何域名。' },
  { key: 'tun.mtu', value: 'TUN MTU', hint: '1280–9000', scope: '下次连接时同时提交给系统 VPN 和内核。未覆写时沿用鸿蒙默认值 1500。' },
  { key: 'tun.auto-route', value: '自动路由', hint: '', scope: ROUTE_SCOPE },
  { key: 'tun.auto-detect-interface', value: '自动检测网卡', hint: '', scope: ROUTE_SCOPE },
  { key: 'tun.strict-route', value: '严格路由', hint: '', scope: ROUTE_SCOPE }
];
const OVERRIDE_KEYS = OVERRIDES.map((field: OverrideField) => field.key);
export const LOG_LEVELS = ['silent', 'error', 'warning', 'info', 'debug'];

export function logLevelLabel(value: string): string {
  switch (value) {
    case 'silent': return '静默';
    case 'error': return '错误';
    case 'warning': return '警告';
    case 'info': return '信息';
    case 'debug': return '调试';
    default: return '其他级别';
  }
}

export function vpnObservation(action: string, failed: boolean, live: LiveReadback | null, locked: boolean,
  blocked: boolean = false): string {
  if (failed) return (live ? '仍有连接采样' : '未确认连接') + '，VPN 请求失败或超时。授权状态未确认。';
  if (action) return `${action}，等待系统确认。`;
  if (!live) return (locked ? '连接状态未确认' : '未连接') + '。授权状态未知，连接时由系统确认。';
  const status = blocked ? 'VPN 隧道已连接，内核已阻断流量。' : '已连接，已收到本次 VPN 采样。';
  return status + (live.mtu ? `本次提交的 MTU：${live.mtu}。` : '');
}

export function checkedMtu(value: number): number {
  if (!Number.isInteger(value) || value < 1280 || value > 9000) throw new Error('invalid MTU');
  return value;
}

function validSkipDomain(text: string): boolean {
  if (typeof text !== 'string' || !text.trim() || /[\x00-\x1f\x7f-\x9f]/.test(text)) return false;
  // The shared limit is UTF-8 bytes, not UTF-16 code units.
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.codePointAt(i)!;
    if (code >= 0xd800 && code <= 0xdfff) return false;
    if (code > 0xffff) i++;
    bytes += code < 128 ? 1 : code < 2048 ? 2 : code < 65536 ? 3 : 4;
    if (bytes > 255) return false;
  }
  return true;
}

function checkOverride(key: string, value: SettingValue): void {
  if (key === 'mixed-port') {
    if (typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 65535) return;
  } else if (key === 'allow-lan') {
    if (value === false) return;
  } else if (key === 'tun.mtu') {
    if (typeof value === 'number') { checkedMtu(value); return; }
  } else if (key === 'log-level') {
    if (typeof value === 'string' && LOG_LEVELS.includes(value)) return;
  } else if (key === 'sniffer.protocols') {
    if (Array.isArray(value) && value.length > 0 && value.length <= 2 &&
        value.every((item: string) => item === 'tls' || item === 'http')) return;
  } else if (key === 'sniffer.skip-domain') {
    if (Array.isArray(value) && value.length <= 128 && value.every(validSkipDomain)) return;
  } else if (OVERRIDE_KEYS.includes(key) && typeof value === 'boolean') return;
  throw new Error('invalid override');
}

function overrideValue(key: string, draft: string): SettingValue {
  if (key === 'sniffer.skip-domain') return draft === '' ? [] : draft.replace(/\r\n/g, '\n').split('\n');
  if (key === 'sniffer.protocols') return draft.split(',');
  if (key === 'log-level') return draft;
  if (key === 'mixed-port' || key === 'tun.mtu') {
    if (!/^\d+$/.test(draft)) throw new Error('invalid number');
    return Number(draft);
  }
  if (draft !== 'true' && draft !== 'false') throw new Error('invalid flag');
  return draft === 'true';
}

// Compose normalizes repeated protocols. Never echo domains or free-form inherited log strings.
function candidateLabel(key: string, value: SettingValue, local?: SettingValue): string {
  if (local !== undefined) {
    const normalized = key === 'sniffer.protocols' && Array.isArray(local) && local[0] === local[1] ? [local[0]] : local;
    if (JSON.stringify(value) !== JSON.stringify(normalized)) throw new Error('override mismatch');
  }
  if (key === 'sniffer.skip-domain' && Array.isArray(value)) return `${value.length} 项`;
  if (key === 'log-level' && typeof value === 'string') return logLevelLabel(value);
  if (key === 'mixed-port' && value === 0 && local === undefined) return '0';
  if (key === 'allow-lan' && value === true && local === undefined) return '订阅要求开放，无法启动';
  checkOverride(key, value);
  if (key === 'allow-lan') return '仅本机';
  if (typeof value === 'boolean') return value ? '开' : '关';
  return Array.isArray(value) ? value.join(' + ').toUpperCase() : String(value);
}

function validToken(text: string): boolean {
  return typeof text === 'string' && !!text && !/[\s\x00-\x1f\x7f-\x9f]/.test(text);
}

function checkAdvanced(key: string, value: SettingValue): void {
  if (FLAGS.includes(key) && typeof value === 'boolean') return;
  if (LISTS.includes(key) && Array.isArray(value) && value.every(validToken) &&
      (key === 'dns.fake-ip-filter' || (value.length > 0 && value.length <= 32))) return;
  if (MAPS.includes(key) && value && typeof value === 'object' && !Array.isArray(value)) {
    for (const domain of Object.keys(value)) {
      if (!domain || domain.includes('=') || typeof value[domain] !== 'string' || !value[domain]) {
        throw new Error('invalid DNS mapping');
      }
    }
    return;
  }
  if (typeof value === 'string' && validToken(value)) {
    if (key === 'dns.enhanced-mode' && ['fake-ip', 'redir-host'].includes(value)) return;
    if (key === 'dns.listen' && /^(127(?:\.\d{1,3}){3}|\[::1\]):\d{1,5}$/.test(value)) {
      const port = Number(value.slice(value.lastIndexOf(':') + 1));
      const host = value.slice(0, value.lastIndexOf(':'));
      if (port > 0 && port <= 65535 && (host === '[::1]' || host.split('.').every((part: string) => Number(part) <= 255))) return;
    }
    if (key === 'dns.fake-ip-range' && /^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(value)) {
      const parts = value.split('/');
      if (Number(parts[1]) <= 32 && parts[0].split('.').every((part: string) => Number(part) <= 255)) return;
    }
    if (key === 'dns.fake-ip-range6' && /^[a-f0-9:]*:[a-f0-9:]+\/\d{1,3}$/i.test(value) &&
        Number(value.split('/')[1]) <= 128) return;
  }
  throw new Error('invalid DNS setting');
}

function advancedValue(key: string, draft: string): SettingValue {
  const text = draft.trim().replace(/\r\n/g, '\n');
  if (FLAGS.includes(key) && (text === 'true' || text === 'false')) return text === 'true';
  if (LISTS.includes(key)) return text.split('\n');
  if (MAPS.includes(key)) {
    const pairs: Record<string, string> = {};
    for (const line of text.split('\n')) {
      const split = line.indexOf('=');
      const domain = line.slice(0, split).trim();
      if (split < 1 || domain === '__proto__' || Object.prototype.hasOwnProperty.call(pairs, domain)) {
        throw new Error('invalid DNS mapping');
      }
      pairs[domain] = line.slice(split + 1).trim();
    }
    return pairs;
  }
  return text;
}

// Keep private resolver paths, userinfo and query parameters out of prefilled fields.
function publicEndpoint(value: string): boolean {
  return /^(?:[a-z]+:\/\/)?[a-z0-9.\[\]:_-]+(?:\/dns-query)?$/i.test(value);
}

export class DnsSettings {
  readonly mode: string;
  readonly upstreams: string;
  readonly outbound: string;
  readonly routing: string;
  private readonly other: string;

  constructor(mode: string = 'follow', upstreams: string = '', outbound: string = 'follow', other: string = '{}',
    routing: string = 'follow') {
    this.routing = routing === 'follow' ? routing : checkedRouting(routing, 'follow');
    if (!['follow', 'on', 'off'].includes(outbound)) throw new Error('invalid outbound mode');
    this.outbound = outbound;
    this.other = other;
    if (!['follow', 'on', 'off'].includes(mode)) throw new Error('invalid DNS mode');
    this.mode = mode;
    this.upstreams = upstreams;
  }

  edit(mode: string, upstreams: string, outbound: string = this.outbound): DnsSettings {
    return new DnsSettings(mode, upstreams, outbound, this.other, this.routing);
  }

  upstreamDraft(): string {
    return this.upstreams.split('\n').every(publicEndpoint) ? this.upstreams : '';
  }

  advancedDraft(key: string): string | undefined {
    if (!ADVANCED.includes(key)) throw new Error('unknown DNS setting');
    const value = (JSON.parse(this.other) as Record<string, SettingValue>)[key];
    if (value === undefined) return undefined;
    if (Array.isArray(value)) {
      return key === 'dns.fake-ip-filter' || value.every(publicEndpoint) ? value.join('\n') : '';
    }
    if (typeof value === 'object') {
      const domains = Object.keys(value);
      if (domains.some((domain: string) => !publicEndpoint(value[domain]))) return '';
      return domains.map((domain: string) => `${domain} = ${value[domain]}`).join('\n');
    }
    return String(value);
  }

  withAdvanced(key: string, draft?: string): DnsSettings {
    if (!ADVANCED.includes(key)) throw new Error('unknown DNS setting');
    const other = JSON.parse(this.other) as Record<string, SettingValue>;
    if (draft === undefined) {
      delete other[key];
    } else {
      const value = advancedValue(key, draft);
      checkAdvanced(key, value);
      other[key] = value;
    }
    return new DnsSettings(this.mode, this.upstreams, this.outbound, JSON.stringify(other), this.routing);
  }

  overrideDraft(key: string): string | undefined {
    if (!OVERRIDE_KEYS.includes(key)) throw new Error('unknown override');
    const value = (JSON.parse(this.other) as Record<string, SettingValue>)[key];
    if (value === undefined) return undefined;
    if (Array.isArray(value)) {
      if (key === 'sniffer.protocols') return value.join(',');
      return value.every((item: string) => /^[a-z0-9.*+_-]+$/i.test(item)) ? value.join('\n') : '';
    }
    return String(value);
  }

  withOverride(key: string, draft?: string): DnsSettings {
    if (!OVERRIDE_KEYS.includes(key)) throw new Error('unknown override');
    const other = JSON.parse(this.other) as Record<string, SettingValue>;
    if (draft === undefined) {
      delete other[key];
    } else {
      const value = overrideValue(key, draft);
      checkOverride(key, value);
      other[key] = value;
    }
    return new DnsSettings(this.mode, this.upstreams, this.outbound, JSON.stringify(other), this.routing);
  }

  withRouting(routing: string): DnsSettings {
    return new DnsSettings(this.mode, this.upstreams, this.outbound, this.other, routing);
  }

  json(): string {
    const values = JSON.parse(this.other) as Record<string, SettingValue>;
    if (this.routing !== 'follow') values['mode'] = this.routing;
    if (this.outbound !== 'follow') values['ipv6'] = this.outbound === 'on';
    if (this.mode !== 'follow') values['dns.ipv6'] = this.mode === 'on';
    if (this.upstreams) {
      const servers = this.upstreams.split('\n');
      for (const server of servers) {
        if (!server || /[\s\x00-\x1f\x7f-\x9f]/.test(server)) throw new Error('invalid DNS server');
      }
      values['dns.nameserver'] = servers;
    }
    return JSON.stringify(values);
  }

  // Never use the effective runtime values here. An absent key means inheritance,
  // and only undo may restore absence. The worker receives this projection only.
  preferences(keys: string[], requireAll: boolean = true): string {
    preferenceSelection(keys);
    const values = JSON.parse(this.json()) as Record<string, SettingValue>;
    const selected: Record<string, SettingValue> = {};
    for (const key of keys) {
      if (values[key] !== undefined) selected[key] = values[key];
      else if (requireAll) throw new Error('inherited preference');
    }
    return JSON.stringify(selected);
  }

  withPreferences(keys: string[], patch: string, undo: boolean = false): DnsSettings {
    preferenceSelection(keys);
    const selected = JSON.parse(patch) as Record<string, SettingValue>;
    if (!selected || typeof selected !== 'object' || Array.isArray(selected) || JSON.stringify(selected) !== patch ||
        Object.keys(selected).some((key: string) => !keys.includes(key))) throw new Error('invalid preference patch');
    const values = JSON.parse(this.json()) as Record<string, SettingValue>;
    for (const key of keys) {
      if (selected[key] !== undefined) values[key] = selected[key];
      else if (undo) delete values[key];
      else throw new Error('missing preference');
    }
    return DnsSettings.parse(JSON.stringify(values));
  }

  static parse(text: string): DnsSettings {
    const values = JSON.parse(text) as Record<string, SettingValue>;
    if (!values || typeof values !== 'object' || Array.isArray(values) || JSON.stringify(values) !== text) {
      throw new Error('invalid DNS settings');
    }
    const other: Record<string, SettingValue> = {};
    for (const key of Object.keys(values)) {
      if (key === 'mode' || key === 'ipv6' || key === 'dns.ipv6' || key === 'dns.nameserver') continue;
      if (OVERRIDE_KEYS.includes(key)) checkOverride(key, values[key]);
      else checkAdvanced(key, values[key]);
      other[key] = values[key];
    }
    const routing = values['mode'];
    if (routing !== undefined && typeof routing !== 'string') throw new Error('invalid routing mode');
    const outbound = values['ipv6'];
    if (outbound !== undefined && typeof outbound !== 'boolean') throw new Error('invalid outbound mode');
    const ipv6 = values['dns.ipv6'];
    const servers = values['dns.nameserver'];
    if (ipv6 !== undefined && typeof ipv6 !== 'boolean') throw new Error('invalid DNS mode');
    if (servers !== undefined && (!Array.isArray(servers) || !servers.length ||
        servers.some((server: string) => typeof server !== 'string' || !server || server.includes('\n')))) {
      throw new Error('invalid DNS list');
    }
    const result = new DnsSettings(ipv6 === undefined ? 'follow' : (ipv6 ? 'on' : 'off'),
      Array.isArray(servers) ? servers.join('\n') : '', outbound === undefined ? 'follow' : (outbound ? 'on' : 'off'),
      JSON.stringify(other), typeof routing === 'string' ? checkedRouting(routing, 'follow') : 'follow');
    // Validate upstream syntax here. The core validates the entire map before save or launch.
    result.json();
    return result;
  }

  private encoded(encode: (text: string) => ArrayBuffer): ArrayBuffer {
    const settings = encode(this.json());
    if (settings.byteLength > DNS_LIMIT) throw new Error('DNS settings too large');
    return settings;
  }

  preview(source: ArrayBuffer, encode: (text: string) => ArrayBuffer,
    request: (profile: ArrayBuffer, settings: ArrayBuffer) => string): SettingsPreview {
    const report = JSON.parse(request(source, this.encoded(encode))) as SettingsResult;
    if (report.status !== 'ok' || report.applied !== false || typeof report.revision !== 'string' ||
        !/^[0-9a-f]{64}$/.test(report.revision) || typeof report.runtime_revision !== 'string' ||
        !/^[0-9a-f]{64}$/.test(report.runtime_revision)) throw new Error('invalid settings report');
    const local = JSON.parse(this.other) as Record<string, SettingValue>;
    for (const key of ADVANCED) {
      const entry = report.settings[key];
      if (entry?.source !== (local[key] === undefined ? 'inherited' : 'local') ||
          (local[key] !== undefined && (FLAGS.includes(key) || key === 'dns.enhanced-mode') && entry.value !== local[key])) {
        throw new Error('invalid DNS settings report');
      }
    }
    const candidates: Record<string, string> = {};
    for (const key of OVERRIDE_KEYS) {
      const entry = report.settings[key];
      if (entry?.source !== (local[key] === undefined ? 'inherited' : 'local')) throw new Error('invalid override origin');
      candidates[key] = candidateLabel(key, entry.value, local[key]);
    }
    const mode = report.settings['mode'];
    const dns = report.settings['dns.ipv6'];
    if (mode.source !== (this.routing === 'follow' ? 'inherited' : 'local') ||
        dns.source !== (this.mode === 'follow' ? 'inherited' : 'local') || typeof dns.value !== 'boolean' ||
        (this.mode !== 'follow' && dns.value !== (this.mode === 'on'))) throw new Error('invalid settings report');
    return { revision: report.revision, runtime: report.runtime_revision, candidates: candidates,
      nextDns: dnsReading(report.settings['dns.enable'].value as boolean, report.settings['dns.enhanced-mode'].value as string),
      vpnBlock: vpnBlock((key: string): SettingValue => report.settings[key].value),
      mtu: (local['tun.mtu'] as number | undefined) ?? 1500,
      routing: checkedRouting(mode.value, this.routing), ipv6: dns.value };
  }

  compose(source: ArrayBuffer, encode: (text: string) => ArrayBuffer,
    request: (profile: ArrayBuffer, settings: ArrayBuffer) => string): RuntimeConfig {
    const result = JSON.parse(request(source, this.encoded(encode))) as RuntimeResult;
    if (result.status !== 'ok' || result.format !== 0 || typeof result.profile !== 'string' ||
        !result.profile.trim() || !result.effective || typeof result.effective !== 'object' ||
        Array.isArray(result.effective)) throw new Error('runtime rejected');
    const block = vpnBlock((key: string): SettingValue => result.effective[key]);
    const ipv6 = result.effective['dns.ipv6'];
    if ((ipv6 !== undefined && typeof ipv6 !== 'boolean') ||
        (this.mode !== 'follow' && ipv6 !== (this.mode === 'on'))) throw new Error('invalid effective IPv6');
    const local = JSON.parse(this.other) as Record<string, SettingValue>;
    for (const key of OVERRIDE_KEYS) {
      if (local[key] !== undefined) candidateLabel(key, result.effective[key], local[key]);
    }
    const bytes = encode(result.profile);
    if (!bytes.byteLength || bytes.byteLength > 8 * 1024 * 1024) throw new Error('runtime size');
    return { bytes: bytes, routing: checkedRouting(result.effective['mode'], this.routing),
      vpnBlock: block,
      mtu: (local['tun.mtu'] as number | undefined) ?? 1500,
      ipv6: typeof ipv6 === 'boolean' ? ipv6 : undefined };
  }

  save(candidate: DnsSettings, preview: (settings: DnsSettings) => SettingsPreview,
    offline: () => boolean, read: () => DnsSettings, replace: (text: string) => void,
    reviewed?: SettingsPreview): SettingsPreview {
    if (!offline()) throw new Error('VPN busy');
    const next = preview(candidate);
    if (!offline()) throw new Error('VPN busy');
    // The core revision binds the source bytes and proposed map. Also compare the full
    // prior map: a concurrent edit to the very key being replaced must conflict too.
    if (reviewed && (reviewed.revision !== next.revision || reviewed.runtime !== next.runtime ||
        reviewed.routing !== next.routing || reviewed.mtu !== next.mtu || reviewed.vpnBlock !== next.vpnBlock)) {
      throw new Error('stale review');
    }
    if (read().json() !== this.json()) throw new Error('stale settings');
    const text = candidate.json();
    replace(text);
    if (read().json() !== text) throw new Error('settings readback failed');
    return next;
  }
}

// Bind even a first import to the original folder. An absent file differs from {}.
export class PreferenceState {
  readonly settings: DnsSettings;
  readonly revision: string;
  readonly folder: string;
  readonly missing: boolean;

  constructor(text: string | undefined, digest: (text: string) => string, folder: string) {
    if (!/^\d+:\d+$/.test(folder)) throw new Error('stale settings');
    this.folder = folder;
    this.missing = text === undefined;
    this.settings = text === undefined ? new DnsSettings() : DnsSettings.parse(text);
    this.revision = this.version(text, digest);
  }

  version(text: string | undefined, digest: (text: string) => string): string {
    return this.folder + ':' + (text === undefined ? 'absent' : digest(text));
  }

  checked(expected: string): DnsSettings {
    if (expected !== this.revision) throw new Error('stale settings');
    return this.settings;
  }
}
