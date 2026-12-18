export const DNS_LIMIT = 65536;

export interface RuntimeConfig {
  bytes: ArrayBuffer;
  routing: string;
  ipv6: boolean | undefined;
}

export interface SettingsPreview {
  revision: string;
  routing: string;
  ipv6: boolean;
}

interface SettingEntry {
  source: string;
  value: string | boolean;
}

interface SettingsResult {
  status: string;
  applied: boolean;
  revision: string;
  settings: Record<string, SettingEntry>;
}

export function checkedRouting(value: string | boolean, expected: string): string {
  if (typeof value !== 'string' || !['rule', 'global', 'direct'].includes(value) ||
      (expected !== 'follow' && value !== expected)) throw new Error('invalid routing mode');
  return value;
}

interface RuntimeResult {
  status: string;
  format: number;
  profile: string;
  effective: Record<string, string | boolean>;
}

type SettingValue = boolean | string | number | string[] | Record<string, string>;
const FLAGS = ['dns.enable', 'dns.x-clashnext-exclude-simple-hostnames'];
const LISTS = ['dns.direct-nameserver', 'dns.default-nameserver', 'dns.fake-ip-filter'];
const MAPS = ['hosts', 'dns.nameserver-policy'];
const SCALARS = ['dns.listen', 'dns.fake-ip-range', 'dns.fake-ip-range6', 'dns.enhanced-mode'];
const ADVANCED = FLAGS.concat(LISTS, MAPS, SCALARS);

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

  static parse(text: string): DnsSettings {
    const values = JSON.parse(text) as Record<string, SettingValue>;
    if (!values || typeof values !== 'object' || Array.isArray(values) || JSON.stringify(values) !== text) {
      throw new Error('invalid DNS settings');
    }
    const other: Record<string, SettingValue> = {};
    for (const key of Object.keys(values)) {
      if (key === 'mode' || key === 'ipv6' || key === 'dns.ipv6' || key === 'dns.nameserver') continue;
      if (key !== 'mixed-port' && key !== 'log-level') checkAdvanced(key, values[key]);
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
      JSON.stringify(other), routing === undefined ? 'follow' : checkedRouting(routing, 'follow'));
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
        !/^[0-9a-f]{64}$/.test(report.revision)) throw new Error('invalid settings report');
    const local = JSON.parse(this.other) as Record<string, SettingValue>;
    for (const key of ADVANCED) {
      const entry = report.settings[key];
      if (entry?.source !== (local[key] === undefined ? 'inherited' : 'local') ||
          (local[key] !== undefined && (FLAGS.includes(key) || key === 'dns.enhanced-mode') && entry.value !== local[key])) {
        throw new Error('invalid DNS settings report');
      }
    }
    const mode = report.settings['mode'];
    const dns = report.settings['dns.ipv6'];
    if (mode.source !== (this.routing === 'follow' ? 'inherited' : 'local') ||
        dns.source !== (this.mode === 'follow' ? 'inherited' : 'local') || typeof dns.value !== 'boolean' ||
        (this.mode !== 'follow' && dns.value !== (this.mode === 'on'))) throw new Error('invalid settings report');
    return { revision: report.revision, routing: checkedRouting(mode.value, this.routing), ipv6: dns.value };
  }

  compose(source: ArrayBuffer, encode: (text: string) => ArrayBuffer,
    request: (profile: ArrayBuffer, settings: ArrayBuffer) => string): RuntimeConfig {
    const result = JSON.parse(request(source, this.encoded(encode))) as RuntimeResult;
    if (result.status !== 'ok' || result.format !== 0 || typeof result.profile !== 'string' ||
        !result.profile.trim() || !result.effective || typeof result.effective !== 'object' ||
        Array.isArray(result.effective)) throw new Error('runtime rejected');
    const ipv6 = result.effective['dns.ipv6'];
    if ((ipv6 !== undefined && typeof ipv6 !== 'boolean') ||
        (this.mode !== 'follow' && ipv6 !== (this.mode === 'on'))) throw new Error('invalid effective IPv6');
    const bytes = encode(result.profile);
    if (!bytes.byteLength || bytes.byteLength > 8 * 1024 * 1024) throw new Error('runtime size');
    return { bytes: bytes, routing: checkedRouting(result.effective['mode'], this.routing), ipv6: ipv6 };
  }

  save(candidate: DnsSettings, preview: (settings: DnsSettings) => SettingsPreview,
    offline: () => boolean, read: () => DnsSettings, replace: (text: string) => void,
    reviewed?: SettingsPreview): SettingsPreview {
    if (!offline()) throw new Error('VPN busy');
    const next = preview(candidate);
    // The core revision binds the source bytes and proposed map. Also compare the full
    // prior map: a concurrent edit to the very key being replaced must conflict too.
    if ((reviewed && (reviewed.revision !== next.revision || reviewed.routing !== next.routing)) ||
        !offline() || read().json() !== this.json()) throw new Error('stale settings');
    const text = candidate.json();
    replace(text);
    if (read().json() !== text) throw new Error('settings readback failed');
    return next;
  }
}
