export const DNS_LIMIT = 65536;

export interface RuntimeConfig {
  bytes: ArrayBuffer;
  ipv6: boolean | undefined;
}

interface RuntimeResult {
  status: string;
  format: number;
  profile: string;
  effective: Record<string, boolean>;
}

type SettingValue = boolean | string | number | string[] | Record<string, string>;
const OTHER_KEYS: string[] = ['mode', 'mixed-port', 'log-level', 'dns.enable', 'dns.enhanced-mode',
  'dns.listen', 'dns.fake-ip-range', 'dns.fake-ip-range6', 'dns.x-clashnext-exclude-simple-hostnames',
  'dns.direct-nameserver', 'dns.default-nameserver', 'dns.fake-ip-filter', 'dns.nameserver-policy', 'hosts'];
export class DnsSettings {
  readonly mode: string;
  readonly upstreams: string;
  readonly outbound: string;
  private readonly other: string;

  constructor(mode: string = 'follow', upstreams: string = '', outbound: string = 'follow', other: string = '{}') {
    if (!['follow', 'on', 'off'].includes(outbound)) throw new Error('invalid outbound mode');
    this.outbound = outbound;
    this.other = other;
    if (!['follow', 'on', 'off'].includes(mode)) throw new Error('invalid DNS mode');
    this.mode = mode;
    this.upstreams = upstreams;
  }

  edit(mode: string, upstreams: string, outbound: string = this.outbound): DnsSettings {
    return new DnsSettings(mode, upstreams, outbound, this.other);
  }

  json(): string {
    const values = JSON.parse(this.other) as Record<string, SettingValue>;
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
      if (key === 'ipv6' || key === 'dns.ipv6' || key === 'dns.nameserver') continue;
      if (!OTHER_KEYS.includes(key)) throw new Error('unknown setting');
      other[key] = values[key];
    }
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
      JSON.stringify(other));
    // Validate upstream syntax here. The core validates the entire map before save or launch.
    result.json();
    return result;
  }

  compose(source: ArrayBuffer, encode: (text: string) => ArrayBuffer,
    request: (profile: ArrayBuffer, settings: ArrayBuffer) => string): RuntimeConfig {
    const settings = encode(this.json());
    if (settings.byteLength > DNS_LIMIT) throw new Error('DNS settings too large');
    const result = JSON.parse(request(source, settings)) as RuntimeResult;
    if (result.status !== 'ok' || result.format !== 0 || typeof result.profile !== 'string' ||
        !result.profile.trim() || !result.effective || typeof result.effective !== 'object' ||
        Array.isArray(result.effective)) throw new Error('runtime rejected');
    const ipv6 = result.effective['dns.ipv6'];
    if ((ipv6 !== undefined && typeof ipv6 !== 'boolean') ||
        (this.mode !== 'follow' && ipv6 !== (this.mode === 'on'))) throw new Error('invalid effective IPv6');
    const bytes = encode(result.profile);
    if (!bytes.byteLength || bytes.byteLength > 8 * 1024 * 1024) throw new Error('runtime size');
    return { bytes: bytes, ipv6: ipv6 };
  }

  save(candidate: DnsSettings, preview: (settings: DnsSettings) => RuntimeConfig,
    offline: () => boolean, read: () => DnsSettings, replace: (text: string) => void): RuntimeConfig {
    if (!offline()) throw new Error('VPN busy');
    const runtime = preview(candidate);
    if (read().json() !== this.json() || !offline()) throw new Error('stale DNS settings');
    replace(candidate.json());
    return runtime;
  }
}
