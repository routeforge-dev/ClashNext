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

// Only the two flat override keys cross the persistence and FFI boundaries.
export class DnsSettings {
  readonly mode: string;
  readonly upstreams: string;

  constructor(mode: string = 'follow', upstreams: string = '') {
    if (!['follow', 'on', 'off'].includes(mode)) throw new Error('invalid DNS mode');
    this.mode = mode;
    this.upstreams = upstreams;
  }

  json(): string {
    const values: Record<string, boolean | string[]> = {};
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
    const values = JSON.parse(text) as Record<string, boolean | string[]>;
    const ipv6 = values['dns.ipv6'];
    const servers = values['dns.nameserver'];
    if (ipv6 !== undefined && typeof ipv6 !== 'boolean') throw new Error('invalid DNS mode');
    if (servers !== undefined && (!Array.isArray(servers) || !servers.length ||
        servers.some((server: string) => typeof server !== 'string' || server.includes('\n')))) {
      throw new Error('invalid DNS list');
    }
    const result = new DnsSettings(ipv6 === undefined ? 'follow' : (ipv6 ? 'on' : 'off'),
      Array.isArray(servers) ? servers.join('\n') : '');
    // The private file is always written by json(). Never drop unknown or duplicate keys on edit.
    if (result.json() !== text) throw new Error('invalid DNS settings');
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
