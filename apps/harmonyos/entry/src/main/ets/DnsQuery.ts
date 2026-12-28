export interface DnsRequest {
  name: string;
  type: string;
}

interface DnsReport {
  status: string;
  type: string;
  source: string;
  addresses: string[];
  ttl: number | null;
  fake_ip: string | null;
  elapsed_ms: number;
  domain: string | null;
}

function sourceLabel(source: string): string {
  switch (source) {
    case 'local': return '本地记录';
    case 'cache': return 'DNS 缓存';
    case 'nameserver_policy': return '域名策略';
    case 'direct': return '直连 DNS';
    case 'magic_dns': return 'MagicDNS';
    case 'upstream': return '默认上游';
    case 'aaaa_disabled': return '已关闭 AAAA 解析';
    default: throw new Error('unknown DNS source');
  }
}

function validField(value: string | null): boolean {
  return typeof value === 'string' && value.length > 0 && !/[\s\x00-\x1f\x7f]/.test(value);
}

function describeDns(report: DnsReport, type: string): string {
  switch (report.status) {
    case 'invalid_query': return type === 'reverse' ? '请输入有效的 IP 地址。' : '请输入有效的域名。';
    case 'dns_unavailable': return '当前 VPN 的 DNS 不可用。';
    case 'resolution_failed': return '解析失败，请检查当前 VPN 的 DNS 设置。';
    case 'timeout': return 'DNS 查询超时，请重试。';
  }
  if (type === 'reverse') {
    if (report.status !== 'ok' || report.source !== 'fake_ip_pool' ||
        (report.domain !== null && !validField(report.domain))) throw new Error('invalid Fake-IP reply');
    return report.domain === null ? '当前 VPN 没有此 Fake-IP 的映射。' : `Fake-IP 映射 / ${report.domain}`;
  }
  if (report.type !== type || !Array.isArray(report.addresses) || !report.addresses.every(validField) ||
      !Number.isSafeInteger(report.elapsed_ms) || report.elapsed_ms < 0 ||
      (report.ttl !== null && (!Number.isSafeInteger(report.ttl) || report.ttl < 0)) ||
      (report.fake_ip !== null && !validField(report.fake_ip))) throw new Error('invalid DNS reply');
  const blocked = report.source === 'aaaa_disabled';
  const expected = blocked ? 'blocked' : (report.addresses.length ? 'ok' : 'no_records');
  if (report.status !== expected || (blocked && (type !== 'AAAA' || report.addresses.length > 0))) {
    throw new Error('inconsistent DNS reply');
  }
  const lines: string[] = [`${type} / ${sourceLabel(report.source)} / ${report.elapsed_ms} ms`];
  if (!blocked) lines.push(report.addresses.length ? report.addresses.join('\n') : `没有 ${type} 记录。`);
  lines.push(report.ttl === null ? 'TTL / 未提供' : `TTL / ${report.ttl} 秒`);
  lines.push(`Fake-IP / ${report.fake_ip ?? '暂无映射'}`);
  return lines.join('\n');
}

export async function queryDns(request: DnsRequest, resolve: (name: string, kind: number) => Promise<string>): Promise<string> {
  const type = request.type;
  const kind = type === 'A' ? 1 : (type === 'AAAA' ? 28 : (type === 'reverse' ? 12 : 0));
  if (!kind || !validField(request.name) || request.name.length > 255 || Object.keys(request).length !== 2) {
    throw new Error('invalid DNS request');
  }
  const json = await resolve(request.name, kind);
  return describeDns(JSON.parse(json) as DnsReport, type);
}
