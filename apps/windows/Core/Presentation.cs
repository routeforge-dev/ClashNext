using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public static class Presentation
{
    // Names are profile-controlled and can themselves be URLs or credentials.
    // Keep the original only in memory for controller mutations.
    public static string Alias(string? name, string role) => name switch
    {
        null or "" => "—", "DIRECT" or "GLOBAL" or "REJECT" or "REJECT-DROP" => name,
        _ => role + " " + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..8]
    };
    public static string Number(JsonNode? value) => value is JsonValue n && n.TryGetValue<ulong>(out var v) ? v.ToString("N0") : "—";
    public static string DnsResult(Runtime.DnsReport report)
    {
        if (report.status == "ok" && report.source == "fake_ip_pool")
            return "Fake-IP 反查 │ " + (report.domain ?? "当前池中没有此映射。");
        string status = report.status switch
        {
            "ok" => "查询成功", "blocked" => "已按配置禁用 AAAA", "no_records" => "无此类型的记录",
            "dns_unavailable" => "当前连接的 DNS 不可用。", "timeout" => "DNS 查询超时。",
            "invalid_query" => "查询无效，请检查域名或 Fake-IP。", "resolution_failed" => "DNS 解析失败，请检查当前配置的上游。",
            _ => throw new InvalidDataException()
        };
        if (report.addresses == null) return status;
        string source = report.source switch
        {
            "local" => "本地记录", "nameserver_policy" => "分流策略", "direct" => "直连 DNS",
            "magic_dns" => "MagicDNS", "upstream" => "上游", "aaaa_disabled" => "AAAA 已关闭",
            _ => throw new InvalidDataException()
        };
        var ttl = report.ttl is uint seconds ? $"{seconds} s" : "—";
        var answer = report.addresses.Length == 0 ? "" : "\n" + string.Join("\n", report.addresses);
        return $"{report.type} │ {status} │ 来源：{source} │ {report.elapsed_ms} ms{answer}\n" +
            $"TTL {ttl} │ Fake-IP {report.fake_ip ?? "—"}";
    }
    public static string Trace(JsonObject trace)
    {
        var dns = (string?)trace["dns_step"]?["status"];
        var rule = (string?)trace["rule_step"]?["status"];
        var action = (string?)trace["final_action"];
        var groups = trace["group_hops"]!.AsArray().Select(h => Alias((string?)h?["group"], "Group"));
        var chain = trace["outbound_chain"]!.AsArray().Select(h => Alias((string?)h?["node"], "Node"));
        var hops = string.Join(" → ", groups.Concat(chain));
        return $"Live decision · DNS {SafeCode(dns)} → rule {SafeCode(rule)} #{Number(trace["rule_step"]?["rule_index"])}\n" +
            (hops.Length == 0 ? "" : hops + " → ") + SafeCode(action);
    }
    private static string SafeCode(string? s) => s is "matched" or "no_match" or "needs_address" or "bypassed_by_mode" or
        "direct" or "proxy" or "reject" or "reject_drop" or "dns_resolved" or "domain_passthrough" or "numeric_ip" or
        "fake_ip_recovered" or "not_requested" or "not_resolved" ? s : "—";
}
