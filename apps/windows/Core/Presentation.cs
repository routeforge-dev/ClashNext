using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public static class RuleSplice
{
    private static readonly System.Text.UTF8Encoding Utf8 = new(false, true);
    private static (int Start, int End) Bounds(byte[] bytes, System.Text.Json.Nodes.JsonNode? range)
    {
        if (range is not System.Text.Json.Nodes.JsonObject obj || (int?)obj["start"] is not int start ||
            (int?)obj["end"] is not int end || start < 0 || end < start || end > bytes.Length ||
            (start < bytes.Length && (bytes[start] & 192) == 128) || (end < bytes.Length && (bytes[end] & 192) == 128))
            throw new InvalidDataException();
        return (start, end);
    }

    public static string Slice(byte[] bytes, System.Text.Json.Nodes.JsonNode? range)
    {
        var (start, end) = Bounds(bytes, range);
        if (start == end) throw new InvalidDataException();
        return Utf8.GetString(bytes, start, end - start);
    }

    public static string Apply(byte[] bytes, System.Text.Json.Nodes.JsonObject plan)
    {
        var (start, end) = Bounds(bytes, plan);
        if (plan["parts"] is not System.Text.Json.Nodes.JsonArray parts) throw new InvalidDataException();
        using var output = new MemoryStream(bytes.Length);
        output.Write(bytes, 0, start);
        foreach (var part in parts)
        {
            if (part is System.Text.Json.Nodes.JsonValue literal) output.Write(Utf8.GetBytes(literal.GetValue<string>()));
            else
            {
                var (from, to) = Bounds(bytes, part);
                output.Write(bytes, from, to - from);
            }
            if (output.Length > 256 * 1024) throw new InvalidDataException();
        }
        output.Write(bytes, end, bytes.Length - end);
        if (output.Length is < 1 or > 262144 || output.GetBuffer().AsSpan(0, (int)output.Length).SequenceEqual(bytes))
            throw new InvalidDataException();
        return Utf8.GetString(output.GetBuffer(), 0, (int)output.Length);
    }
}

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
    // `session` is the revision a running session reported, null while disconnected. Only that report
    // together with the store checkpoint means 已生效; a save or a failed start never does.
    public static string ManagedVersion(string reviewed, string? saved, string? applied, string? session, bool failed = false)
    {
        string version = $"托管版本 {reviewed[..12]}";
        if (session != null)
            return session == reviewed && applied == reviewed ? $"{version} 已生效。"
                : "托管版本的生效状态未确认，请断开后重新打开托管副本核对。";
        if (saved != reviewed) return "托管副本已在应用外更改，请重新打开托管副本。";
        if (failed) return $"{version} 应用失败，未生效。" +
            (applied == null || applied == reviewed ? "" : $"上次生效的版本 {applied[..12]} 仍保留。");
        return $"{version} 已保存，待重连生效。" +
            (applied == null ? "" : applied == reviewed ? "上次连接使用的也是此版本。" : $"上次生效的版本为 {applied[..12]}。");
    }
    // A pending save can be discarded only while disconnected, towards a different version that took effect.
    public static bool ManagedUndoable(string reviewed, string? saved, string? applied, bool connected) =>
        !connected && saved == reviewed && applied != null && applied != reviewed;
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
            "local" => "本地记录", "cache" => "DNS 缓存", "nameserver_policy" => "域名策略",
            "direct" => "直连 DNS", "magic_dns" => "MagicDNS", "upstream" => "默认上游",
            "aaaa_disabled" => "已关闭 AAAA 解析",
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
        return $"实时决策 │ DNS {TraceLabel(dns)} → 规则 {TraceLabel(rule)} #{Number(trace["rule_step"]?["rule_index"])}\n" +
            (hops.Length == 0 ? "" : hops + " → ") + TraceLabel(action);
    }
    private static string TraceLabel(string? code) => code switch
    {
        "matched" => "已命中", "no_match" => "未命中", "needs_address" => "需要解析 IP", "bypassed_by_mode" => "按路由模式跳过",
        "direct" => "直连", "proxy" => "代理", "reject" => "拒绝", "reject_drop" => "丢弃",
        "dns_resolved" => "已解析", "domain_passthrough" => "域名透传", "numeric_ip" => "IP 地址",
        "fake_ip_cached" => "已缓存 Fake-IP", "fake_ip_recovered" => "已还原 Fake-IP 对应的域名",
        "not_requested" => "未请求", "not_resolved" => "未解析", _ => "—"
    };
}
