using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public sealed class DnsOverrides(bool? enable = null, bool? ipv6 = null, string upstream = "")
{
    private const int Limit = 65536;
    public bool? Enable { get; } = enable;
    public bool? Ipv6 { get; } = ipv6;
    public string Upstream { get; } = upstream;
    private JsonObject Other { get; init; } = new();
    public bool? OutboundIpv6 { get; private init; }
    public bool Empty => Other.Count == 0 && OutboundIpv6 == null && Enable == null && Ipv6 == null && string.IsNullOrWhiteSpace(Upstream);

    public DnsOverrides Edit(bool? enabled, bool? queries, bool? outbound, string upstream) =>
        new(enabled, queries, upstream) { Other = Other, OutboundIpv6 = outbound };

    private JsonObject Values()
    {
        var result = Other.DeepClone().AsObject();
        if (OutboundIpv6 is bool outbound) result["ipv6"] = outbound;
        if (Enable is bool enabled) result["dns.enable"] = enabled;
        if (Ipv6 is bool v6) result["dns.ipv6"] = v6;
        if (!string.IsNullOrWhiteSpace(Upstream))
        {
            var servers = Upstream.Split(',', StringSplitOptions.TrimEntries);
            if (servers.Any(string.IsNullOrEmpty)) throw new InvalidDataException();
            result["dns.nameserver"] = JsonSerializer.SerializeToNode(servers);
        }
        return result;
    }

    public byte[] Encode()
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(Values());
        if (bytes.Length > Limit) throw new InvalidDataException();
        return bytes;
    }

    public static DnsOverrides Load(string path)
    {
        try
        {
            using var file = File.OpenRead(path);
            if (file.Length is < 2 or > Limit) throw new InvalidDataException();
            var obj = JsonNode.Parse(file)!.AsObject();
            var other = obj.DeepClone().AsObject();
            foreach (var key in new[] { "dns.enable", "dns.ipv6", "dns.nameserver", "ipv6" }) other.Remove(key);
            var servers = obj["dns.nameserver"]?.AsArray().Select(value => value!.GetValue<string>());
            var settings = new DnsOverrides((bool?)obj["dns.enable"], (bool?)obj["dns.ipv6"],
                servers == null ? "" : string.Join(", ", servers)) { Other = other, OutboundIpv6 = (bool?)obj["ipv6"] };
            if (!JsonNode.DeepEquals(obj, settings.Values())) throw new InvalidDataException();
            return settings;
        }
        catch (FileNotFoundException) { return new(); }
        catch (DirectoryNotFoundException) { return new(); }
    }

    public async Task<T> Save<T>(string path, Func<byte[], Task<T>> validate, DnsOverrides? expected = null)
    {
        var bytes = Encode();
        var validated = await validate(bytes);
        var directory = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(directory);
        using var guard = new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        if (expected != null && !JsonNode.DeepEquals(Load(path).Values(), expected.Values()))
            throw new InvalidDataException();
        var staging = Path.Combine(directory, Path.GetRandomFileName());
        bool created = false;
        try
        {
            using (var file = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                await file.WriteAsync(bytes);
                file.Flush(true);
            }
            File.Move(staging, path, overwrite: true);
            created = false;
            return validated;
        }
        finally { if (created) File.Delete(staging); }
    }
}
