using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public sealed class DnsOverrides
{
    private const int Limit = 65536;
    private readonly JsonObject values;
    public DnsOverrides() : this(new JsonObject()) { }
    private DnsOverrides(JsonObject values) => this.values = values;
    public bool? Enable => (bool?)values["dns.enable"];
    public bool? Ipv6 => (bool?)values["dns.ipv6"];
    public bool? OutboundIpv6 => (bool?)values["ipv6"];
    public string? Mode => (string?)values["mode"];
    public bool Empty => values.Count == 0;
    public bool Contains(string key) => values.ContainsKey(key);
    public DnsOverrides WithMode(string? mode) => Edit("mode", mode);

    private static string Text(JsonNode? value) => value?.GetValueKind() == JsonValueKind.String &&
        value.GetValue<string>() is string text && !string.IsNullOrWhiteSpace(text) && !text.Any(char.IsControl)
        ? text : throw new InvalidDataException();

    // Materialize nested maps before cloning or comparing: JsonNode otherwise keeps duplicate keys lazy.
    private static void CheckShape(string key, JsonNode? value)
    {
        bool valid = key switch
        {
            "mode" => Text(value) is "rule" or "global" or "direct",
            "allow-lan" => value?.GetValueKind() == JsonValueKind.False,
            "log-level" => Text(value) is "silent" or "error" or "warning" or "info" or "debug",
            "mixed-port" => value?.GetValue<int>() is > 0 and <= 65535,
            "tun.mtu" => value?.GetValue<int>() is >= 1280 and <= 9000,
            "sniffer.enable" or "tun.auto-route" or "tun.auto-detect-interface" or "tun.strict-route" =>
                value?.GetValueKind() is JsonValueKind.True or JsonValueKind.False,
            "sniffer.protocols" => value is JsonArray protocols && protocols.Count is 1 or 2 &&
                protocols.All(item => Text(item) is "tls" or "http"),
            "sniffer.skip-domain" => value is JsonArray domains && domains.Count <= 128 &&
                domains.All(item => System.Text.Encoding.UTF8.GetByteCount(Text(item)) <= 255),
            "dns.enable" or "dns.ipv6" or "ipv6" or "dns.x-clashnext-exclude-simple-hostnames" =>
                value?.GetValueKind() is JsonValueKind.True or JsonValueKind.False,
            "dns.enhanced-mode" => Text(value) is "fake-ip" or "redir-host",
            "dns.listen" or "dns.fake-ip-range" or "dns.fake-ip-range6" => Text(value).Length > 0,
            "hosts" or "dns.nameserver-policy" => value is JsonObject map && map.All(pair => Text(pair.Value).Length > 0),
            "dns.nameserver" or "dns.direct-nameserver" or "dns.default-nameserver" or "dns.fake-ip-filter" =>
                value is JsonArray items && (key == "dns.fake-ip-filter" || items.Count is >= 1 and <= 32) &&
                items.All(item => Text(item).Length > 0),
            _ => false
        };
        if (!valid) throw new InvalidDataException();
    }

    // A null edit alone removes a key. Empty maps and filter lists are explicit overrides.
    public DnsOverrides Edit(string key, string? input)
    {
        JsonNode? value = null;
        if (input != null)
        {
            var text = input.Trim();
            if (text.Length is 0 or > Limit) throw new InvalidDataException();
            try
            {
                value = key switch
                {
                    "mixed-port" or "tun.mtu" => text.All(char.IsAsciiDigit) && int.TryParse(text, out int number)
                        ? JsonValue.Create(number) : throw new InvalidDataException(),
                    "log-level" => JsonValue.Create(text),
                    "allow-lan" when text == "false" => JsonValue.Create(false),
                    "sniffer.enable" or "tun.auto-route" or "tun.auto-detect-interface" or "tun.strict-route" or
                    "dns.enable" or "dns.ipv6" or "ipv6" or "dns.x-clashnext-exclude-simple-hostnames" =>
                        text switch { "true" => JsonValue.Create(true), "false" => JsonValue.Create(false), _ => throw new InvalidDataException() },
                    "hosts" or "dns.nameserver-policy" => JsonNode.Parse(text),
                    "sniffer.protocols" or "sniffer.skip-domain" or
                    "dns.nameserver" or "dns.direct-nameserver" or "dns.default-nameserver" or "dns.fake-ip-filter" =>
                        text.StartsWith('[') && text.EndsWith(']') ? JsonNode.Parse(text) :
                        JsonSerializer.SerializeToNode(text.ReplaceLineEndings(",").Split(',', StringSplitOptions.TrimEntries)),
                    "mode" or "dns.enhanced-mode" or "dns.listen" or "dns.fake-ip-range" or "dns.fake-ip-range6" => JsonValue.Create(text),
                    _ => throw new InvalidDataException()
                };
                CheckShape(key, value);
            }
            catch (Exception error) when (error is JsonException or ArgumentException) { throw new InvalidDataException(); }
        }
        var copy = values.DeepClone().AsObject();
        if (value == null) copy.Remove(key);
        else copy[key] = value;
        return new(copy);
    }

    // Custom paths and query strings can carry resolver credentials. Never prefill them or
    // serialize a masked value back to disk: the editor can replace or inherit the entire key.
    private static bool PrivateEndpoint(string endpoint)
    {
        if (endpoint.IndexOfAny(['@', '?', '#', '%', '\\']) >= 0) return true;
        int scheme = endpoint.IndexOf("://", StringComparison.Ordinal);
        int path = endpoint.IndexOf('/', scheme < 0 ? 0 : scheme + 3);
        return path >= 0 && endpoint.AsSpan(path) is not ("/" or "/dns-query");
    }

    public string? Read(string key)
    {
        var value = values[key];
        if (value == null) return null;
        if (value is JsonArray items)
        {
            if (key != "dns.fake-ip-filter" && items.Any(item => PrivateEndpoint(Text(item)))) return null;
            if (items.Count == 0 || items.Any(item => Text(item).Contains(',') || Text(item).Trim() != Text(item) ||
                (key == "sniffer.skip-domain" && Text(item).StartsWith('[')))) return items.ToJsonString();
            return string.Join(", ", items.Select(Text));
        }
        if (key == "dns.nameserver-policy" && value.AsObject().Any(item => PrivateEndpoint(Text(item.Value))))
            return null;
        return value.GetValueKind() == JsonValueKind.String ? Text(value) : value.ToJsonString();
    }

    public byte[] Encode()
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(values);
        if (bytes.Length > Limit) throw new InvalidDataException();
        return bytes;
    }

    public static DnsOverrides Load(string path)
    {
        try
        {
            using var file = File.OpenRead(path);
            if (file.Length is < 2 or > Limit) throw new InvalidDataException();
            if (JsonNode.Parse(file) is not JsonObject obj) throw new InvalidDataException();
            foreach (var (key, value) in obj) CheckShape(key, value);
            return new(obj);
        }
        catch (FileNotFoundException) { return new(); }
        catch (DirectoryNotFoundException) { return new(); }
        catch (Exception error) when (error is JsonException or ArgumentException or InvalidOperationException or FormatException)
        { throw new InvalidDataException(); }
    }

    public bool HasSameValues(DnsOverrides other) => JsonNode.DeepEquals(other.values, values);
    public bool Matches(string path) => HasSameValues(Load(path));

    // The controller needs an existing private file even when all values are inherited.
    public static async Task EnsureFile(string path)
    {
        if (File.Exists(path)) return;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        await Replace(path, "{}"u8.ToArray(), overwrite: false);
    }

    public async Task<T> Save<T>(string path, Func<byte[], Task<T>> validate, DnsOverrides expected)
    {
        var bytes = Encode();
        var validated = await validate(bytes);
        var directory = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(directory);
        using var guard = new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        await Replace(path, bytes, overwrite: true, expected);
        if (!Matches(path)) throw new InvalidDataException();
        return validated;
    }

    private static async Task Replace(string path, byte[] bytes, bool overwrite, DnsOverrides? expected = null)
    {
        var staging = Path.Combine(Path.GetDirectoryName(path)!, Path.GetRandomFileName());
        bool created = false;
        try
        {
            using (var file = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                await file.WriteAsync(bytes);
                file.Flush(true);
            }
            if (expected != null && !expected.Matches(path)) throw new InvalidDataException();
            File.Move(staging, path, overwrite);
            created = false;
        }
        finally { if (created) File.Delete(staging); }
    }
}
