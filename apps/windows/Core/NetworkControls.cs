using System.Net;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public sealed partial class Runtime
{
    public static bool? NetworkFlag(JsonObject? takeover, string key) =>
        takeover?[key] is JsonValue value && value.TryGetValue<bool>(out var flag) ? flag : null;

    public static string? DnsMode(JsonObject? takeover) =>
        takeover?["dns_mode"] is JsonValue value && value.TryGetValue<string>(out var mode) &&
        mode is "fake-ip" or "redir-host" ? mode : null;

    // The review belongs to one child and one operation. Never serialize a revision into UI state or logs.
    public sealed class NetworkReading
    {
        internal ulong Session { get; }
        internal Guid Revision { get; }
        public bool Armed { get; }
        public bool Tripped { get; }
        public bool Probing { get; }
        public bool DnsEnabled { get; }
        public string? Mode { get; }
        public bool Sniffing { get; }

        internal NetworkReading(ulong session, JsonObject report)
        {
            bool Flag(string key) => NetworkFlag(report, key) ?? throw new InvalidDataException();
            if (report.Count != 8 || report["status"] is not JsonValue status || !status.TryGetValue<string>(out var result) ||
                result != "ok" || report["revision"] is not JsonValue version || !version.TryGetValue<string>(out var text) ||
                text?.Length != 36 || !Guid.TryParseExact(text, "D", out var revision) || revision == Guid.Empty)
                throw new InvalidDataException();
            Session = session;
            Revision = revision;
            Armed = Flag("kill_switch");
            Tripped = Flag("kill_switch_tripped");
            Probing = Flag("health_probes");
            DnsEnabled = Flag("dns_enabled");
            Mode = DnsMode(report);
            Sniffing = Flag("sniff_enabled");
            if ((Tripped && (!Armed || Probing)) || !report.ContainsKey("dns_mode") ||
                (Mode == null && (DnsEnabled || report["dns_mode"] != null))) throw new InvalidDataException();
        }

        public bool Matches(JsonObject? snapshot) => snapshot?["takeover"] is JsonObject takeover &&
            NetworkFlag(takeover, "kill_switch") == Armed && NetworkFlag(takeover, "kill_switch_tripped") == Tripped &&
            HealthProbes(snapshot) == Probing && NetworkFlag(takeover, "sniff_enabled") == Sniffing &&
            NetworkFlag(takeover, "dns_enabled") == DnsEnabled && (!DnsEnabled || DnsMode(takeover) == Mode);

        internal bool Allows(string op) => op switch
        {
            "arm" => !Armed,
            "disarm" => Armed && !Tripped,
            "reset" => Tripped,
            "start" => !Probing && !Tripped,
            "stop" => Probing,
            _ => false
        };

        internal bool Confirms(NetworkReading previous, string op) => Revision != previous.Revision &&
            Armed == (op switch { "arm" => true, "disarm" => false, _ => previous.Armed }) && !Tripped &&
            Probing == (op switch { "start" => true, "stop" => false, _ => previous.Probing }) &&
            DnsEnabled == previous.DnsEnabled && Mode == previous.Mode && Sniffing == previous.Sniffing;
    }

    private async Task<NetworkReading> PostNetwork(ulong session, object command)
    {
        if (!Running || session != SessionId ||
            controller!.DefaultRequestHeaders.Authorization is not { Scheme: "Bearer", Parameter.Length: > 0 })
            throw new InvalidOperationException();
        using var response = await Send(HttpMethod.Post, "v2/network-controls", command);
        response.EnsureSuccessStatusCode();
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentLength is > 4096)
            throw new InvalidDataException();
        var bytes = await response.Content.ReadAsByteArrayAsync();
        if (!Running || session != SessionId) throw new InvalidOperationException();
        if (bytes.Length > 4096 || JsonNode.Parse(bytes) is not JsonObject report) throw new InvalidDataException();
        return new NetworkReading(session, report);
    }

    public Task<NetworkReading> ReadNetwork() => PostNetwork(SessionId, new { op = "status" });

    public async Task<NetworkReading> ChangeNetwork(NetworkReading reviewed, string op)
    {
        if (!reviewed.Allows(op)) throw new InvalidOperationException();
        var receipt = await PostNetwork(reviewed.Session, new { op, revision = reviewed.Revision });
        if (!receipt.Confirms(reviewed, op)) throw new InvalidDataException();
        var current = await PostNetwork(reviewed.Session, new { op = "status" });
        if (current.Revision != receipt.Revision || !current.Confirms(reviewed, op)) throw new InvalidDataException();
        return current;
    }
}
