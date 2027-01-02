using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

// Deliberately not a record: the endpoint must never appear in generated diagnostics.
public sealed class TunCaptureFilter
{
    internal readonly IPAddress Peer;
    internal readonly ushort Port;
    internal readonly string Protocol, Direction;

    private TunCaptureFilter(IPAddress peer, ushort port, string protocol, string direction) =>
        (Peer, Port, Protocol, Direction) = (peer, port, protocol, direction);

    public static TunCaptureFilter? Parse(string peer, string port, string protocol, string direction)
    {
        if (protocol is not ("tcp" or "udp") || direction is not ("in" or "out" or "both") ||
            port.Length is < 1 or > 5 || !port.All(char.IsAsciiDigit) ||
            !ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var number) || number == 0 ||
            peer.Length is < 2 or > 45 || peer.Any(c => !char.IsAsciiHexDigit(c) && c is not ('.' or ':')) ||
            !IPAddress.TryParse(peer, out var address)) return null;
        // IPAddress also parses abbreviated, octal and integer IPv4 literals. Never reinterpret user input.
        if (peer.Contains('.'))
        {
            var tail = peer[(peer.LastIndexOf(':') + 1)..];
            if (!IPAddress.TryParse(tail, out var v4) || v4.ToString() != tail) return null;
        }
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            if (address.ToString() != peer || address.Equals(IPAddress.Any) || address.Equals(IPAddress.Broadcast) ||
                address.GetAddressBytes()[0] is >= 224 and <= 239) return null;
        }
        else if (address.IsIPv6Multicast || address.IsIPv4MappedToIPv6 || address.Equals(IPAddress.IPv6Any)) return null;
        return new(address, number, protocol, direction);
    }
}

// One control surface, pinned to one supervised child. Status may reveal someone else's
// recording; it is never sufficient to authorize export or automatic cleanup of that recording.
public sealed class TunCaptureSession
{
    private readonly Runtime runtime;
    private readonly ulong session;
    private readonly TunCaptureState state = new();
    private TaskCompletionSource? drained;
    private bool closed;

    internal TunCaptureSession(Runtime runtime, ulong session) => (this.runtime, this.session) = (runtime, session);
    public bool Current => !closed && session == runtime.SessionId && runtime.TunActive;
    public bool Busy { get; private set; }
    public bool Idle => state.Status == "idle";
    public bool Recording => state.Status == "recording";
    public bool Stopped => state.Status == "stopped";
    public int Packets => state.Packets;
    public string? Reason => state.Reason;
    public bool CanExport => Current && state.CanExport;

    public Task RefreshAsync() => Execute("status");
    public Task StartAsync(TunCaptureFilter confirmed) => Execute("start", confirmed);
    public Task StopAsync() => Execute("stop");
    public Task ClearAsync() => Execute("clear");
    public Task ExportAsync(string folder) => Execute("export", folder: folder);

    private Task Execute(string op, TunCaptureFilter? confirmed = null, string? folder = null)
    {
        if (closed || Busy) throw new InvalidOperationException();
        var request = state.Command(op, confirmed);
        Busy = true;
        return Send();

        async Task Send()
        {
            bool received = false;
            try
            {
                var result = await runtime.PostTunCapture(session, request, op == "status");
                if (op != "export") { state.Accept(op, result, confirmed); return; }
                if (!Current) throw new OperationCanceledException();
                received = true;
                state.Save(result, folder!);
            }
            catch when (!received)
            {
                // An uncertain write must not be replayed. Only status can restore usable controls.
                state.Invalidate();
                throw;
            }
            finally { Busy = false; drained?.SetResult(); }
        }
    }

    public async Task CloseAsync()
    {
        if (closed) return;
        closed = true;
        try
        {
            // A confirmed start can still be in flight when the user leaves. Wait for its
            // new revision, never clear using a fresh status from a replacement recording.
            if (Busy)
            {
                drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
                await drained.Task;
            }
            if (state.OwnedRevision is Guid revision && runtime.TunActive && runtime.SessionId == session)
            {
                var result = await runtime.PostTunCapture(session, new { op = "clear", revision });
                state.Accept("clear", result);
            }
        }
        finally { state.Forget(); }
    }
}

internal sealed class TunCaptureState
{
    private Guid revision;
    private TunCaptureFilter? filter;
    internal Guid? OwnedRevision { get; private set; }
    internal string? Status { get; private set; }
    internal string? Reason { get; private set; }
    internal int Packets { get; private set; }
    internal bool CanExport => Status == "stopped" && Packets > 0 && OwnedRevision == revision && filter != null;

    internal object Command(string op, TunCaptureFilter? confirmed = null) => op switch
    {
        "status" => new { op },
        "start" when Status == "idle" && confirmed != null => new { op, revision, peer = confirmed.Peer.ToString(),
            port = confirmed.Port, protocol = confirmed.Protocol, direction = confirmed.Direction },
        "stop" when Status == "recording" => new { op, revision },
        "clear" when Status is "recording" or "stopped" => new { op, revision },
        "export" when CanExport => new { op, revision },
        _ => throw new InvalidOperationException()
    };

    internal void Invalidate() { Status = Reason = null; Packets = 0; }
    internal void Forget() { Invalidate(); revision = default; OwnedRevision = null; filter = null; }

    internal void Accept(string op, JsonObject response, TunCaptureFilter? confirmed = null)
    {
        var status = (string?)response["status"];
        var reason = (string?)response["reason"];
        if (!Guid.TryParseExact((string?)response["revision"], "D", out var next) || next == Guid.Empty ||
            response.ContainsKey("pcap_hex") || (int?)response["packets"] is not int count || count is < 0 or > 256 ||
            !(status switch
            {
                "idle" => count == 0 && reason == null,
                "recording" => count < 256 && reason == null,
                "stopped" => reason is "user" or "timeout" || (reason == "limit" && count == 256),
                _ => false
            }) || !(op switch
            {
                "status" => true,
                "start" => confirmed != null && Status == "idle" && status == "recording" && next != revision,
                "stop" => status == "stopped" && next == revision && count >= Packets,
                "clear" => status == "idle" && next != revision,
                _ => false
            })) throw new InvalidDataException();
        if (op == "status" && next == revision && Status != null &&
            ((Status == "idle") != (status == "idle") || count < Packets ||
                (Status == "stopped" && (status != Status || count != Packets || reason != Reason))))
            throw new InvalidDataException();
        if (op == "start") { filter = confirmed; OwnedRevision = next; }
        else if (next != OwnedRevision || status == "idle") { filter = null; OwnedRevision = null; }
        revision = next;
        Status = status;
        Reason = reason;
        Packets = count;
    }

    internal void Save(JsonObject result, string folder)
    {
        if (!CanExport || (string?)result["status"] != "exported" || (int?)result["packets"] != Packets ||
            (string?)result["pcap_hex"] is not string hex || hex.Length > 2 * (24 + Packets * 76))
            throw new InvalidDataException();
        var bytes = Convert.FromHexString(hex);
        try { TunHeaderFile.Save(folder, bytes, Packets, filter!); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    }
}
