using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public sealed partial class Runtime
{
    public const int MeasurementPageSize = 8;

    // Only this type crosses the report boundary. Keep the controller's original
    // object, operation revision, target and optional exit out of serialization.
    public sealed record MeasurementSample(int index, string result, ulong? delay_ms, ulong? handshake_ms, bool exit_observed);

    public sealed class MeasurementRow
    {
        public MeasurementSample Sample { get; }
        public string Label { get; }
        public string? Exit { get; }

        internal MeasurementRow(JsonObject row, int index, bool checkExit)
        {
            Sample = ReadMeasurementSample(row, index, checkExit);
            if (row.Count != 7 || (string?)row["name"] is not { Length: > 0 } name ||
                !row.ContainsKey("exit_ip")) throw new InvalidDataException();
            Label = Presentation.Alias(name, "Node");
            if (Sample.exit_observed)
            {
                if ((string?)row["exit_ip"] is not string text || text.Contains('%') || !IPAddress.TryParse(text, out var address))
                    throw new InvalidDataException();
                Exit = address.ToString();
            }
            else if (row["exit_ip"] != null) throw new InvalidDataException();
        }
    }

    private static MeasurementSample ReadMeasurementSample(JsonObject row, int index, bool checkExit)
    {
        if ((int?)row["index"] != index || (string?)row["result"] is not string result ||
            result is not ("ok" or "timeout" or "connect" or "tls" or "http" or "invalid" or "rejected") ||
            !row.ContainsKey("delay_ms") || !row.ContainsKey("handshake_ms") ||
            (bool?)row["exit_observed"] is not bool observed) throw new InvalidDataException();
        var delay = (ulong?)row["delay_ms"];
        var handshake = (ulong?)row["handshake_ms"];
        if ((result == "ok") != delay.HasValue || delay.HasValue != handshake.HasValue ||
            (observed && (!checkExit || result != "ok"))) throw new InvalidDataException();
        return new(index, result, delay, handshake, observed);
    }

    public sealed class MeasurementPage
    {
        internal ulong Session { get; }
        internal Guid Revision { get; }
        public string Phase { get; }
        public int Total { get; }
        public int Completed { get; }
        public int Offset { get; }
        public bool ExitRequested { get; }
        public IReadOnlyList<MeasurementRow> Rows { get; }
        public bool CanReport => Completed > 0 && Phase is "complete" or "cancelled";
        public bool SameBatch(MeasurementPage other) => Session == other.Session && Revision == other.Revision;

        internal MeasurementPage(ulong session, int offset, JsonObject data)
        {
            if (data.Count != 7 || !Guid.TryParseExact((string?)data["revision"], "D", out var revision) || revision == Guid.Empty ||
                (int?)data["total"] is not int total || total is < 0 or > 256 || (int?)data["completed"] is not int completed ||
                completed > total || offset < 0 || offset > completed || data["results"] is not JsonArray results ||
                results.Count != Math.Min(MeasurementPageSize, completed - offset) || (bool?)data["exit_requested"] is not bool checkExit)
                throw new InvalidDataException();
            Phase = (string?)data["phase"] switch
            {
                "idle" when total == 0 && !checkExit => "idle",
                "running" when completed < total => "running",
                "cancelled" when completed < total => "cancelled",
                "complete" when total > 0 && completed == total => "complete",
                _ => throw new InvalidDataException()
            };
            Session = session;
            Revision = revision;
            Total = total;
            Completed = completed;
            Offset = offset;
            ExitRequested = checkExit;
            var rows = new MeasurementRow[results.Count];
            for (int i = 0; i < rows.Length; i++)
                rows[i] = new(results[i] as JsonObject ?? throw new InvalidDataException(), offset + i, checkExit);
            Rows = rows;
        }
    }

    private async Task<JsonObject> PostMeasurement(ulong session, object request)
    {
        if (!Running || session != SessionId ||
            controller!.DefaultRequestHeaders.Authorization is not { Scheme: "Bearer", Parameter.Length: > 0 })
            throw new InvalidOperationException();
        using var response = await Send(HttpMethod.Post, "v2/measurements", request, maxBytes: 4096);
        response.EnsureSuccessStatusCode();
        const int limit = 64 * 1024;
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentLength > limit)
            throw new InvalidDataException();
        var bytes = await response.Content.ReadAsByteArrayAsync();
        if (!Running || session != SessionId) throw new InvalidOperationException();
        if (bytes.Length > limit || JsonNode.Parse(bytes) is not JsonObject data || (string?)data["status"] != "ok")
            throw new InvalidDataException();
        return data;
    }

    public async Task<MeasurementPage> ReadMeasurements(int offset = 0)
    {
        var session = SessionId;
        return new(session, offset, await PostMeasurement(session, new { op = "status", offset }));
    }

    public static bool MeasurementUrl(string text) => Encoding.UTF8.GetByteCount(text) <= 1024 &&
        !text.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == '\\') &&
        Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" &&
        uri.Host.Length > 0 && uri.Port != 0 && uri.UserInfo.Length == 0 && !text.Contains('#');

    public async Task<MeasurementPage> BeginMeasurements(MeasurementPage reviewed, string? target, string url, string? exitUrl)
    {
        if (reviewed.Phase == "running" || !MeasurementUrl(url) || (exitUrl != null && !MeasurementUrl(exitUrl)))
            throw new InvalidOperationException();
        var request = new JsonObject { ["op"] = "begin", ["revision"] = reviewed.Revision, ["url"] = url };
        if (target == null) request["all"] = true;
        else request["target"] = target;
        if (exitUrl != null) request["exit_url"] = exitUrl;
        var page = new MeasurementPage(reviewed.Session, 0, await PostMeasurement(reviewed.Session, request));
        if (page.SameBatch(reviewed) || page.Phase != "running" || page.Completed != 0 ||
            (target != null && page.Total != 1) || page.ExitRequested != (exitUrl != null)) throw new InvalidDataException();
        return page;
    }

    public async Task<MeasurementPage> StopMeasurements(MeasurementPage reviewed, bool clear)
    {
        if (!clear && reviewed.Phase != "running") throw new InvalidOperationException();
        var data = await PostMeasurement(reviewed.Session, new { op = clear ? "clear" : "cancel", revision = reviewed.Revision });
        var page = new MeasurementPage(reviewed.Session, 0, data);
        if (page.SameBatch(reviewed) || page.Phase != (clear ? "idle" : "cancelled") ||
            (!clear && (page.Total != reviewed.Total || page.Completed < reviewed.Completed || page.ExitRequested != reviewed.ExitRequested)))
            throw new InvalidDataException();
        return page;
    }

    public async Task<string> MeasurementReport(MeasurementPage reviewed)
    {
        if (!reviewed.CanReport) throw new InvalidOperationException();
        var data = await PostMeasurement(reviewed.Session, new { op = "report", revision = reviewed.Revision });
        if (data.Count != 2 || data["report"] is not JsonObject report || report.Count != 7 ||
            (int?)report["schema_version"] != 1 || (string?)report["kind"] != "latency" ||
            (string?)report["phase"] != reviewed.Phase || (int?)report["total"] != reviewed.Total ||
            (int?)report["completed"] != reviewed.Completed || (bool?)report["exit_requested"] != reviewed.ExitRequested ||
            report["samples"] is not JsonArray rows || rows.Count != reviewed.Completed) throw new InvalidDataException();
        var samples = new MeasurementSample[rows.Count];
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i] is not JsonObject { Count: 5 } row) throw new InvalidDataException();
            samples[i] = ReadMeasurementSample(row, i, reviewed.ExitRequested);
            int local = i - reviewed.Offset;
            if (local >= 0 && local < reviewed.Rows.Count && samples[i] != reviewed.Rows[local].Sample)
                throw new InvalidDataException();
        }
        return JsonSerializer.Serialize(new
        {
            schema_version = 1, kind = "latency", phase = reviewed.Phase, total = reviewed.Total,
            completed = reviewed.Completed, exit_requested = reviewed.ExitRequested, samples
        });
    }
}
