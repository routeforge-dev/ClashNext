using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

// One private, single-use review per dialog. No source or rendered text in the view model.
public sealed class ReviewedDocument
{
    public sealed record Summary(string Type, string Extension, int Nodes, int? Groups, int Rules, int Bytes)
    {
        public override string ToString() => $"{Type}  /  {Bytes} 字节\n节点 {Nodes}" +
            (Groups is int groups ? $"  /  策略组 {groups}" : "") + $"  /  规则 {Rules}";
    }

    public sealed class Refusal : Exception
    {
        internal Refusal(string reason) : base(reason) { }
    }

    private const int Limit = 8 * 1024 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly JsonSerializerOptions Json = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    private readonly TimeProvider clock;
    private readonly object gate = new();
    private int generation;
    private sealed record Approval(byte[] Request, string Kind, string Revision, Summary Counts, string Path, byte[] Digest, long Start)
    {
        public override string ToString() => Counts.ToString();
    }
    private Approval? review;

    public ReviewedDocument() : this(TimeProvider.System) { }
    internal ReviewedDocument(TimeProvider clock) => this.clock = clock;
    public Summary? Preview { get { lock (gate) return review?.Counts; } }

    public void Invalidate() => Reset();

    private int Reset()
    {
        lock (gate)
        {
            if (review is { } previous) CryptographicOperations.ZeroMemory(previous.Request);
            review = null;
            return ++generation;
        }
    }

    private void RequireCurrent(int ticket, long? start = null)
    {
        if (ticket != generation) throw new OperationCanceledException();
        if (start is long time && clock.GetElapsedTime(time) >= Lifetime)
            throw new Refusal("审阅已过期，请重新选择文件并预览。");
    }

    private static FileStream OpenSource(string path)
    {
        if (LocalFile.PathError(path) is string error) throw new Refusal(error);
        if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0)
            throw new Refusal("请选择本机文件，不使用链接或云端占位文件。");
        return File.OpenRead(path);
    }

    private static Summary ReadSummary(JsonObject reply, string status, string kind, string extension)
    {
        switch ((string?)reply["status"])
        {
            case "conflict": throw new Refusal("审阅已失效，请重新选择文件并预览。");
            case "invalid": throw new Refusal(kind == "artifact" ? "模板无效，请核对 JSON 结构、产物类型和规则。" : "请核对来源格式，选择一份独立的完整配置。");
            case "unsupported":
                var loss = (string?)reply["category"] switch
                {
                    "providers" => "外部提供者", "source_options" => "来源选项", "encoding" => "目标格式编码",
                    "readback" => "目标格式回读", "nodes" => "节点", "groups" => "策略组", "rules" => "规则",
                    "dns" => "DNS", "takeover" => "网络接管或嗅探", "settings" => "其他设置", "size" => "文件大小",
                    _ => "配置兼容性"
                };
                throw new Refusal($"无法无损转换：{loss}。请调整配置或更换目标格式。");
        }
        if ((string?)reply["status"] != status) throw new InvalidDataException();
        int Count(string key) => (int?)reply[key] is int n && n >= 0 ? n : throw new InvalidDataException();
        string type = (kind, (string?)reply["kind"], extension) switch
        {
            ("artifact", "rule-set", ".list") => "规则集 / 文本",
            ("artifact", "rule-set", ".json") => "规则集 / JSON",
            ("artifact", "module", ".sgmodule") => "模块",
            ("artifact", "subscription", ".yaml") => "订阅 / Clash YAML",
            ("profile", null, ".yaml") => "完整配置 / Clash YAML",
            ("profile", null, ".json") => "完整配置 / sing-box JSON",
            _ => throw new InvalidDataException()
        };
        int bytes = Count("bytes");
        if (bytes is 0 or > Limit) throw new InvalidDataException();
        return new(type, extension, Count("nodes"), kind == "profile" ? Count("groups") : null, Count("rules"), bytes);
    }

    // Only the rule-set encoding is absent from the core's typed preview. Never reserialize a template.
    private static string ArtifactExtension(JsonObject reply, byte[] request)
    {
        if ((string?)reply["kind"] == "module") return ".sgmodule";
        if ((string?)reply["kind"] == "subscription") return ".yaml";
        if ((string?)reply["kind"] != "rule-set") return "";
        using var json = JsonDocument.Parse(request);
        return json.RootElement.GetProperty("artifact").GetProperty("format").GetString() == "json" ? ".json" : ".list";
    }

    public Task PreviewTemplateAsync(string path) => PreviewAsync(path, "artifact", null, null);
    public Task PreviewProfileAsync(string path, string from, string to) => PreviewAsync(path, "profile", from, to);

    private Task PreviewAsync(string path, string kind, string? from, string? to)
    {
        int ticket = Reset();
        return Task.Run(async () =>
        {
            byte[]? request = null;
            try
            {
                byte[] digest;
                using (var file = OpenSource(path))
                {
                    if (file.Length == 0 || file.Length > (kind == "artifact" ? 2 * Limit : Limit))
                        throw new Refusal(kind == "artifact" ? "请选择非空模板，最多 16 MiB。" : "请选择非空配置，最多 8 MiB。");
                    request = new byte[(int)file.Length];
                    file.ReadExactly(request);
                    digest = SHA256.HashData(request);
                    if (kind == "profile")
                    {
                        var raw = request;
                        try { request = JsonSerializer.SerializeToUtf8Bytes(new { from, to, profile = Utf8.GetString(raw) }, Json); }
                        catch (DecoderFallbackException) { throw new Refusal("请选择 UTF-8 配置文件。"); }
                        finally { CryptographicOperations.ZeroMemory(raw); }
                    }
                }
                if (request.Length > 2 * Limit) throw new Refusal("转换请求超过 16 MiB，请减少输入。");
                lock (gate) RequireCurrent(ticket);
                var reply = await CnTool.ToolInput(request, "sub", "render", "--kind", kind);
                string extension = kind == "artifact" ? ArtifactExtension(reply, request) : NodeListConversion.Suffix(to!);
                var summary = ReadSummary(reply, "preview", kind, extension);
                if (reply.ContainsKey("document") || (string?)reply["revision"] is not { Length: 64 } revision ||
                    !revision.All(char.IsAsciiHexDigitLower)) throw new InvalidDataException();
                lock (gate)
                {
                    RequireCurrent(ticket);
                    review = new(request, kind, revision, summary, path, digest, clock.GetTimestamp());
                    request = null;
                }
            }
            finally { if (request != null) CryptographicOperations.ZeroMemory(request); }
        });
    }

    public async Task ExportAsync(bool confirmed, string? destination)
    {
        int ticket;
        Approval approved;
        lock (gate)
        {
            approved = review ?? throw new Refusal("请先重新预览。");
            review = null;
            ticket = ++generation;
        }
        try
        {
            if (!confirmed || destination == null) return;
            await Task.Run(async () =>
            {
                if (LocalFile.PathError(destination) is string error) throw new Refusal(error);
                if (new DriveInfo(destination).DriveFormat is not ("NTFS" or "ReFS"))
                    throw new Refusal("请选择支持私有权限的本机 NTFS 或 ReFS 磁盘。");
                if (!Path.GetExtension(destination).Equals(approved.Counts.Extension, StringComparison.OrdinalIgnoreCase))
                    throw new Refusal("请使用所选产物对应的文件扩展名。");
                lock (gate) RequireCurrent(ticket, approved.Start);
                // A changed source revokes approval. Only the original request goes back to the core.
                using var source = OpenSource(approved.Path);
                if (source.Length > 2 * Limit || !SHA256.HashData(source).AsSpan().SequenceEqual(approved.Digest))
                    throw new Refusal("来源已更改，请重新预览。");
                var reply = await CnTool.ToolInput(approved.Request, "sub", "render", "--kind", approved.Kind, "--expect-revision", approved.Revision);
                if (ReadSummary(reply, "rendered", approved.Kind, approved.Counts.Extension) != approved.Counts ||
                    (string?)reply["revision"] != approved.Revision || (string?)reply["document"] is not string text ||
                    Utf8.GetByteCount(text) != approved.Counts.Bytes) throw new InvalidDataException();
                // Keep a partial write private and invisible at the destination. Invalidation and
                // the final non-replacing rename are ordered even when the window closes mid-write.
                string staging = Path.Combine(Path.GetDirectoryName(destination)!, Path.GetRandomFileName());
                bool created = false;
                try
                {
                    lock (gate) RequireCurrent(ticket, approved.Start);
                    using (var file = LocalFile.CreateNew(staging, ownerOnly: true))
                    {
                        created = true;
                        using var writer = new StreamWriter(file, Utf8);
                        writer.Write(text);
                    }
                    lock (gate)
                    {
                        RequireCurrent(ticket, approved.Start);
                        File.Move(staging, destination, overwrite: false);
                        created = false;
                    }
                }
                catch (IOException e) when (LocalFile.AlreadyExists(e))
                { throw new Refusal("文件已存在，未覆盖。请重新预览并另选新文件。"); }
                finally { if (created) File.Delete(staging); }
            });
        }
        finally { CryptographicOperations.ZeroMemory(approved.Request); }
    }
}
