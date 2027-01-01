using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace ClashNext.Windows;

// Owned by one dialog. Only the counts and fixed, translated errors cross into the view.
public sealed class NodeListConversion
{
    public sealed record Summary(int Sources, int Nodes, int Filtered, int Duplicates, int Bytes)
    {
        public override string ToString() => $"来源 {Sources}  /  节点 {Nodes}  /  已过滤 {Filtered}  /  已去重 {Duplicates}  /  {Bytes} 字节";
    }

    public sealed class Refusal : Exception
    {
        internal Refusal(string reason) : base(reason) { }
    }

    private const int Limit = 8 * 1024 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };
    private readonly List<(string Text, int Bytes)> inputs = [];
    private (byte[] Request, string Revision, Summary Counts, string Extension)? review;
    private volatile int generation;
    public int Count => inputs.Count;
    public int SourceBytes(int index) => inputs[index].Bytes;
    public Summary? Preview => review?.Counts;

    public void Invalidate()
    {
        generation++;
        if (review is { } previous) CryptographicOperations.ZeroMemory(previous.Request);
        review = null;
    }

    public void Clear()
    {
        Invalidate();
        inputs.Clear();
    }

    public void Remove(int index)
    {
        Invalidate();
        inputs.RemoveAt(index);
    }

    public void Move(int index, int destination)
    {
        Invalidate();
        var item = inputs[index];
        inputs.RemoveAt(index);
        inputs.Insert(destination, item);
    }

    private void RequireCurrent(int ticket)
    {
        if (ticket != generation) throw new OperationCanceledException();
    }

    private static void RequireLocal(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            path.AsSpan(2).Contains(':') || new DriveInfo(path).DriveType is not (DriveType.Fixed or DriveType.Removable))
            throw new Refusal("请选择本机磁盘上的文件或文件夹。");
        for (var directory = new DirectoryInfo(Path.GetDirectoryName(path)!); directory != null; directory = directory.Parent)
            if ((directory.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0)
                throw new Refusal("请选择本机目录，不使用链接或云端占位文件。");
    }

    public async Task AppendAsync(string path)
    {
        Invalidate();
        int ticket = generation, remaining = Limit - inputs.Sum(item => item.Bytes);
        var source = await Task.Run(() =>
        {
            RequireLocal(path);
            if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0)
                throw new Refusal("请选择本机文件，不使用链接或云端占位文件。");
            using var file = File.OpenRead(path);
            if (file.Length == 0 || file.Length > remaining) throw new Refusal("列表不能为空，所有列表合计不能超过 8 MiB。");
            var bytes = new byte[(int)file.Length];
            try
            {
                file.ReadExactly(bytes);
                return (Utf8.GetString(bytes), bytes.Length);
            }
            catch (DecoderFallbackException) { throw new Refusal("列表不是有效的 UTF-8 文本。"); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        });
        RequireCurrent(ticket);
        inputs.Add(source);
    }

    private static Summary ReadSummary(JsonObject reply, string status)
    {
        if ((string?)reply["status"] == "conflict") throw new Refusal("预览已失效，请重新预览。");
        if ((string?)reply["status"] == "invalid")
        {
            var reason = (string?)reply["reason"] switch
            {
                "filter" => "包含或排除正则表达式无效。",
                "size" => "列表或转换结果过大。",
                "link" => "节点链接无效或含不支持的选项。",
                "input" => "请核对来源格式，只导入节点列表，不含策略或规则。",
                "duplicate" => "节点重名。仅完全相同的节点可勾选去重。",
                "empty" => "没有可导出的节点，请检查筛选条件。",
                "unsupported" => "目标格式不支持该节点。",
                "lossy_conversion" => "转换会丢失信息，请检查依赖或更换目标格式。",
                _ => "转换请求无效，请检查格式和列表。"
            };
            string Position(string key, string unit) => (int?)reply[key] is int n && n > 0 ? $"{unit} {n} / " : "";
            throw new Refusal(Position("input", "来源") + Position("line", "行") + Position("node", "节点") + reason);
        }
        if ((string?)reply["status"] != status) throw new InvalidDataException();
        int CountOf(string key) => (int?)reply[key] is int n && n >= 0 ? n : throw new InvalidDataException();
        var counts = new Summary(CountOf("sources"), CountOf("nodes"), CountOf("filtered"), CountOf("duplicates"), CountOf("bytes"));
        if (counts.Nodes == 0 || counts.Bytes is 0 or > Limit) throw new InvalidDataException();
        return counts;
    }

    public async Task PreviewAsync(string from, string to, string filter, string exclude, bool sort, bool deduplicate)
    {
        Invalidate();
        int ticket = generation;
        if (Count == 0) throw new Refusal("请先添加本地节点列表。");
        if (from == "uri-list" && inputs.Any(item => item.Bytes > Limit / 2))
            throw new Refusal("单份 URI 列表不能超过 4 MiB。");
        var texts = inputs.Select(item => item.Text).ToArray();
        var request = await Task.Run(() => JsonSerializer.SerializeToUtf8Bytes(new
        {
            from, to, inputs = texts, filter = filter.Length == 0 ? null : filter,
            exclude = exclude.Length == 0 ? null : exclude, sort, deduplicate
        }, Json));
        try
        {
            RequireCurrent(ticket);
            if (request.Length > 2 * Limit) throw new Refusal("转换请求超过 16 MiB，请减少输入。");
            var reply = await Task.Run(() => CnTool.ToolInput(request, "sub", "render"));
            RequireCurrent(ticket);
            var counts = ReadSummary(reply, "preview");
            if (reply.ContainsKey("document") || counts.Sources != Count || (string?)reply["revision"] is not { Length: 64 } revision ||
                !revision.All(char.IsAsciiHexDigitLower)) throw new InvalidDataException();
            review = (request, revision, counts, to == "clash" ? ".yaml" : ".json");
        }
        finally { if (review?.Request != request) CryptographicOperations.ZeroMemory(request); }
    }

    // Approval is one-shot, including a cancelled picker or a failed create. Never re-read the source paths.
    public async Task ExportAsync(bool confirmed, string? folder, string name)
    {
        if (review is not { } approved) throw new Refusal("请先重新预览。");
        review = null;
        int ticket = ++generation;
        try
        {
            if (!confirmed || folder == null) return;
            if (string.IsNullOrWhiteSpace(name) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || name is "." or "..")
                throw new Refusal("请输入有效的新文件名，不含目录。");
            string path = Path.Combine(folder, name + approved.Extension);
            await Task.Run(async () =>
            {
                RequireLocal(path);
                RequireCurrent(ticket);
                var reply = await CnTool.ToolInput(approved.Request, "sub", "render", "--expect-revision", approved.Revision);
                if (ReadSummary(reply, "rendered") != approved.Counts || (string?)reply["revision"] != approved.Revision ||
                    (string?)reply["document"] is not string document || Utf8.GetByteCount(document) != approved.Counts.Bytes)
                    throw new InvalidDataException();
                RequireCurrent(ticket);
                try
                {
                    using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    using var writer = new StreamWriter(file, Utf8);
                    writer.Write(document);
                }
                catch (IOException error) when ((error.HResult & 0xffff) is 80 or 183)
                { throw new Refusal("文件已存在，未覆盖。请重新预览并使用新文件名。"); }
            });
        }
        finally { CryptographicOperations.ZeroMemory(approved.Request); }
    }
}
