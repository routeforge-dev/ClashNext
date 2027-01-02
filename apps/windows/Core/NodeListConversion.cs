using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace ClashNext.Windows;

// Owned by one dialog. Only the counts and fixed, translated errors cross into the view.
public sealed partial class NodeListConversion
{
    public sealed record Summary(int Sources, int Nodes, int Filtered, int Duplicates, int Bytes)
    {
        public string Steps { get; init; } = "";
        public override string ToString() => $"来源 {Sources}  /  节点 {Nodes}  /  已过滤 {Filtered}  /  已去重 {Duplicates}  /  {Bytes} 字节{Steps}";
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
    private (byte[] Request, string Revision, Summary Counts, string Extension, string[] Operations)? review;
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
        ClearRecipe();
        inputs.Clear();
    }

    public void ClearSources()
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
        if (LocalFile.PathError(path) is string error) throw new Refusal(error);
    }

    private static FileStream OpenLocal(string path)
    {
        RequireLocal(path);
        if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0)
            throw new Refusal("请选择本机文件，不使用链接或云端占位文件。");
        return File.OpenRead(path);
    }

    private static string NewPath(string folder, string name, string extension)
    {
        if (string.IsNullOrWhiteSpace(name) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || name is "." or "..")
            throw new Refusal("请输入有效的新文件名，不含目录。");
        return Path.Combine(folder, name + extension);
    }

    public async Task AppendAsync(string path)
    {
        Invalidate();
        int ticket = generation, remaining = Limit - inputs.Sum(item => item.Bytes);
        var source = await Task.Run(() =>
        {
            using var file = OpenLocal(path);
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

    public static string Suffix(string target) => target switch
    {
        "uri-list" or "v2ray" => ".txt",
        "surge-list" or "surge-mac" or "loon" or "qx" or "surfboard" => ".list",
        "singbox" or "json" => ".json",
        "clash" or "mihomo" or "egern" or "shadowrocket" or "stash" => ".yaml",
        _ => throw new InvalidDataException()
    };

    private static Summary ReadSummary(JsonObject reply, string status, string[] operations)
    {
        if ((string?)reply["status"] == "conflict") throw new Refusal("预览已失效，请重新预览。");
        if ((string?)reply["status"] == "invalid")
        {
            var reason = (string?)reply["reason"] switch
            {
                "recipe" => "请检查处理链版本及步骤数。",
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
            if ((int?)reply["step"] is int step && step > 0 && step <= operations.Length)
                throw StepError(step, (string?)reply["reason"] == "empty" ? "此步筛掉了全部节点，请调整条件。" : operations[step - 1] switch
                {
                    "keep" or "remove" => "请检查匹配条件、正则或被移除的前置代理。",
                    "priority" => "请检查各行正则是否有效或过于复杂。",
                    "set" => "请检查匹配正则、条件与 UDP / TFO 设置。",
                    "flag" => "请检查添加或移除旗帜后的名称，避免重名、空白、保留名或过长。",
                    "deduplicate" => "请检查合并同配置节点后是否出现前置代理冲突。",
                    _ => "请检查正则与新名称，避免重名、空白、保留名或过长。"
                });
            string Position(string key, string unit) => (int?)reply[key] is int n && n > 0 ? $"{unit} {n} / " : "";
            throw new Refusal(Position("input", "来源") + Position("line", "行") + Position("node", "节点") + reason);
        }
        if ((string?)reply["status"] != status) throw new InvalidDataException();
        int CountOf(string key) => (int?)reply[key] is int n && n >= 0 ? n : throw new InvalidDataException();
        var counts = new Summary(CountOf("sources"), CountOf("nodes"), CountOf("filtered"), CountOf("duplicates"), CountOf("bytes"));
        if (counts.Nodes == 0 || counts.Bytes is 0 or > Limit) throw new InvalidDataException();
        if (operations.Length == 0)
        {
            if (reply.ContainsKey("steps")) throw new InvalidDataException();
            return counts;
        }
        if (reply["steps"] is not JsonArray items || items.Count != operations.Length) throw new InvalidDataException();
        var lines = new StringBuilder();
        int? remaining = null;
        for (int i = 0; i < items.Count; i++)
        {
            if (items[i] is not JsonObject item || (int?)item["step"] != i + 1 ||
                (int?)item["before"] is not int before || (int?)item["after"] is not int after ||
                (int?)item["removed"] is not int removed || (int?)item["changed"] is not int changed ||
                before <= 0 || after <= 0 || removed < 0 || before - removed != after || changed < 0 || changed > after ||
                remaining != null && remaining != before) throw new InvalidDataException();
            lines.Append($"\n{i + 1:00}  {Step.Operations[operations[i]]}  /  {before} → {after}  /  增 {after - before + removed}  删 {removed}  改 {changed}");
            remaining = after;
        }
        if (remaining != counts.Nodes) throw new InvalidDataException();
        return counts with { Steps = lines.ToString() };
    }

    public async Task PreviewAsync(string from, string to, string filter, string exclude, bool sort, bool deduplicate)
    {
        Invalidate();
        int ticket = generation;
        if (Count == 0) throw new Refusal("请先添加本地节点列表。");
        if (from == "uri-list" && inputs.Any(item => item.Bytes > Limit / 2))
            throw new Refusal("单份 URI 列表不能超过 4 MiB。");
        var texts = inputs.Select(item => item.Text).ToArray();
        string[] operations = RecipeEnabled ? steps.Select(s => s.Op).ToArray() : [];
        var recipeBytes = RecipeEnabled ? EncodeRecipe(steps) : null;
        var request = await Task.Run(() =>
        {
            try
            {
                using var recipe = recipeBytes == null ? null : JsonDocument.Parse(recipeBytes);
                return JsonSerializer.SerializeToUtf8Bytes(new
                {
                    from, to, inputs = texts, filter = filter.Length == 0 ? null : filter,
                    exclude = exclude.Length == 0 ? null : exclude, sort = recipe == null && sort, deduplicate,
                    recipe = recipe?.RootElement
                }, Json);
            }
            finally { if (recipeBytes != null) CryptographicOperations.ZeroMemory(recipeBytes); }
        });
        try
        {
            RequireCurrent(ticket);
            if (request.Length > 2 * Limit) throw new Refusal("转换请求超过 16 MiB，请减少输入。");
            var reply = await Task.Run(() => CnTool.ToolInput(request, "sub", "render"));
            RequireCurrent(ticket);
            var counts = ReadSummary(reply, "preview", operations);
            if (reply.ContainsKey("document") || counts.Sources != Count || (string?)reply["revision"] is not { Length: 64 } revision ||
                !revision.All(char.IsAsciiHexDigitLower)) throw new InvalidDataException();
            review = (request, revision, counts, Suffix(to), operations);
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
            string path = NewPath(folder, name, approved.Extension);
            await Task.Run(async () =>
            {
                RequireLocal(path);
                RequireCurrent(ticket);
                var reply = await CnTool.ToolInput(approved.Request, "sub", "render", "--expect-revision", approved.Revision);
                if (ReadSummary(reply, "rendered", approved.Operations) != approved.Counts || (string?)reply["revision"] != approved.Revision ||
                    (string?)reply["document"] is not string document || Utf8.GetByteCount(document) != approved.Counts.Bytes)
                    throw new InvalidDataException();
                RequireCurrent(ticket);
                try
                {
                    using var file = LocalFile.CreateNew(path);
                    using var writer = new StreamWriter(file, Utf8);
                    writer.Write(document);
                }
                catch (IOException error) when (LocalFile.AlreadyExists(error))
                { throw new Refusal("文件已存在，未覆盖。请重新预览并使用新文件名。"); }
            });
        }
        finally { CryptographicOperations.ZeroMemory(approved.Request); }
    }
}
