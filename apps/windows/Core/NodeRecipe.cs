using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public sealed partial class NodeListConversion
{
    public const int StepLimit = 32;
    private const int RecipeLimit = 64 * 1024;
    private readonly List<Step> steps = [];
    public int StepCount => steps.Count;
    public Step StepAt(int index) => steps[index];
    public bool RecipeEnabled { get; private set; }

    private static Refusal StepError(int step, string reason) => new($"处理链第 {step} 步：{reason}");

    // Preserve incomplete edits (including invalid numeric text) until preview or save.
    // The record only contains editable recipe parameters, never a source or a result.
    public sealed record Step(string Op)
    {
        public static IReadOnlyDictionary<string, string> Operations { get; } = new Dictionary<string, string>
        {
            ["keep"] = "保留匹配项", ["remove"] = "删除匹配项", ["prefix"] = "添加前缀", ["suffix"] = "添加后缀",
            ["rename"] = "替换名称", ["priority"] = "优先匹配", ["sort"] = "排序", ["set"] = "设置 UDP / TFO",
            ["flag"] = "地区旗帜", ["deduplicate"] = "按配置去重"
        };
        public const string RegionCodes = "HK TW SG JP US KR GB DE CA FR AU CN";
        private static readonly string[] SupportedRegions = RegionCodes.Split(' ');
        public string Name { get; init; } = "";
        public string Protocols { get; init; } = "";
        public string MinPort { get; init; } = "";
        public string MaxPort { get; init; } = "";
        public string Source { get; init; } = "";
        public bool? Tls { get; init; }
        public bool? Udp { get; init; }
        public bool? Ipv6 { get; init; }
        public string Regions { get; init; } = "";
        public bool? EndpointValid { get; init; }
        public bool Remove { get; init; }
        public bool KeepLast { get; init; }
        public bool? SetUdp { get; init; }
        public bool? SetTfo { get; init; }
        public string Text { get; init; } = "";
        public string Pattern { get; init; } = "";
        public string Replacement { get; init; } = "";
        public string Patterns { get; init; } = "";
        public string By { get; init; } = "name";
        public bool Descending { get; init; }
        public override string ToString() => Operations[Op];

        internal JsonObject Encode(int number)
        {
            Refusal Invalid(string reason) => StepError(number, reason);
            static bool Plain(string value) => Utf8.GetByteCount(value) <= 256 && !value.Any(char.IsControl);
            static bool RegexSize(string value) => Utf8.GetByteCount(value) is > 0 and <= 1024;
            ulong? Positive(string text, ulong limit, string message)
            {
                if (text.Length == 0) return null;
                if (!ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n) || n == 0 || n > limit)
                    throw Invalid(message);
                return n;
            }
            var item = new JsonObject { ["op"] = Op };
            switch (Op)
            {
                case "keep": case "remove": case "set":
                    var when = new JsonObject();
                    if (Name.Length > 0)
                    {
                        if (!RegexSize(Name)) throw Invalid("名称正则不能超过 1024 字节。");
                        when["name"] = Name;
                    }
                    if (Protocols.Length > 0)
                    {
                        var badges = Protocols.Split(',', 33, StringSplitOptions.TrimEntries);
                        if (badges.Length > 32 || badges.Any(p => p.Length == 0 || !Plain(p)))
                            throw Invalid("用英文逗号分隔 1 至 32 个协议标记，每项不超过 256 字节。");
                        when["protocols"] = JsonSerializer.SerializeToNode(badges, Json);
                    }
                    const string portError = "端口须为 1 至 65535 的整数，最小值不能大于最大值。";
                    var min = Positive(MinPort, 65535, portError);
                    var max = Positive(MaxPort, 65535, portError);
                    if (min > max) throw Invalid(portError);
                    if (min is ulong lower) when["min_port"] = lower;
                    if (max is ulong upper) when["max_port"] = upper;
                    if (Positive(Source, ulong.MaxValue, "来源序号须为从 1 开始的整数。") is ulong source) when["source"] = source;
                    if (Tls is bool tls) when["tls"] = tls;
                    if (Udp is bool udp) when["udp"] = udp;
                    if (Ipv6 is bool ipv6) when["ipv6"] = ipv6;
                    if (Regions.Length > 0)
                    {
                        var codes = Regions.Split(',', 33, StringSplitOptions.TrimEntries);
                        if (codes.Length > 32 || codes.Any(code => !SupportedRegions.Contains(code, StringComparer.OrdinalIgnoreCase)))
                            throw Invalid("请用英文逗号分隔 1 至 32 个支持的地区代码。");
                        when["regions"] = JsonSerializer.SerializeToNode(codes, Json);
                    }
                    if (EndpointValid is bool valid) when["endpoint_valid"] = valid;
                    if (when.Count == 0) throw Invalid("请至少指定一个匹配条件。");
                    item["when"] = when;
                    if (Op == "set")
                    {
                        if (SetUdp == null && SetTfo == null) throw Invalid("请设置 UDP 或 TFO。");
                        if (SetUdp is bool setUdp) item["udp"] = setUdp;
                        if (SetTfo is bool setTfo) item["tfo"] = setTfo;
                    }
                    break;
                case "prefix": case "suffix":
                    if (!Plain(Text)) throw Invalid("前后缀不能含控制字符，最多 256 字节。");
                    item["text"] = Text;
                    break;
                case "rename":
                    if (!RegexSize(Pattern)) throw Invalid("请填写 1 至 1024 字节的名称正则。");
                    if (!Plain(Replacement)) throw Invalid("替换文本不能含控制字符，最多 256 字节。");
                    item["pattern"] = Pattern;
                    item["replacement"] = Replacement;
                    break;
                case "priority":
                    var patterns = Patterns.ReplaceLineEndings("\n").Split('\n', 17);
                    if (patterns.Length > 16 || !patterns.All(RegexSize)) throw Invalid("每行一个正则，限 1 至 16 行，每行 1 至 1024 字节。");
                    item["patterns"] = JsonSerializer.SerializeToNode(patterns, Json);
                    break;
                case "sort":
                    if (By is not ("name" or "port" or "protocol" or "source")) throw Invalid("请选择排序字段。");
                    item["by"] = By;
                    item["descending"] = Descending;
                    break;
                case "flag":
                    item["remove"] = Remove;
                    break;
                case "deduplicate":
                    item["keep_last"] = KeepLast;
                    break;
                default: throw Invalid("不支持此操作。");
            }
            return item;
        }

        internal static Step Decode(JsonNode? node, int number)
        {
            try
            {
                if (node is not JsonObject item || (string?)item["op"] is not string op) throw new JsonException();
                var when = item["when"]?.AsObject();
                static string Lines(JsonNode? list, string separator) => list == null ? "" :
                    string.Join(separator, list.AsArray().Select(entry => entry?.GetValue<string>() ?? throw new JsonException()));
                var step = new Step(op)
                {
                    Name = (string?)when?["name"] ?? "", Protocols = Lines(when?["protocols"], ","),
                    MinPort = when?["min_port"]?.ToJsonString() ?? "", MaxPort = when?["max_port"]?.ToJsonString() ?? "",
                    Source = when?["source"]?.ToJsonString() ?? "", Tls = (bool?)when?["tls"], Udp = (bool?)when?["udp"],
                    Ipv6 = (bool?)when?["ipv6"], SetUdp = (bool?)item["udp"], SetTfo = (bool?)item["tfo"],
                    Regions = Lines(when?["regions"], ","), EndpointValid = (bool?)when?["endpoint_valid"],
                    Remove = (bool?)item["remove"] ?? false, KeepLast = (bool?)item["keep_last"] ?? false,
                    Text = (string?)item["text"] ?? "", Pattern = (string?)item["pattern"] ?? "",
                    Replacement = (string?)item["replacement"] ?? "", Patterns = Lines(item["patterns"], "\n"),
                    By = (string?)item["by"] ?? "name", Descending = (bool?)item["descending"] ?? false
                };
                // Never silently discard an unknown operation, field or value while editing a file.
                var encoded = step.Encode(number);
                if (!item.ContainsKey("descending")) encoded.Remove("descending");
                if (!item.ContainsKey("keep_last")) encoded.Remove("keep_last");
                if (!JsonNode.DeepEquals(item, encoded)) throw new JsonException();
                return step;
            }
            catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException or FormatException or OverflowException)
            { throw StepError(number, "操作、字段或条件格式无效。"); }
        }
    }

    public void AddStep(string operation)
    {
        Invalidate();
        if (steps.Count == StepLimit) throw new Refusal("处理链最多 32 步。");
        if (!Step.Operations.ContainsKey(operation)) throw StepError(steps.Count + 1, "不支持此操作。");
        steps.Add(new Step(operation));
        RecipeEnabled = true;
    }

    public void EditStep(int index, Step step)
    {
        Invalidate();
        if (step.Op != steps[index].Op) throw StepError(index + 1, "请删除后添加新操作。");
        steps[index] = step;
    }

    public void RemoveStep(int index)
    {
        Invalidate();
        steps.RemoveAt(index);
        if (steps.Count == 0) RecipeEnabled = false;
    }

    public void MoveStep(int index, int destination)
    {
        Invalidate();
        var item = steps[index];
        steps.RemoveAt(index);
        steps.Insert(destination, item);
    }

    public void EnableRecipe(bool enabled)
    {
        Invalidate();
        RecipeEnabled = enabled && steps.Count > 0;
    }

    public void ClearRecipe()
    {
        EnableRecipe(false);
        steps.Clear();
    }

    private static byte[] EncodeRecipe(List<Step> draft)
    {
        if (draft.Count is 0 or > StepLimit) throw new Refusal("处理链须有 1 至 32 步。");
        var encoded = new JsonArray();
        for (int i = 0; i < draft.Count; i++) encoded.Add(draft[i].Encode(i + 1));
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new { version = 1, steps = encoded }, Json);
        if (bytes.Length <= RecipeLimit) return bytes;
        CryptographicOperations.ZeroMemory(bytes);
        throw new Refusal("处理链不能超过 64 KiB。");
    }

    public async Task SaveRecipeAsync(string folder, string name)
    {
        Invalidate();
        int ticket = generation;
        var path = NewPath(folder, name, ".json");
        byte[] bytes = EncodeRecipe(steps);
        try
        {
            await Task.Run(() =>
            {
                RequireLocal(path);
                RequireCurrent(ticket);
                try
                {
                    using var file = LocalFile.CreateNew(path, ownerOnly: true);
                    file.Write(bytes);
                }
                catch (IOException error) when (LocalFile.AlreadyExists(error))
                { throw new Refusal("文件已存在，未覆盖。请更换处理链文件名。"); }
            });
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public async Task LoadRecipeAsync(string path)
    {
        Invalidate();
        int ticket = generation;
        var loaded = await Task.Run(() =>
        {
            using var file = OpenLocal(path);
            if (file.Length is 0 or > RecipeLimit) throw new Refusal("请选择不超过 64 KiB 的非空处理链文件。");
            var bytes = new byte[(int)file.Length];
            try
            {
                file.ReadExactly(bytes);
                if (JsonNode.Parse(bytes) is not JsonObject root || root.Count != 2 || (int?)root["version"] != 1 ||
                    root["steps"] is not JsonArray items || items.Count is 0 or > StepLimit) throw new JsonException();
                var result = new List<Step>(items.Count);
                for (int i = 0; i < items.Count; i++) result.Add(Step.Decode(items[i], i + 1));
                return result;
            }
            catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException or FormatException or OverflowException)
            { throw new Refusal("处理链格式无效，请选择第 1 版、含 1 至 32 步的本机文件。"); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        });
        RequireCurrent(ticket);
        steps.Clear();
        steps.AddRange(loaded);
        RecipeEnabled = true;
    }
}
