using System.Text;
using System.Text.Json;
using ClashNext.Windows;

internal static class VerifyNodeLists
{
    private static void Require(bool value, string message)
    {
        if (!value) throw new Exception(message);
    }

    private static async Task<string> Refused(Func<Task> operation)
    {
        try { await operation(); }
        catch (NodeListConversion.Refusal error) { return error.Message; }
        throw new Exception("Expected node conversion refusal");
    }

    public static async Task Run()
    {
        string folder = Directory.CreateTempSubdirectory().FullName;
        try
        {
            await PrivatePreviewAndConfirmedReadback(folder);
            await EditsAndCancellationConsumeReview(folder);
            await RefuseOverwriteAndPrivateErrors(folder);
            await RecipeRoundTrip(folder);
            await DialectFiltersAndAliases(folder);
            await RecipeRefusals(folder);
        }
        finally { Directory.Delete(folder, recursive: true); }
        Console.WriteLine("node-lists: PASS redacted preview, confirmed readback, round-trip, edits, cancellation, overwrite refusal and private errors");
        Console.WriteLine("node-recipes: PASS private replay, ordered counts, edits, limits, step errors and no overwrite");
        Console.WriteLine("node-filters: PASS strict sources, mixed replay, label hints, endpoint shape, flags, credential-safe aliases and stale approvals");
    }

    private static async Task PrivatePreviewAndConfirmedReadback(string folder)
    {
        const string west = "socks5://alice:fixture-private@west.example:1080#West";
        var first = Path.Combine(folder, "one.txt");
        var second = Path.Combine(folder, "two.txt");
        await File.WriteAllTextAsync(first, $"{west}\r\nhttp://unused.example:8080#Skip\r\nhttp://other.example:80#Other");
        await File.WriteAllTextAsync(second, Convert.ToBase64String(Encoding.UTF8.GetBytes($"http://east.example:8080#East\n{west}")));
        var session = new NodeListConversion();
        await session.AppendAsync(first);
        await session.AppendAsync(second);
        await session.PreviewAsync("uri-list", "singbox", "^(West|East|Skip)$", "Skip", true, true);
        var preview = session.Preview!;
        Require(preview is { Sources: 2, Nodes: 2, Filtered: 2, Duplicates: 1, Bytes: > 0 }, "merged counts");
        string label = preview.ToString();
        Require(!new[] { "fixture-private", "alice", "West", "example", "revision", "document" }.Any(label.Contains) &&
            !System.Text.RegularExpressions.Regex.IsMatch(label, "[a-f0-9]{64}"), "private preview");
        var target = Path.Combine(folder, "converted.json");
        Require(!File.Exists(target), "preview cannot publish");
        await File.WriteAllTextAsync(first, "http://changed.example:80#Changed");
        File.Delete(second);
        await session.ExportAsync(true, folder, "converted");
        var bytes = await File.ReadAllBytesAsync(target);
        using var document = JsonDocument.Parse(bytes);
        var nodes = document.RootElement.GetProperty("outbounds");
        Require(bytes.Length == preview.Bytes && nodes.GetArrayLength() == 2 && nodes[0].GetProperty("tag").GetString() == "East" &&
            nodes[1].GetProperty("server").GetString() == "west.example" && nodes[1].GetProperty("password").GetString() == "fixture-private",
            "confirmed snapshot preserves credentials and sort order");
        await Refused(() => session.ExportAsync(true, folder, "again"));
        Require(!File.Exists(Path.Combine(folder, "again.json")), "one-shot approval");
        session.Clear();
        await session.AppendAsync(target);
        await session.PreviewAsync("singbox", "clash", "", "", false, false);
        await session.ExportAsync(true, folder, "converted");
        session.Clear();
        await session.AppendAsync(Path.Combine(folder, "converted.yaml"));
        await session.PreviewAsync("clash", "singbox", "", "", false, false);
        Require(session.Preview?.Nodes == 2, "standalone Clash and sing-box lists round-trip");
        await session.AppendAsync(first);
        await session.PreviewAsync("auto", "singbox", "", "", false, false);
        Require(session.Preview is { Sources: 2, Nodes: 3 }, "mixed Clash and URI lists");
        session.Clear();
    }

    private static async Task EditsAndCancellationConsumeReview(string folder)
    {
        string a = Path.Combine(folder, "a.list"), b = Path.Combine(folder, "b.list");
        await File.WriteAllTextAsync(a, "First=http,first.example,80");
        await File.WriteAllTextAsync(b, "Second=http,second.example,80");
        var session = new NodeListConversion();
        Task Preview() => session.PreviewAsync("surge-list", "singbox", "", "", false, false);
        Task Publish() => session.ExportAsync(true, folder, "stale");
        await session.AppendAsync(a);
        await Preview();
        await session.AppendAsync(b);
        await Refused(Publish);
        await Preview();
        session.Move(1, 0);
        await Refused(Publish);
        await Preview();
        await session.ExportAsync(true, folder, "ordered");
        using var output = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(folder, "ordered.json")));
        Require(output.RootElement.GetProperty("outbounds")[0].GetProperty("tag").GetString() == "Second", "manual source order");
        await Preview();
        session.Remove(0);
        await Refused(Publish);
        await Preview();
        session.Invalidate();
        await Refused(Publish);
        await Preview();
        await session.ExportAsync(false, folder, "stale");
        await Refused(Publish);
        await Preview();
        await session.ExportAsync(true, null, "stale");
        await Refused(Publish);
        await Preview();
        session.Clear();
        await Refused(Publish);
        Require(session.Count == 0 && !File.Exists(Path.Combine(folder, "stale.json")), "edits, exit and cancellation cannot publish");
    }

    private static async Task RecipeRoundTrip(string folder)
    {
        var path = Path.Combine(folder, "nodes.txt");
        await File.WriteAllTextAsync(path, "socks5://alice:fixture-private@west.test:1080#Beta\n" +
            "socks5://bob:fixture-private@east.test:1081#Alpha\nsocks5://eve:fixture-private@drop.test:1082#Skip");
        var session = new NodeListConversion();
        await session.AppendAsync(path);
        void Add(NodeListConversion.Step step)
        {
            session.AddStep(step.Op);
            session.EditStep(session.StepCount - 1, step);
        }
        Add(new("keep") { Protocols = "SOCKS5", MinPort = "1080", MaxPort = "1082", Source = "1", Ipv6 = false, Tls = false });
        Add(new("remove") { Name = "^Skip$" });
        Add(new("prefix") { Text = "Local-" });
        Add(new("rename") { Pattern = "^Local-", Replacement = "New$1-" });
        Add(new("sort") { By = "name" });
        Add(new("priority") { Patterns = "Beta$\nAlpha$" });
        Add(new("suffix") { Text = "-End" });
        Add(new("set") { Udp = false, Source = "2", SetUdp = true, SetTfo = false });
        Task Preview() => session.PreviewAsync("auto", "singbox", "", "", true, false);
        Task ExportStale() => session.ExportAsync(true, folder, "recipe-stale");
        await Preview();
        var preview = session.Preview!;
        string counts = preview.ToString();
        Require(preview is { Sources: 1, Nodes: 2, Filtered: 1 } && counts.Contains("02  删除匹配项  /  3 → 2  /  增 0  删 1  改 0") &&
            counts.Contains("06  优先匹配  /  2 → 2  /  增 0  删 0  改 2") && counts.Contains("08  设置 UDP / TFO") &&
            !new[] { "Local-", "New$1", "Beta", "Skip", "fixture-private", "west.test", folder }.Any(counts.Contains), "safe per-step counts");
        await session.SaveRecipeAsync(folder, "pipeline");
        await Refused(ExportStale);
        var saved = Path.Combine(folder, "pipeline.json");
        var original = await File.ReadAllTextAsync(saved);
        Require(!new[] { "alice", "fixture-private", "west.test", "inputs", "revision", "document" }.Any(original.Contains), "recipe excludes sources and authorization");
        session.MoveStep(5, 4);
        await Refused(() => session.SaveRecipeAsync(folder, "pipeline"));
        Require(await File.ReadAllTextAsync(saved) == original, "recipe cannot replace an existing file");
        await Preview();
        await session.ExportAsync(true, folder, "reordered");
        using var reordered = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(folder, "reordered.json")));
        Require(reordered.RootElement.GetProperty("outbounds")[0].GetProperty("tag").GetString() == "New$1-Alpha-End", "moving sort after priority changes output");
        await Preview();
        session.ClearRecipe();
        await Refused(ExportStale);
        await Preview();
        Require(session.Preview is { Nodes: 3, Steps: "" }, "clearing restores ordinary conversion");
        await session.LoadRecipeAsync(saved);
        await Refused(ExportStale);
        File.Delete(saved);
        await Preview();
        Require(session.Preview == preview, "local replay retains parameters and ordered counts");
        await session.ExportAsync(true, folder, "replayed");
        using var output = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(folder, "replayed.json")));
        var first = output.RootElement.GetProperty("outbounds")[0];
        Require(first.GetProperty("tag").GetString() == "New$1-Beta-End" && first.GetProperty("password").GetString() == "fixture-private",
            "explicit priority wins over ordinary sort and replacement is literal");
        await Preview();
        session.EditStep(1, session.StepAt(1) with { Name = "Skip" });
        await Refused(ExportStale);
        await Preview();
        session.MoveStep(5, 4);
        await Refused(ExportStale);
        await Preview();
        session.RemoveStep(7);
        await Refused(ExportStale);
        await Preview();
        session.EnableRecipe(false);
        await Refused(ExportStale);
        await Preview();
        Require(session.Preview is { Nodes: 3, Steps: "" } && session.StepCount == 7, "disable retains draft without applying it");
        session.EnableRecipe(true);
        await Refused(ExportStale);
        await Preview();
        session.AddStep("prefix");
        await Refused(ExportStale);
        Require(!File.Exists(Path.Combine(folder, "recipe-stale.json")), "no stale recipe export");
        session.Clear();
        Require(session.StepCount == 0 && !session.RecipeEnabled, "close forgets draft");
    }

    private static async Task DialectFiltersAndAliases(string folder)
    {
        string qx = Path.Combine(folder, "qx.list"), loon = Path.Combine(folder, "loon.list");
        await File.WriteAllTextAsync(qx, "socks5=gate.test:1080,username=reader,password=fixture-one,tag=HK01\n" +
            "socks5=gate.test:1080,username=reader,password=fixture-two,tag=HK02");
        await File.WriteAllTextAsync(loon, "JP04=socks5,gate.test,1080,reader,\"fixture-one\"\n" +
            "HK-JP=shadowsocks,other.test,443,aes-128-gcm,\"fixture-hidden\"\nUS05=http,unused.test,80");
        var session = new NodeListConversion();
        Task Preview(string from = "auto") => session.PreviewAsync(from, "singbox", "", "", false, false);
        Task Stale() => session.ExportAsync(true, folder, "filters-stale");
        foreach (var (file, format, wrong, expected) in new[] { (qx, "qx", "loon", 2), (loon, "loon", "qx", 3) })
        {
            await session.AppendAsync(file);
            await Preview(format);
            Require(session.Preview?.Nodes == expected, "explicit dialect input");
            var error = await Refused(() => Preview(wrong));
            Require(session.Preview == null && error.Contains("来源 1") && error.Contains("行 1") &&
                !error.Contains(".test") && !error.Contains("fixture"), "manual dialect must not fall back to detection");
            session.ClearSources();
        }
        string uri = Path.Combine(folder, "endpoint.list");
        await File.WriteAllTextAsync(uri, "http://0.0.0.0:80#JP03");
        await session.AppendAsync(qx);
        await session.AppendAsync(loon);
        await session.AppendAsync(uri);
        foreach (var step in new NodeListConversion.Step[]
        {
            new("remove") { EndpointValid = false }, new("keep") { Regions = "hk, JP", EndpointValid = true },
            new("deduplicate") { KeepLast = true }, new("flag"), new("flag"), new("flag") { Remove = true }
        })
        {
            session.AddStep(step.Op);
            session.EditStep(session.StepCount - 1, step);
        }
        await Preview();
        var counts = session.Preview!;
        Require(counts is { Sources: 3, Nodes: 2, Filtered: 3, Duplicates: 1 } && counts.Steps.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .SequenceEqual(new[]
            {
                "01  删除匹配项  /  6 → 5  /  增 0  删 1  改 0", "02  保留匹配项  /  5 → 3  /  增 0  删 2  改 0",
                "03  按配置去重  /  3 → 2  /  增 0  删 1  改 0", "04  地区旗帜  /  2 → 2  /  增 0  删 0  改 2",
                "05  地区旗帜  /  2 → 2  /  增 0  删 0  改 0", "06  地区旗帜  /  2 → 2  /  增 0  删 0  改 2"
            }), "ambiguous labels, endpoint shape, aliases and idempotent flags");
        await session.SaveRecipeAsync(folder, "filters");
        await Refused(Stale);
        string path = Path.Combine(folder, "filters.json");
        var saved = await File.ReadAllTextAsync(path);
        Require(!new[] { "reader", ".test", "fixture", "HK01", "JP04", "revision", folder }.Any((saved + counts).Contains),
            "private filter review and recipe");
        using var recipe = JsonDocument.Parse(saved);
        var steps = recipe.RootElement.GetProperty("steps");
        var when = steps[1].GetProperty("when");
        Require(recipe.RootElement.GetProperty("version").GetInt32() == 1 && !steps[0].GetProperty("when").GetProperty("endpoint_valid").GetBoolean() &&
            when.GetProperty("endpoint_valid").GetBoolean() && when.GetProperty("regions").EnumerateArray().Select(v => v.GetString()).SequenceEqual(new[] { "hk", "JP" }) &&
            steps[2].GetProperty("keep_last").GetBoolean() && !steps[3].GetProperty("remove").GetBoolean() && steps[5].GetProperty("remove").GetBoolean(),
            "versioned typed recipe fields");
        session.ClearRecipe();
        await session.LoadRecipeAsync(path);
        await Preview();
        Require(session.Preview == counts && session.StepAt(1).Regions == "hk,JP", "saved filters did not replay");
        await session.ExportAsync(true, folder, "last");
        using var last = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(folder, "last.json")));
        var nodes = last.RootElement.GetProperty("outbounds");
        Require(nodes.GetArrayLength() == 2 && nodes[0].GetProperty("tag").GetString() == "HK02" && nodes[0].GetProperty("password").GetString() == "fixture-two" &&
            nodes[1].GetProperty("tag").GetString() == "JP04" && nodes[1].GetProperty("password").GetString() == "fixture-one", "keep last must retain distinct credentials");
        async Task Edit(int index, NodeListConversion.Step step)
        {
            await Preview();
            session.EditStep(index, step);
            await Refused(Stale);
        }
        await Edit(1, session.StepAt(1) with { Regions = "JP,HK" });
        await Edit(1, session.StepAt(1) with { EndpointValid = null });
        await Edit(2, session.StepAt(2) with { KeepLast = false });
        await Edit(5, session.StepAt(5) with { Remove = false });
        await Preview();
        await session.ExportAsync(true, folder, "first");
        using var first = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(folder, "first.json")));
        nodes = first.RootElement.GetProperty("outbounds");
        const string flag = "\U0001F1ED\U0001F1F0 ";
        Require(nodes.GetArrayLength() == 2 && nodes[0].GetProperty("tag").GetString() == flag + "HK01" &&
            nodes[1].GetProperty("tag").GetString() == flag + "HK02" && !File.Exists(Path.Combine(folder, "filters-stale.json")),
            "keep first, one flag per name and no stale publication");
    }

    private static async Task RecipeRefusals(string folder)
    {
        var session = new NodeListConversion();
        var path = Path.Combine(folder, "local.txt");
        await File.WriteAllTextAsync(path, "http://node.test:80#Local");
        await session.AppendAsync(path);
        Task Preview() => session.PreviewAsync("auto", "clash", "", "", false, false);
        session.AddStep("prefix");
        session.EditStep(0, new("prefix") { Text = "private-" });
        session.AddStep("keep");
        foreach (var step in new NodeListConversion.Step[]
        {
            new("keep"), new("keep") { Source = "0" }, new("keep") { MinPort = "100", MaxPort = "80" },
            new("keep") { MaxPort = "65536" }, new("keep") { Name = "[private" }, new("keep") { Name = "^missing$" },
            new("keep") { Regions = "HK,,JP" }, new("keep") { Regions = "UK" }, new("keep") { Regions = "hk,private" },
            new("keep") { Regions = string.Join(",", Enumerable.Repeat("HK", 33)) }
        })
        {
            session.EditStep(1, step);
            string error = await Refused(Preview);
            Require(session.Preview == null && error.Contains("第 2 步") && !error.Contains("private") && !error.Contains("node.test"), "safe recipe failure position");
        }
        session.RemoveStep(1);
        await Preview();
        string invalid = Path.Combine(folder, "bad-recipe.json");
        await File.WriteAllTextAsync(invalid, """{"version":1,"steps":[{"op":"prefix","text":"x","script":"private"}]}""");
        var refusal = await Refused(() => session.LoadRecipeAsync(invalid));
        Require(session.Preview == null && refusal.Contains("第 1 步") && !refusal.Contains("private") && session.StepAt(0).Text == "private-", "reject unknown field without replacing draft");
        await File.WriteAllTextAsync(invalid, """{"version":1,"steps":[{"op":"priority","patterns":[null]}]}""");
        await Refused(() => session.LoadRecipeAsync(invalid));
        foreach (var step in new[]
        {
            """{"op":"flag"}""", """{"op":"flag","remove":false,"when":{"endpoint_valid":true}}""",
            """{"op":"deduplicate","keep_last":"false"}""", """{"op":"deduplicate","keep_last":false,"extra":true}""",
            """{"op":"keep","when":{"regions":["HK,JP"]}}""", """{"op":"remove","when":{"regions":[],"endpoint_valid":false}}""",
            """{"op":"set","when":{"endpoint_valid":true,"unknown":false},"udp":true}"""
        })
        {
            await File.WriteAllTextAsync(invalid, "{\"version\":1,\"steps\":[" + step + "]}");
            await Refused(() => session.LoadRecipeAsync(invalid));
            Require(session.StepAt(0).Text == "private-" && session.Preview == null, "unsupported filters cannot replace the draft");
        }
        await File.WriteAllTextAsync(invalid, """{"version":1,"steps":[{"op":"deduplicate"}]}""");
        await session.LoadRecipeAsync(invalid);
        Require(session.StepAt(0) is { Op: "deduplicate", KeepLast: false }, "omitted keep_last keeps the first node");
        await File.WriteAllBytesAsync(invalid, new byte[65537]);
        await Refused(() => session.LoadRecipeAsync(invalid));
        await Refused(() => session.SaveRecipeAsync(folder, @"..\outside"));
        session.ClearRecipe();
        var patterns = string.Join("\n", Enumerable.Repeat(new string('x', 1024), 16));
        for (int i = 0; i < 32; i++)
        {
            session.AddStep("priority");
            session.EditStep(i, new("priority") { Patterns = i < 4 ? patterns : "x" });
        }
        await Refused(() => { session.AddStep("sort"); return Task.CompletedTask; });
        await Refused(Preview);
        await Refused(() => session.SaveRecipeAsync(folder, "oversized"));
        Require(session.StepCount == 32 && !File.Exists(Path.Combine(folder, "oversized.json")), "step and encoded byte limits before execution and save");
    }

    private static async Task RefuseOverwriteAndPrivateErrors(string folder)
    {
        string original = Path.Combine(folder, "original.yaml");
        const string input = "proxies:\n  - {name: East, type: http, server: east.example, port: 80}\n";
        await File.WriteAllTextAsync(original, input);
        var session = new NodeListConversion();
        await session.AppendAsync(original);
        await session.PreviewAsync("clash", "clash", "", "", false, false);
        await Refused(() => session.ExportAsync(true, folder, "original"));
        Require(session.Preview == null && await File.ReadAllTextAsync(original) == input, "never replace input");
        await session.PreviewAsync("clash", "clash", "", "", false, false);
        string target = Path.Combine(folder, "taken.yaml");
        await File.WriteAllTextAsync(target, "reserved");
        await Refused(() => session.ExportAsync(true, folder, "taken"));
        Require(await File.ReadAllTextAsync(target) == "reserved", "refuse target created after preview");
        session.Clear();
        var bad = Path.Combine(folder, "bad.txt");
        await File.WriteAllTextAsync(bad, "\ntrojan://fixture-private@private.example:443?unknown=1");
        await session.AppendAsync(bad);
        string error = await Refused(() => session.PreviewAsync("uri-list", "clash", "", "", false, false));
        Require(error.Contains("来源 1") && error.Contains("行 2") && !error.Contains("private") && !error.Contains("example"), "safe source location");
        await File.WriteAllBytesAsync(bad, [0xff, 0xfe, 0x00]);
        await Refused(() => session.AppendAsync(bad));
        Require(session.Count == 1 && session.Preview == null, "malformed UTF-8 rejected without replacement characters");
    }
}
