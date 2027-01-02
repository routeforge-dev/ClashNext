using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using ClashNext.Windows;

internal static class VerifyReviewedDocuments
{
    private const string Profile = "proxies: [{name: node, type: socks5, server: private.test, port: 1080, username: account, password: fixture}]\n" +
        "proxy-groups: [{name: Example, type: select, proxies: [node]}]\nrules: ['DOMAIN,private.test,REJECT', 'MATCH,Example']\n";
    private const string Rules = """{"version":1,"artifact":{"kind":"rule-set","behavior":"classical","format":"text","rules":["DOMAIN,private.test"]}}""";

    private sealed class Clock : TimeProvider
    {
        internal long Now;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Now;
    }

    private static void Require(bool valid, string message)
    {
        if (!valid) throw new InvalidDataException("reviewed-documents: " + message);
    }

    private static void Private(string label) => Require(!new[] { "private.test", "private-input", "fixture", "account", "Example", "revision", "document" }.Any(label.Contains)
        && !System.Text.RegularExpressions.Regex.IsMatch(label, "[a-f0-9]{64}"), "sensitive review");

    private static async Task Refused(Func<Task> action, string category = "")
    {
        try { await action(); }
        catch (ReviewedDocument.Refusal error)
        {
            Private(error.Message);
            Require(error.Message.Contains(category), "wrong refusal");
            return;
        }
        throw new InvalidDataException("reviewed-documents: expected refusal");
    }

    public static async Task Run()
    {
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            string input = Path.Combine(folder.FullName, "private-input.json");
            await Templates(input, folder.FullName);
            await Profiles(input, folder.FullName);
            await Revocation(input, folder.FullName);
            await StaleRevision("artifact", Rules, Rules + "\n");
            string Encode(string text) => JsonSerializer.Serialize(new { from = "clash", to = "clash", profile = text });
            await StaleRevision("profile", Encode(Profile), Encode("# edited\n" + Profile));
            Require(folder.EnumerateFiles().Single().FullName == input, "unexpected publication or abandoned staging file");
        }
        finally { folder.Delete(recursive: true); }
        Console.WriteLine("reviewed-documents: PASS three artifacts, full profiles, private readback, loss, revision, expiry, cancellation and exclusive save");
    }

    private static async Task Templates(string input, string folder)
    {
        var session = new ReviewedDocument();
        foreach (var (request, type, extension, nodes, expected) in new[]
        {
            (Rules, "规则集", ".list", 0, "DOMAIN,private.test\n"),
            ("""{"version":1,"artifact":{"kind":"rule-set","behavior":"domain","format":"json","rules":["private.test"]}}""", "规则集", ".json", 0, "\"payload\""),
            ("""{"version":1,"artifact":{"kind":"module","name":"Example","rules":["DOMAIN,private.test,REJECT"]}}""", "模块", ".sgmodule", 0, "[Rule]\nDOMAIN,private.test,REJECT"),
            ("""{"version":1,"artifact":{"kind":"subscription","selector":"Example","nodes":{"from":"uri-list","to":"clash","inputs":["socks5://account:fixture@private.test:1080#One"]},"rules":["MATCH,Example"]}}""", "订阅", ".yaml", 1, "MATCH,Example")
        })
        {
            await File.WriteAllTextAsync(input, request);
            await session.PreviewTemplateAsync(input);
            var counts = session.Preview!;
            Private(counts.ToString());
            Require(counts.Type.StartsWith(type, StringComparison.Ordinal) && counts.Extension == extension && counts.Nodes == nodes &&
                counts.Groups == null && counts.Rules == 1 && counts.Bytes > 0, "wrong artifact preview");
            string target = Path.Combine(folder, "result" + extension);
            Require(!File.Exists(target), "preview wrote an artifact");
            await session.ExportAsync(true, target);
            var bytes = await File.ReadAllBytesAsync(target);
            Require(bytes.Length == counts.Bytes && Encoding.UTF8.GetString(bytes).Contains(expected), "wrong artifact");
            using var user = WindowsIdentity.GetCurrent();
            var acl = new FileInfo(target).GetAccessControl();
            Require(acl.AreAccessRulesProtected && acl.GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>().All(rule => user.User!.Equals(rule.IdentityReference)), "public artifact");
            await Refused(() => session.ExportAsync(true, target));
            File.Delete(target);
        }
        await File.WriteAllTextAsync(input, Rules.Replace("\"version\":1", "\"version\":2"));
        await Refused(() => session.PreviewTemplateAsync(input), "模板");
        Require(session.Preview == null, "unsupported template retained review");
    }

    private static async Task Profiles(string input, string folder)
    {
        var session = new ReviewedDocument();
        string json = Path.Combine(folder, "converted.json"), yaml = Path.Combine(folder, "converted.yaml");
        await File.WriteAllTextAsync(input, Profile);
        await session.PreviewProfileAsync(input, "clash", "singbox");
        var counts = session.Preview!;
        Private(counts.ToString());
        Require(counts is { Groups: 1, Rules: 2, Nodes: > 0, Extension: ".json" } && !File.Exists(json), "profile preview");
        await session.ExportAsync(true, json);
        var bytes = await File.ReadAllBytesAsync(json);
        using var readback = JsonDocument.Parse(bytes);
        Require(bytes.Length == counts.Bytes && readback.RootElement.GetProperty("route").GetProperty("final").GetString() == "Example" &&
            Encoding.UTF8.GetString(bytes).Contains("fixture"), "lost group or credentials");
        await session.PreviewProfileAsync(json, "singbox", "clash");
        await session.ExportAsync(true, yaml);
        Require((await File.ReadAllTextAsync(yaml)).Contains("private.test"), "lost profile during round-trip");
        File.Delete(json);
        File.Delete(yaml);
        const string surge = "[Proxy]\nOne = socks5, private.test, 1080\n[Rule]\nFINAL,One\n";
        await File.WriteAllTextAsync(input, surge);
        await session.PreviewProfileAsync(input, "surge", "clash");
        Require(session.Preview is { Rules: 1, Extension: ".yaml" }, "Surge review");
        await File.WriteAllTextAsync(input, "[General]\ncustom-switch = fixture\n" + surge);
        await Refused(() => session.PreviewProfileAsync(input, "surge", "clash"), "来源选项");
        await File.WriteAllTextAsync(input, "mode: global\n" + Profile);
        await Refused(() => session.PreviewProfileAsync(input, "clash", "singbox"), "编码");
        await File.WriteAllTextAsync(input, "rule-providers: {ads: {type: inline, behavior: domain, payload: ['private.test']}}\nrules: ['RULE-SET,ads,REJECT', 'MATCH,DIRECT']\n");
        await Refused(() => session.PreviewProfileAsync(input, "clash", "clash"), "提供者");
        await Refused(() => session.ExportAsync(true, yaml));
        Require(!File.Exists(yaml) && !File.Exists(json), "lossy profile published");
    }

    private static async Task Revocation(string input, string folder)
    {
        var clock = new Clock();
        var session = new ReviewedDocument(clock);
        string target = Path.Combine(folder, "cancelled.list");
        Task Preview() => session.PreviewTemplateAsync(input);
        Task Save() => session.ExportAsync(true, target);
        await File.WriteAllTextAsync(input, Rules);
        await Preview();
        await session.ExportAsync(false, target);
        await Refused(Save);
        await Preview();
        await session.ExportAsync(true, null);
        await Refused(Save);
        await Preview();
        clock.Now += ReviewedDocument.Lifetime.Ticks;
        await Refused(Save, "过期");
        await Preview();
        session.Invalidate();
        await Refused(Save);
        await Preview();
        await File.AppendAllTextAsync(input, "\n");
        await Refused(Save, "更改");
        Require(!File.Exists(target), "revoked approval wrote a file");
        await Preview();
        await File.WriteAllTextAsync(target, "reserved");
        await Refused(Save, "未覆盖");
        Require(await File.ReadAllTextAsync(target) == "reserved" && session.Preview == null, "existing file replaced");
        File.Delete(target);
        await Refused(() => session.PreviewTemplateAsync(@"\\remote.test\share\private-input.json"), "本机");
    }

    private static async Task StaleRevision(string kind, string original, string changed)
    {
        var preview = await CnTool.ToolInput(Encoding.UTF8.GetBytes(original), "sub", "render", "--kind", kind);
        Require((string?)preview["status"] == "preview" && !preview.ContainsKey("document"), "unexpected private preview");
        var stale = await CnTool.ToolInput(Encoding.UTF8.GetBytes(changed), "sub", "render", "--kind", kind,
            "--expect-revision", (string)preview["revision"]!);
        Require((string?)stale["status"] == "conflict" && !stale.ContainsKey("document"), "stale document returned");
    }
}
