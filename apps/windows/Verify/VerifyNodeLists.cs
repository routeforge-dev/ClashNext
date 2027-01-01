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
        }
        finally { Directory.Delete(folder, recursive: true); }
        Console.WriteLine("node-lists: PASS redacted preview, confirmed readback, round-trip, edits, cancellation, overwrite refusal and private errors");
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
