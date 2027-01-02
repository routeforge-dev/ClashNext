using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private ContentDialog? profileDialog;
    private ulong profileReviewGeneration;

    private void CloseProfileReview()
    {
        profileReviewGeneration++;
        profileDialog?.Hide();
    }

    private async Task<ContentDialogResult> ShowProfileDialog(ContentDialog dialog)
    {
        if (quitting || !smoke && !foreground) return ContentDialogResult.None;
        var generation = profileReviewGeneration;
        StyleReviewActions(dialog);
        profileDialog = dialog;
        try
        {
            var result = await dialog.ShowAsync();
            return generation == profileReviewGeneration ? result : ContentDialogResult.None;
        }
        finally { profileDialog = null; }
    }

    private static ScrollViewer ReviewText(string text) => new()
    {
        MaxHeight = 360,
        Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap }
    };

    private const string RangeUnavailable = "原文对照：无法确认差异范围。";

    // Diff and managed rollback use different names for the same inclusive-line contract.
    // A missing first_line is not a JSON null. Both sides must have the same untouched suffix.
    private static string SourceRangeText(JsonObject? range, bool managed = false)
    {
        static int Read(JsonNode? node) => node is JsonValue value && value.TryGetValue<int>(out var n) &&
            n is >= 0 and <= 8388608 ? n : -1;
        static string Span(int first, int count) => count switch
        {
            0 => "0 行", 1 => $"第 {first} 行", _ => $"第 {first}–{first + count - 1} 行"
        };
        if (range == null || !range.TryGetPropertyValue("first_line", out var firstLine)) return RangeUnavailable;
        int before = Read(range[managed ? "saved_lines" : "old_lines"]);
        int after = Read(range[managed ? "applied_lines" : "new_lines"]);
        int left = Read(range[managed ? "saved_span" : "old_span"]);
        int right = Read(range[managed ? "applied_span" : "new_span"]);
        // A successful profile preview always compares two non-empty documents.
        if (before < 1 || after < 1 || left < 0 || right < 0 || before - left != after - right) return RangeUnavailable;
        if (firstLine == null)
            return !managed && left == 0 && right == 0 ? $"原文对照：原文一致（各 {before} 行）。" : RangeUnavailable;
        int first = Read(firstLine);
        if (first < 1 || first - 1 > before - left || left == 0 && right == 0) return RangeUnavailable;
        return $"原文对照：{before} 行 → {after} 行（含注释和换行）\n" +
            $"首处差异：第 {first} 行\n差异范围：旧版 {Span(first, left)} → 新版 {Span(first, right)}";
    }

    // Never interpolate arbitrary JSON (even under an otherwise recognized setting name).
    private static string SettingValue(string field, JsonNode? node)
    {
        if (node is not JsonValue value || !value.TryGetValue<string>(out var text)) return "—";
        return field switch
        {
            "mixed-port" when ushort.TryParse(text, out var port) => port.ToString(),
            "log-level" when text is "debug" or "info" or "warning" or "error" or "silent" => text,
            "dns.enhanced-mode" when text is "fake-ip" or "redir-host" => text,
            "allow-lan" or "ipv6" or "dns.enable" or "dns.ipv6" when text is "true" or "false" => text,
            _ => "—"
        };
    }

    private static string ManagedComparison(JsonObject report)
    {
        var range = SourceRangeText(report, managed: true);
        if (range == RangeUnavailable) throw new InvalidDataException();
        var changes = new List<string>();
        foreach (var (key, label) in new[] { ("settings_changed", "设置"), ("nodes_changed", "节点"),
            ("groups_changed", "策略组"), ("rules_changed", "规则"), ("providers_changed", "来源") })
        {
            if (report[key] is not JsonValue value || !value.TryGetValue<bool>(out bool changed)) throw new InvalidDataException();
            if (changed) changes.Add(label);
        }
        return range + "\n" + (changes.Count == 0 ? "仅原文不同，解析结果一致。" : "内容变化：" + string.Join(" / ", changes));
    }

    private string ProfileSource(string path) => IsManaged(path) ? "托管副本" : path != subscriptionCache ? "本地文件" :
        adoptedSubscription != null ? adoptedSubscription.Current.ToString() : "会话副本";
}
