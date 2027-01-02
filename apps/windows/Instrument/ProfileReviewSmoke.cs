using System;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private async Task ExerciseProfileReview(string fixture, string theme, string commit, string output)
    {
        static void Check(bool ok, string failure)
        {
            if (!ok) throw new InvalidDataException("source-review: " + failure);
        }
        static Task<bool> Yes(string _) => Task.FromResult(true);
        static bool Private(string summary) => !summary.Contains("private-") && !summary.Contains("MATCH,DIRECT");
        static async Task Until(Func<bool> condition)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (!condition()) await Task.Delay(16, deadline.Token);
        }
        // A missing/null member, mismatched tails or overflowing end cannot be treated as equality.
        var range = JsonNode.Parse("""{"old_lines":3,"new_lines":3,"old_span":0,"new_span":0}""")!.AsObject();
        Check(SourceRangeText(null) == RangeUnavailable && SourceRangeText(range) == RangeUnavailable, "missing range");
        range["first_line"] = null;
        foreach (var key in new[] { "old_lines", "new_lines", "old_span", "new_span" })
        {
            var broken = (JsonObject)range.DeepClone();
            broken.Remove(key);
            Check(SourceRangeText(broken) == RangeUnavailable, "missing count");
            broken[key] = "private-value";
            Check(SourceRangeText(broken) == RangeUnavailable, "non-numeric count");
        }
        range["old_span"] = 1;
        range["new_span"] = 1;
        Check(SourceRangeText(range) == RangeUnavailable, "null first line with a change");
        foreach (int first in new[] { -1, 0, 4, int.MaxValue })
        {
            range["first_line"] = first;
            Check(SourceRangeText(range) == RangeUnavailable, "invalid first line");
        }
        range["first_line"] = 2;
        range["new_span"] = 2;
        Check(SourceRangeText(range) == RangeUnavailable, "inconsistent unchanged suffix");
        Check(SettingValue("log-level", JsonValue.Create("private-value")) == "—" &&
            SettingValue("allow-lan", JsonNode.Parse("""{"secret":"private-value"}""")) == "—", "untrusted setting disclosed");

        const string source = "# private-comment\r\nmode: rule\r\nrules: ['MATCH,DIRECT']\r\n";
        const string manual = "# private-manual\r\nmode: rule\r\nrules: ['MATCH,DIRECT']\r\n";
        string path = Path.Combine(smokeDirectory, "private-source.yaml");
        var size = AppWindow.Size;
        var initial = await ReadSource();
        var session = runtime.SessionId;
        OpenPage(3);
        await File.WriteAllTextAsync(path, source, StrictUtf8);
        Check(await Preview(path, confirm: Yes), "fixture selection");
        foreach (var (draft, first, span) in new[]
        {
            (manual, 1, "旧版 第 1 行 → 新版 第 1 行"),
            (source.Replace("mode:", "# private-insert\r\nmode:"), 2, "旧版 0 行 → 新版 第 2 行"),
            (source[(source.IndexOf('\n') + 1)..], 1, "旧版 第 1 行 → 新版 0 行"),
            (source.Replace("rule\r\n", "rule\n"), 2, "旧版 第 2 行 → 新版 第 2 行"),
            (source[..^2], 3, "旧版 第 3 行 → 新版 第 3 行"),
            (manual[..^2], 1, "旧版 第 1–3 行 → 新版 第 1–3 行")
        })
        {
            bool compared = false;
            bool accepted = await PreviewEdit(source, draft, summary =>
            {
                compared = summary.Contains("来源：本地文件 → 编辑草稿") && summary.Contains("原文对照") &&
                    summary.Contains($"首处差异：第 {first} 行") && summary.Contains(span) &&
                    summary.Contains("规则 1 → 1（未变）") && summary.Contains("上述项目未变，但原文不同") && Private(summary);
                return Task.FromResult(false);
            });
            Check(compared && !accepted && profilePath == path && await ReadSource() == source &&
                !Directory.EnumerateFiles(CacheDirectory).Any(), "comment, insertion, deletion or line endings");
        }
        try
        {
            await PreviewEdit(source, manual, async _ => { await PickProfile(path); return true; });
            throw new InvalidDataException("Draft accepted after reselecting the same bytes");
        }
        catch (InvalidOperationException) { }
        Check(profilePath == path && await ReadSource() == source && !Directory.EnumerateFiles(CacheDirectory).Any(),
            "stale approval changed selection");
        Console.WriteLine($"source-range/{theme}: PASS comments, insertion, deletion, CRLF, EOF, enclosing span, invalid reports and private cancellation");

        // Drive the real editor, including its WinUI buttons and the cn.exe patch and diff paths.
        await ResizeCaptureWindow(500, 900);
        PaintControls();
        await ActivateReading(EditCopy);
        async Task<ContentDialog> Prompt(string title)
        {
            await Until(() => !busy || Equals(profileDialog?.Title, title));
            var dialog = profileDialog ?? throw new InvalidDataException("Missing profile prompt");
            await WaitForLayout(dialog);
            Check(dialog.ActualTheme == Surface.ActualTheme && dialog.DefaultButton == ContentDialogButton.Close &&
                dialog.Content is ScrollViewer { ScrollableWidth: < 1 }, "theme, dismissal or horizontal overflow");
            return dialog;
        }
        static Button Command(ContentDialog prompt, string label) => DialogButton(prompt, label) ??
            throw new InvalidDataException("Missing profile command: " + label);
        const string title = "编辑本次配置副本";
        var edit = await Prompt(title);
        var form = (StackPanel)((ScrollViewer)edit.Content).Content;
        var editor = form.Children.OfType<TextBox>().Single(box => box.AcceptsReturn);
        var restore = Command(edit, "恢复编辑前原文");
        var note = form.Children.OfType<TextBlock>().Single(block => block.Text.Contains("凭据"));
        var initialText = editor.Text;
        Check(!restore.IsEnabled && initialText.ReplaceLineEndings("\n") == source.ReplaceLineEndings("\n"), "initial document");
        var inputs = form.Children.OfType<StackPanel>().SelectMany(row => row.Children.OfType<ComboBox>()).ToArray();
        var field = inputs.Single(box => Equals(box.Header, "设置项"));
        var choice = inputs.Single(box => Equals(box.Header, "目标值"));
        field.SelectedItem = field.Items.Cast<string>().Single(item => item == "路由模式");
        choice.SelectedItem = choice.Items.Cast<Choice>().Single(item => item.Key == "global");
        var reopen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        edit.Opened += (_, _) => { if (editor.Text.Contains("mode: global")) reopen.TrySetResult(); };
        await ActivateReading(Command(edit, "写入草稿"));
        await reopen.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Check(editor.Text.Contains("mode: global") && restore.IsEnabled, "structured draft");
        await ActivateReading(restore);
        Check(editor.Text == initialText && !restore.IsEnabled && !field.IsEnabled && note.Text.Contains("已恢复"), "structured undo");
        editor.Text = "rules: [";
        await ActivateReading(restore);
        Check(editor.Text == initialText && !restore.IsEnabled, "invalid manual draft undo");
        editor.Text = manual;
        await ActivateReading(Command(edit, "预览差异"));
        var review = await Prompt("配置导入预览");
        var report = (TextBlock)((ScrollViewer)review.Content).Content;
        Check(!report.IsTextTrimmed && report.Text.Contains("原文对照：3 行 → 3 行") &&
            report.Text.Contains("旧版 第 1 行 → 新版 第 1 行") && report.Text.Contains("待重连生效") &&
            Private(report.Text) && profilePath == path, "manual preview, redaction or premature adoption");
        await Capture(review, "source-review", theme, commit, output);
        var useProfile = Command(review, "使用此配置");
        var cancelReview = Command(review, "取消");
        Check(review.DefaultButton == ContentDialogButton.Close && useProfile.IsEnabled && cancelReview.IsEnabled,
            "unsafe keyboard default or disabled action");
        await CheckAction(useProfile, "OnAccentBrush", "AccentBrush");
        await CheckAction(cancelReview, "InkBrush", "ChipBrush");
        Console.WriteLine($"source-action/{theme}: PASS rendered contrast and safe cancel default");
        await ActivateReading(cancelReview);
        edit = await Prompt(title);
        Check(editor.Text.Contains("private-manual") && profilePath == path && await ReadSource() == source,
            "cancelled preview lost the draft or changed the file");
        await ActivateReading(restore);
        Check(editor.Text == initialText && !restore.IsEnabled, "manual replacement undo");
        editor.Text = manual;
        const string external = "mode: global\nrules: []\n";
        await File.WriteAllTextAsync(path, external, StrictUtf8);
        await ActivateReading(restore);
        Check(note.Text.Contains("未恢复") && editor.Text.Contains("private-manual") &&
            await File.ReadAllTextAsync(path) == external, "undo crossed external replacement");
        await ActivateReading(Command(edit, "放弃编辑"));
        await Until(() => !busy);
        Check(await File.ReadAllTextAsync(path) == external && profilePath == path &&
            await OpenSource(summary => Task.FromResult(summary.Contains("旧版已被替换") && !summary.Contains("原文一致"))) == external,
            "discard overwrote replacement or compared it to itself");
        await ActivateReading(EditCopy);
        edit = await Prompt(title);
        editor = ((StackPanel)((ScrollViewer)edit.Content).Content).Children.OfType<TextBox>().Single(box => box.AcceptsReturn);
        Check(!Command(edit, "恢复编辑前原文").IsEnabled && !editor.Text.Contains("private-"), "old history crossed versions");
        editor.Text = manual;
        SetForeground(false);
        await Until(() => !busy);
        SetForeground(true);
        Check(profileDialog == null && await ReadSource() == external && !Directory.EnumerateFiles(CacheDirectory).Any() &&
            session == runtime.SessionId && !hadRuntime && !runtime.Running && await Preview(fixture, confirm: Yes) &&
            await ReadSource() == initial, "private editor survived dismissal or changed the session");
        File.Delete(path);
        await ResizeCaptureWindow(size.Width, size.Height);
        Console.WriteLine($"source-undo/{theme}: PASS narrow WinUI field edit, manual replacement, restore, cancel, external conflict, reopen and focus cleanup");
    }
}
