using System;
using System.Collections.Generic;
using System.IO;
using ClashNext.Windows;
using static ClashNext.Windows.CnTool;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private string? subscriptionCache;
    private string CacheDirectory => Path.Combine(smoke ? smokeDirectory : GuardClient.StateDirectory, "ProfileCache");
    private string CachePath(string ext)
    {
        if ((Directory.CreateDirectory(CacheDirectory).Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
        return Path.Combine(CacheDirectory, Guid.NewGuid().ToString("N") + "." + ext);
    }
    private void RecoverCache()
    {
        if (!Directory.Exists(CacheDirectory)) return;
        if ((File.GetAttributes(CacheDirectory) & FileAttributes.ReparsePoint) != 0) throw new IOException();
        foreach (var file in Directory.EnumerateFiles(CacheDirectory))
            if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(file), "N", out _) ||
                Path.GetFileName(file).StartsWith(".cn-document-", StringComparison.Ordinal)) File.Delete(file);
    }
    private const int EditLimit = 256 * 1024;
    private static readonly System.Text.UTF8Encoding StrictUtf8 = new(false, true);
    // The message is shown as is. The reviewed bytes are no longer the file on disk.
    private sealed class SourceReplaced(string message) : IOException(message) { }

    private async Task<string> ReadSource()
    {
        if (profilePath == null || hadRuntime || runtime.Running || quitting) throw new InvalidOperationException();
        using var file = File.OpenRead(profilePath);
        if (file.Length is < 1 or > EditLimit) throw new InvalidDataException();
        var bytes = new byte[(int)file.Length];
        await file.ReadExactlyAsync(bytes);
        if (Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)) != reviewedHash)
            throw new SourceReplaced("配置文件已在应用外被替换，未载入旧内容。请重新导入后再编辑。");
        return StrictUtf8.GetString(bytes);
    }

    // The editor opens on the bytes on disk. A file replaced outside the app passes the import review first.
    // A replaced cache copy has lost its subscription and must be imported again.
    private async Task<string?> OpenSource(Func<string, Task<bool>>? confirm = null)
    {
        try { return await ReadSource(); }
        catch (SourceReplaced) when (profilePath != subscriptionCache) { }
        var review = confirm ?? ConfirmProfile;
        if (await Preview(profilePath!, confirm: summary => review("配置文件已在应用外更改。确认后编辑器将载入磁盘上的当前内容。\n" + summary)))
            return await ReadSource();
        Notice.Text = "配置文件已在应用外被替换，未载入旧内容。确认当前内容后才能编辑。";
        return null;
    }

    private async Task<bool> PreviewEdit(string original, string draft, Func<string, Task<bool>>? confirm = null)
    {
        if (profilePath == null || hadRuntime || runtime.Running || quitting) throw new InvalidOperationException();
        if (draft == original || StrictUtf8.GetByteCount(draft) is < 1 or > EditLimit) throw new InvalidDataException();
        var scope = selections;
        var generation = profileReviewGeneration;
        var staged = CachePath(Path.GetExtension(profilePath).TrimStart('.'));
        bool created = false;
        try
        {
            await using (var file = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                await file.WriteAsync(StrictUtf8.GetBytes(draft));
            }
            if (generation != profileReviewGeneration || !ReferenceEquals(scope, selections)) throw new InvalidOperationException();
            return await Preview(staged, owned: true, confirm: confirm, editing: true);
        }
        finally { if (created && profilePath != staged) ReleaseCache(staged); }
    }

    private async Task<T> WithDraft<T>(string draft, Func<string, byte[], Task<T>> operation)
    {
        if (profilePath == null || Format(profilePath) != "clash" || hadRuntime || runtime.Running || quitting)
            throw new InvalidOperationException();
        if (StrictUtf8.GetByteCount(draft) is < 1 or > EditLimit) throw new InvalidDataException();
        var bytes = StrictUtf8.GetBytes(draft);
        var path = CachePath("yaml");
        bool created = false;
        try
        {
            await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read);
            created = true;
            await file.WriteAsync(bytes);
            await file.FlushAsync();
            return await operation(path, bytes);
        }
        finally { if (created) ReleaseCache(path); }
    }

    private Task<string> PatchDraft(string draft, string field, string value) =>
        WithDraft(draft, async (path, bytes) =>
        {
            if (StrictUtf8.GetByteCount(value) is < 1 or > 1024) throw new InvalidDataException();
            var patch = await ToolInput(StrictUtf8.GetBytes(value), "profile", "patch", "--profile", path, "--field", field, "--value-stdin");
            int start = patch["start"]!.GetValue<int>(), end = patch["end"]!.GetValue<int>();
            if (start < 0 || end <= start || end > bytes.Length || (string?)patch["replacement"] != value ||
                hadRuntime || runtime.Running || quitting) throw new InvalidDataException();
            return StrictUtf8.GetString(bytes, 0, start) + value + StrictUtf8.GetString(bytes, end, bytes.Length - end);
        });

    private sealed record RulePage(string Draft, int Offset, int Total, List<string> Rows);

    private Task<RulePage> ReadRules(string draft, int offset) => WithDraft(draft, async (path, bytes) =>
    {
        var result = await ToolInput(StrictUtf8.GetBytes(FormattableString.Invariant($"{offset}")),
            "profile", "patch", "--profile", path, "--field", "rule.list", "--value-stdin");
        int total = result["total"]!.GetValue<int>();
        var entries = result["rules"]!.AsArray();
        if (offset < 0 || total < offset || total > bytes.Length || entries.Count != Math.Min(32, total - offset) ||
            (int?)result["next"] != (offset + entries.Count < total ? offset + entries.Count : (int?)null))
            throw new InvalidDataException();
        var rows = new List<string>(entries.Count);
        foreach (var range in entries) rows.Add(RuleSplice.Slice(bytes, range));
        return new RulePage(draft, offset, total, rows);
    });

    private async Task<string> ChangeRule(RulePage page, string draft, string action, int index, string value)
    {
        if (page.Draft != draft || index < 0 || index > page.Total || (action != "insert" && index == page.Total) ||
            StrictUtf8.GetByteCount(value) is < 1 or > 1024) throw new InvalidDataException();
        if (action == "replace") return await PatchDraft(draft, FormattableString.Invariant($"rule.{index}"), value);
        if (action is not ("move" or "insert" or "delete")) throw new InvalidDataException();
        return await WithDraft(draft, async (path, bytes) =>
        {
            var plan = await ToolInput(StrictUtf8.GetBytes(value), "profile", "patch", "--profile", path,
                "--field", FormattableString.Invariant($"rule.{action}.{index}"), "--value-stdin");
            if (hadRuntime || runtime.Running || quitting) throw new InvalidOperationException();
            return RuleSplice.Apply(bytes, plan);
        });
    }

    private async Task<string> EditRules(string draft)
    {
        var generation = profileReviewGeneration;
        var rows = new ListView { Height = 190, SelectionMode = ListViewSelectionMode.Single };
        var action = new ComboBox { Header = "操作", ItemsSource = new[] { "在前面插入", "追加到末尾", "替换", "删除", "移动" }, SelectedIndex = 0 };
        var value = new TextBox { Header = "新规则", IsSpellCheckEnabled = false, IsTextPredictionEnabled = false,
            FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["CodeFont"],
            PlaceholderText = "DOMAIN,example.org,DIRECT", MaxLength = 1024 };
        var to = new NumberBox { Header = "移动后的序号（从 1 开始）", Minimum = 1, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var note = new TextBlock { TextWrapping = TextWrapping.Wrap };
        var back = new Button { Content = "上一页" };
        var next = new Button { Content = "下一页" };
        var count = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        var toolbar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { back, next, count } };
        var panel = new StackPanel { Spacing = 8, Children = { toolbar, rows, action, value, to, note } };
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "编辑规则草稿",
            Content = new ScrollViewer { Content = panel }, PrimaryButtonText = "写入草稿", SecondaryButtonText = "撤销",
            CloseButtonText = "返回编辑器", DefaultButton = ContentDialogButton.Close };
        int offset = 0, requested = 0;
        var undo = new Stack<(string Draft, int Offset)>();
        back.Click += (_, _) => { requested = offset - 32; dialog.Hide(); };
        next.Click += (_, _) => { requested = offset + 32; dialog.Hide(); };
        void Options()
        {
            value.Visibility = action.SelectedIndex is 0 or 1 or 2 ? Visibility.Visible : Visibility.Collapsed;
            to.Visibility = action.SelectedIndex == 4 ? Visibility.Visible : Visibility.Collapsed;
        }
        action.SelectionChanged += (_, _) => Options();
        Options();
        while (true)
        {
            RulePage page;
            try { page = await ReadRules(draft, requested); }
            catch (Exception) when (undo.Count > 0)
            {
                (draft, requested) = undo.Pop();
                note.Text = "无法重新读取规则，已撤销上一步。";
                continue;
            }
            offset = requested;
            var labels = new List<string>();
            foreach (string rule in page.Rows) labels.Add($"{offset + labels.Count + 1} · {rule}");
            rows.ItemsSource = labels;
            rows.SelectedIndex = labels.Count == 0 ? -1 : 0;
            count.Text = page.Total == 0 ? "空列表" : $"{offset + 1}–{offset + labels.Count} / {page.Total}";
            back.IsEnabled = offset > 0;
            next.IsEnabled = offset + labels.Count < page.Total;
            dialog.IsSecondaryButtonEnabled = undo.Count > 0;
            if (generation != profileReviewGeneration) return draft;
            var result = await ShowProfileDialog(dialog);
            if (generation != profileReviewGeneration) return draft;
            if (requested != offset) continue;
            if (result == ContentDialogResult.None) return draft;
            if (result == ContentDialogResult.Secondary)
            {
                (draft, requested) = undo.Pop();
                note.Text = "已撤销。";
                continue;
            }
            try
            {
                int index = offset + rows.SelectedIndex;
                if (page.Total == 0 || action.SelectedIndex == 1) index = page.Total;
                else if (rows.SelectedIndex < 0) throw new InvalidDataException();
                string op = action.SelectedIndex switch { 2 => "replace", 3 => "delete", 4 => "move", _ => "insert" };
                int target = index;
                if (op == "move")
                {
                    if (!double.IsFinite(to.Value) || to.Value != Math.Truncate(to.Value) || to.Value < 1 || to.Value > page.Total)
                        throw new InvalidDataException();
                    target = (int)to.Value - 1;
                }
                string input = op switch { "delete" => "delete", "move" => FormattableString.Invariant($"{target}"), _ => value.Text };
                var changed = await ChangeRule(page, draft, op, index, input);
                undo.Push((draft, offset));
                draft = changed;
                if (op == "delete") target = Math.Max(0, Math.Min(index, page.Total - 2));
                requested = target / 32 * 32;
                note.Text = "草稿已更新，返回后可预览差异。";
                value.Text = "";
            }
            catch (Exception) { note.Text = "规则、序号或目标策略无效，或内容未变化。草稿未修改。"; }
        }
    }

    private static string FieldTitle(string path) => path.Split('.') switch
    {
        ["mode"] => "路由模式", ["mixed-port"] => "混合端口", ["allow-lan"] => "允许局域网访问",
        ["ipv6"] => "IPv6", ["log-level"] => "日志级别", ["dns", "enable"] => "启用 DNS",
        ["dns", "ipv6"] => "DNS IPv6", ["dns", "enhanced-mode"] => "DNS 解析模式",
        ["node", var n, var key] => $"节点 {int.Parse(n) + 1} · {(key == "port" ? "端口" : "地址")}",
        ["group", var g, "member", var m] => $"策略组 {int.Parse(g) + 1} · 成员 {int.Parse(m) + 1}",
        ["rule", var r] => $"规则 {int.Parse(r) + 1}",
        _ => throw new InvalidDataException()
    };

    private async void EditProfile(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var generation = profileReviewGeneration;
        string source;
        try
        {
            if (await OpenSource() is not string current || generation != profileReviewGeneration) return;
            source = current;
        }
        catch (SourceReplaced replaced) { Notice.Text = replaced.Message; return; }
        catch (Exception ex) when (ex is InvalidDataException or System.Text.DecoderFallbackException)
        { Notice.Text = "请重新导入未变更的 UTF-8 配置，编辑上限为 256 KiB。"; return; }
        var scope = selections;
        bool Current() => generation == profileReviewGeneration && ReferenceEquals(scope, selections) &&
            !hadRuntime && !runtime.Running && !quitting;
        var editor = new TextBox { AcceptsReturn = true, Text = source, IsSpellCheckEnabled = false,
            FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["CodeFont"],
            IsTextPredictionEnabled = false, TextWrapping = TextWrapping.NoWrap, Height = 260 };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(editor, "配置原文草稿");
        var displayed = editor.Text;
        var exact = source;
        var restore = new Button { Content = "恢复编辑前原文", Style = ConsoleStyle("CutButton"), IsEnabled = false };
        const string draftNotice = "仅修改草稿。原文可能含凭据，切到其他窗口会关闭编辑器并放弃草稿。";
        var note = new TextBlock { Style = ConsoleStyle("Caption"), Text = draftNotice };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetLiveSetting(note, Microsoft.UI.Xaml.Automation.Peers.AutomationLiveSetting.Polite);
        var panel = new StackPanel { Spacing = 8, Children = { note, restore } };
        var fields = new List<(string Path, string Kind)>();
        var picker = new ComboBox { Header = "设置项", MaxWidth = 196 };
        var textValue = new TextBox { Header = "新值", IsSpellCheckEnabled = false, IsTextPredictionEnabled = false, MaxLength = 1024 };
        var back = new Button { Content = new SymbolIcon(Symbol.Back), IsEnabled = false };
        var next = new Button { Content = new SymbolIcon(Symbol.Forward), IsEnabled = false };
        ToolTipService.SetToolTip(back, "上一页");
        ToolTipService.SetToolTip(next, "下一页");
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(back, "上一页");
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(next, "下一页");
        var reload = new Button { Content = "读取设置" };
        var page = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        var choice = new ComboBox { Header = "目标值", MinWidth = 110 };
        var port = new NumberBox { Header = "端口", Minimum = 1, Maximum = 65535, Width = 125 };
        void UpdateOptions()
        {
            var kind = picker.SelectedIndex >= 0 && picker.SelectedIndex < fields.Count ? fields[picker.SelectedIndex].Kind : "";
            choice.ItemsSource = kind switch
            {
                "mode" => RoutingModes,
                "level" => LogLevels,
                "dns-mode" => DnsModes,
                _ => SwitchValues
            };
            choice.SelectedIndex = -1;
            port.Value = double.NaN;
            textValue.Text = "";
            textValue.FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources[kind == "member" ? "ContentControlThemeFontFamily" : "CodeFont"];
            port.Visibility = kind == "port" ? Visibility.Visible : Visibility.Collapsed;
            choice.Visibility = kind is "mode" or "level" or "dns-mode" or "bool" ? Visibility.Visible : Visibility.Collapsed;
            textValue.Visibility = kind is "server" or "member" or "rule" ? Visibility.Visible : Visibility.Collapsed;
        }
        picker.SelectionChanged += (_, _) => UpdateOptions();
        UpdateOptions();
        bool clash = Format(profilePath!) == "clash";
        // TextBox normalizes return characters. Preserve the original bytes whenever
        // we install a known draft, including mixed terminators and the last newline.
        string DraftText() => editor.Text == displayed ? exact : editor.Text.ReplaceLineEndings(exact.Contains("\r\n") ? "\r\n" : "\n");
        string? snapshot = null;
        int offset = 0;
        bool loading = false;
        int draftVersion = 0;
        void InvalidateFields()
        {
            draftVersion++;
            if (!clash) return;
            snapshot = null;
            picker.SelectedIndex = -1;
            picker.IsEnabled = back.IsEnabled = next.IsEnabled = false;
            page.Text = "请重新读取设置";
        }
        bool installing = false;
        editor.TextChanging += (_, _) =>
        {
            if (installing) return;
            InvalidateFields();
            restore.IsEnabled = true;
            note.Text = draftNotice;
        };
        void SetDraft(string text)
        {
            InvalidateFields();
            installing = true;
            try { editor.Text = text; }
            finally { installing = false; }
            exact = text;
            displayed = editor.Text;
            restore.IsEnabled = exact != source;
            note.Text = draftNotice;
        }
        restore.Click += (_, _) =>
        {
            try
            {
                if (!Current() || profilePath == null || SyncSlot.Hash(profilePath, EditLimit) != reviewedHash)
                    throw new InvalidDataException();
                SetDraft(source);
                editor.Header = null;
                note.Text = "已恢复编辑前原文。原文件未改变，切到其他窗口会放弃草稿。";
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                note.Text = "来源已变化或无法读取，未恢复。请放弃编辑并重新打开配置。";
            }
        };
        async Task LoadPage(int start)
        {
            if (loading) return;
            loading = true;
            back.IsEnabled = next.IsEnabled = reload.IsEnabled = picker.IsEnabled = false;
            snapshot = null;
            var version = draftVersion;
            var draft = DraftText();
            try
            {
                var result = await WithDraft(draft, (path, _) => Tool("profile", "fields", "--profile", path, "--offset", start.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                if (version != draftVersion || !Current()) return;
                var labels = new List<string>();
                picker.SelectedIndex = -1;
                fields.Clear();
                foreach (var entry in result["fields"]!.AsArray())
                {
                    var key = entry!["path"]!.GetValue<string>();
                    fields.Add((key, entry["kind"]!.GetValue<string>()));
                    labels.Add(FieldTitle(key));
                }
                offset = start;
                snapshot = draft;
                picker.ItemsSource = labels;
                picker.IsEnabled = fields.Count > 0;
                if (fields.Count > 0) picker.SelectedIndex = 0;
                back.IsEnabled = start > 0;
                next.IsEnabled = result["next"] != null;
                page.Text = fields.Count == 0 ? "无可编辑项" : $"{start + 1}–{start + fields.Count} / {result["total"]}";
            }
            catch (Exception) { if (version == draftVersion && Current()) page.Text = "读取失败"; }
            finally { loading = false; reload.IsEnabled = true; }
        }
        if (clash)
        {
            reload.Click += async (_, _) => await LoadPage(0);
            back.Click += async (_, _) => await LoadPage(Math.Max(0, offset - 32));
            next.Click += async (_, _) => await LoadPage(offset + fields.Count);
            var toolbar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            toolbar.Children.Add(reload); toolbar.Children.Add(back); toolbar.Children.Add(next);
            panel.Children.Add(toolbar);
            panel.Children.Add(page);
            var row = new StackPanel { Spacing = 6 };
            row.Children.Add(picker); row.Children.Add(choice); row.Children.Add(port);
            panel.Children.Add(row);
            panel.Children.Add(textValue);
            await LoadPage(0);
        }
        panel.Children.Add(editor);
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "编辑本次配置副本",
            Content = new ScrollViewer { Content = panel }, PrimaryButtonText = "预览差异", SecondaryButtonText = clash ? "写入草稿" : "",
            CloseButtonText = "放弃编辑", DefaultButton = ContentDialogButton.Close };
        bool openRules = false;
        if (clash)
        {
            var rules = new Button { Content = "编辑规则列表…" };
            rules.Click += (_, _) => { if (!loading) { openRules = true; dialog.Hide(); } };
            panel.Children.Insert(0, rules);
        }
        while (Current())
        {
            var result = await ShowProfileDialog(dialog);
            if (!Current()) return;
            if (openRules)
            {
                openRules = false;
                var prior = DraftText();
                try
                {
                    var changed = await EditRules(prior);
                    if (changed == prior) continue;
                    if (prior != DraftText() || !Current()) return;
                    SetDraft(changed);
                    editor.Header = "规则草稿已更新，尚未确认。";
                    await LoadPage(0);
                }
                catch (Exception) { editor.Header = "规则读取失败。仅支持显式单行块列表或 rules: []，可继续编辑原文。"; }
                continue;
            }
            if (result == ContentDialogResult.None) return;
            var draft = DraftText();
            try
            {
                if (result == ContentDialogResult.Secondary)
                {
                    if (loading || snapshot != draft || picker.SelectedIndex < 0)
                    { editor.Header = "请重新读取当前草稿的设置。"; continue; }
                    var field = fields[picker.SelectedIndex];
                    string? value = field.Kind switch {
                        "port" => port.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
                        "server" or "member" or "rule" => textValue.Text,
                        _ => (choice.SelectedItem as Choice)?.Key
                    };
                    if (value == null) { editor.Header = "请选择目标值。"; continue; }
                    var patched = await PatchDraft(draft, field.Path, value);
                    if (!Current()) return;
                    SetDraft(patched);
                    editor.Header = $"已写入草稿：{FieldTitle(field.Path)}";
                    await LoadPage(offset);
                    continue;
                }
                if (draft == source) { editor.Header = "配置未修改。"; continue; }
                if (StrictUtf8.GetByteCount(draft) is < 1 or > EditLimit)
                { editor.Header = "配置不能为空或超过 256 KiB。"; continue; }
                if (await PreviewEdit(source, draft)) return;
                editor.Header = "已取消，草稿仍保留，原配置未改变。";
            }
            catch (SourceReplaced replaced) { editor.Header = replaced.Message; }
            catch (Exception) { editor.Header = result == ContentDialogResult.Secondary
                ? "请检查字段是否存在、值是否有效且有变化。已保留草稿。" : "校验或应用失败，已保留草稿。"; }
        }
    });

    private static void ReleaseCache(string path) => SubscriptionSource.Release(path);

    // Only the working copy belongs to the editor. Subscription history has its own lifetime.
    private void ReplaceSessionCopy(string? next = null)
    {
        var previous = subscriptionCache;
        subscriptionCache = next;
        if (previous != null && !string.Equals(previous, next, StringComparison.OrdinalIgnoreCase)) ReleaseCache(previous);
    }

    private static SubscriptionSource.Allowance ParseUsage(string header)
    {
        ulong? up = null, down = null, total = null, expiry = null;
        foreach (string item in header.Split(';'))
        {
            var pair = item.Split('=', 2, StringSplitOptions.TrimEntries);
            if (pair.Length != 2 || !ulong.TryParse(pair[1], out var value)) continue;
            switch (pair[0].ToLowerInvariant())
            {
                case "upload": up = value; break;
                case "download": down = value; break;
                case "total": total = value; break;
                case "expire": expiry = value; break;
            }
        }
        return new(up, down, total, expiry);
    }

    private void PaintUsage(SubscriptionSource.Allowance? quota)
    {
        Usage.Visibility = Visibility.Collapsed;
        string usage = "用量未提供", expiry = "到期时间未提供";
        if (quota is { Total: ulong total, Upload: ulong up, Download: ulong down } && total > 0)
        {
            decimal used = (decimal)up + down;
            usage = $"已用 {used / 1073741824:N2} / {total / 1073741824d:N2} GiB";
            Usage.Value = Math.Min(100, (double)(used / total * 100)); Usage.Visibility = Visibility.Visible;
        }
        if (quota?.Expire is ulong epoch && epoch is > 0 and <= 253402300799)
        {
            var remaining = DateTimeOffset.FromUnixTimeSeconds((long)epoch) - DateTimeOffset.UtcNow;
            expiry = remaining <= TimeSpan.Zero ? "已到期" : $"剩余 {Math.Ceiling(remaining.TotalDays)} 天";
        }
        SubscriptionInfo.Text = $"{usage} · {expiry}";
    }
}
