using System;
using System.Collections.Generic;
using System.IO;
using ClashNext.Windows;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private string? subscriptionCache;
    private static string CacheDirectory => Path.Combine(GuardClient.StateDirectory, "ProfileCache");
    private static string CachePath(string ext)
    {
        Directory.CreateDirectory(CacheDirectory);
        return Path.Combine(CacheDirectory, Guid.NewGuid().ToString("N") + "." + ext);
    }
    private static void RecoverCache()
    {
        if (!Directory.Exists(CacheDirectory)) return;
        foreach (var file in Directory.EnumerateFiles(CacheDirectory))
            if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(file), "N", out _)) File.Delete(file);
    }
    private const int EditLimit = 256 * 1024;
    private static readonly System.Text.UTF8Encoding StrictUtf8 = new(false, true);

    private async Task<string> ReadSource()
    {
        if (profilePath == null || hadRuntime || runtime.Running || quitting) throw new InvalidOperationException();
        using var file = File.OpenRead(profilePath);
        if (file.Length is < 1 or > EditLimit) throw new InvalidDataException();
        var bytes = new byte[(int)file.Length];
        await file.ReadExactlyAsync(bytes);
        if (Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)) != reviewedHash)
            throw new InvalidDataException();
        return StrictUtf8.GetString(bytes);
    }

    private async Task<bool> PreviewEdit(string original, string draft, Func<string, Task<bool>>? confirm = null)
    {
        if (profilePath == null || hadRuntime || runtime.Running || quitting) throw new InvalidOperationException();
        if (draft == original || StrictUtf8.GetByteCount(draft) is < 1 or > EditLimit) throw new InvalidDataException();
        var staged = CachePath(Path.GetExtension(profilePath).TrimStart('.'));
        bool created = false;
        try
        {
            await using (var file = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                await file.WriteAsync(StrictUtf8.GetBytes(draft));
            }
            return await Preview(staged, owned: true, confirm: confirm, editing: true);
        }
        finally { if (created && profilePath != staged) ReleaseCache(staged); }
    }

    private async Task<string> PatchDraft(string draft, string field, string value)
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
            var patch = await Tool("profile", "patch", "--profile", path, "--field", field, "--value", value);
            int start = patch["start"]!.GetValue<int>(), end = patch["end"]!.GetValue<int>();
            if (start < 0 || end <= start || end > bytes.Length || (string?)patch["replacement"] != value ||
                hadRuntime || runtime.Running || quitting) throw new InvalidDataException();
            return StrictUtf8.GetString(bytes, 0, start) + value + StrictUtf8.GetString(bytes, end, bytes.Length - end);
        }
        finally { if (created) ReleaseCache(path); }
    }

    private async void EditProfile(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        string source;
        try { source = await ReadSource(); }
        catch (Exception ex) when (ex is InvalidDataException or System.Text.DecoderFallbackException)
        { Notice.Text = "请重新导入未变更的 UTF-8 配置，编辑上限为 256 KiB。"; return; }
        var editor = new TextBox { Text = source, AcceptsReturn = true, IsSpellCheckEnabled = false,
            IsTextPredictionEnabled = false, TextWrapping = TextWrapping.NoWrap, Height = 320, MinWidth = 360 };
        var displayed = editor.Text;
        var exact = source;
        var panel = new StackPanel { Spacing = 8 };
        var fields = new[] { "mode", "mixed-port", "allow-lan", "ipv6", "log-level" };
        var picker = new ComboBox { Header = "设置项", ItemsSource = new[] { "路由模式", "混合端口", "允许局域网访问", "IPv6", "日志级别" }, SelectedIndex = 0 };
        var choice = new ComboBox { Header = "目标值", MinWidth = 110 };
        var port = new NumberBox { Header = "端口", Minimum = 1, Maximum = 65535, Width = 125 };
        void UpdateOptions()
        {
            choice.ItemsSource = picker.SelectedIndex switch
            {
                0 => new[] { "rule", "global", "direct" },
                4 => new[] { "info", "warning", "error", "debug", "silent" },
                _ => new[] { "false", "true" }
            };
            choice.SelectedIndex = -1;
            port.Visibility = picker.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            choice.Visibility = picker.SelectedIndex == 1 ? Visibility.Collapsed : Visibility.Visible;
        }
        picker.SelectionChanged += (_, _) => UpdateOptions();
        UpdateOptions();
        bool clash = Format(profilePath!) == "clash";
        if (clash)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
            row.Children.Add(picker); row.Children.Add(choice); row.Children.Add(port);
            panel.Children.Add(row);
        }
        panel.Children.Add(editor);
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "编辑本次配置副本",
            Content = new ScrollViewer { Content = panel }, PrimaryButtonText = "预览差异", SecondaryButtonText = clash ? "写入草稿" : "",
            CloseButtonText = "放弃编辑", DefaultButton = ContentDialogButton.Close };
        while (true)
        {
            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.None) return;
            var draft = editor.Text == displayed ? exact : editor.Text.ReplaceLineEndings("\n");
            try
            {
                if (result == ContentDialogResult.Secondary)
                {
                    string? value = picker.SelectedIndex == 1 ? port.Value.ToString(System.Globalization.CultureInfo.InvariantCulture) : choice.SelectedItem as string;
                    if (value == null) { editor.Header = "请选择目标值。"; continue; }
                    exact = await PatchDraft(draft, fields[picker.SelectedIndex], value);
                    editor.Text = exact;
                    displayed = editor.Text;
                    editor.Header = $"已写入草稿：{picker.SelectedItem} → {value}";
                    continue;
                }
                if (draft == source) { editor.Header = "配置未修改。"; continue; }
                if (StrictUtf8.GetByteCount(draft) is < 1 or > EditLimit)
                { editor.Header = "配置不能为空或超过 256 KiB。"; continue; }
                if (await PreviewEdit(source, draft)) return;
                editor.Header = "已保留原配置。";
            }
            catch (Exception) { editor.Header = result == ContentDialogResult.Secondary
                ? "请检查字段是否存在、值是否有效且有变化。已保留草稿。" : "校验或应用失败，已保留草稿。"; }
        }
    });
    private static readonly HttpClient subscriptionClient = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });

    private async void FetchSubscription(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (!Uri.TryCreate(SourceUrl.Password.Trim(), UriKind.Absolute, out var url) || url.Scheme != "https")
        { Notice.Text = "请输入 HTTPS 订阅地址。"; return; }
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var response = await subscriptionClient.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        response.EnsureSuccessStatusCode();
        string ext = ((ComboBoxItem)SubscriptionFormat.SelectedItem).Tag.ToString()!;
        string staged = CachePath(ext);
        try
        {
            await using (var file = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            await using (var input = await response.Content.ReadAsStreamAsync(deadline.Token))
            {
                var chunk = new byte[8192]; int n;
                while ((n = await input.ReadAsync(chunk, deadline.Token)) > 0)
                {
                    if (file.Length + n > 8388608) throw new InvalidDataException();
                    await file.WriteAsync(chunk.AsMemory(0, n), deadline.Token);
                }
            }
            if (!await Preview(staged, owned: true)) return;
            PaintUsage(response.Headers.TryGetValues("Subscription-Userinfo", out var values) ? string.Join(";", values) : "");
        }
        finally { if (profilePath != staged) File.Delete(staged); }
    });

    private static void ReleaseCache(string path)
    {
        // RecoverCache retries locked files on the next launch.
        try { File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private void ClearSubscription(string? next = null)
    {
        var previous = subscriptionCache;
        subscriptionCache = next;
        if (previous != null && !string.Equals(previous, next, StringComparison.OrdinalIgnoreCase)) ReleaseCache(previous);
        Usage.Visibility = Visibility.Collapsed; SubscriptionInfo.Text = "暂无订阅用量信息";
    }

    private void PaintUsage(string header)
    {
        var fields = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);
        foreach (string item in header.Split(';'))
        {
            var pair = item.Split('=', 2, StringSplitOptions.TrimEntries);
            if (pair.Length == 2 && ulong.TryParse(pair[1], out var value)) fields[pair[0]] = value;
        }
        string usage = "用量未提供", expiry = "到期时间未提供";
        if (fields.TryGetValue("total", out var total) && total > 0 && fields.TryGetValue("upload", out var up) && fields.TryGetValue("download", out var down))
        {
            decimal used = (decimal)up + down;
            usage = $"已用 {used / 1073741824:N2} / {total / 1073741824d:N2} GiB";
            Usage.Value = Math.Min(100, (double)(used / total * 100)); Usage.Visibility = Visibility.Visible;
        }
        if (fields.TryGetValue("expire", out var epoch) && epoch is > 0 and <= 253402300799)
        {
            var remaining = DateTimeOffset.FromUnixTimeSeconds((long)epoch) - DateTimeOffset.UtcNow;
            expiry = remaining <= TimeSpan.Zero ? "已到期" : $"剩余 {Math.Ceiling(remaining.TotalDays)} 天";
        }
        SubscriptionInfo.Text = $"{usage} · {expiry}";
    }
}
