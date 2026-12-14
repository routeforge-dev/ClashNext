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

    private async void EditProfile(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        string source;
        try { source = await ReadSource(); }
        catch (Exception ex) when (ex is InvalidDataException or System.Text.DecoderFallbackException)
        { Notice.Text = "请重新导入未变更的 UTF-8 配置，编辑上限为 256 KiB。"; return; }
        var editor = new TextBox { Text = source, AcceptsReturn = true, IsSpellCheckEnabled = false,
            IsTextPredictionEnabled = false, TextWrapping = TextWrapping.NoWrap, Height = 320, MinWidth = 360 };
        var original = editor.Text;
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "编辑本次配置副本",
            Content = editor, PrimaryButtonText = "预览差异", CloseButtonText = "放弃编辑", DefaultButton = ContentDialogButton.Close };
        while (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            if (editor.Text == original) { editor.Header = "配置未修改。"; continue; }
            var draft = editor.Text.ReplaceLineEndings("\n");
            try
            {
                if (StrictUtf8.GetByteCount(draft) is < 1 or > EditLimit)
                { editor.Header = "配置不能为空或超过 256 KiB。"; continue; }
                if (await PreviewEdit(original, draft)) return;
                editor.Header = "已保留原配置。";
            }
            catch (Exception) { editor.Header = "校验或应用失败，已保留草稿。"; }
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
