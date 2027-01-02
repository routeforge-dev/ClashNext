using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Copy = ClashNext.Instrument.SubscriptionSource.Copy;
using Result = ClashNext.Instrument.SubscriptionSource.Result;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private readonly List<SubscriptionSource> subscriptions = [];
    private SubscriptionSource? adoptedSubscription, fetching;
    private CancellationTokenSource? download;
    private bool foreground, automaticFetch, paintingSources;
    private int sourceGeneration;
    private string SubscriptionRoot => Path.Combine(Path.GetDirectoryName(DnsFile)!, "Subscriptions");
    private SubscriptionSource? SelectedSource
    {
        get
        {
            int index = SubscriptionList.SelectedIndex;
            return index >= 0 && index < subscriptions.Count ? subscriptions[index] : null;
        }
    }
    private static readonly HttpClient subscriptionClient = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
    private const string StorageFailure = "未能保存订阅记录，请检查本机权限或重新打开客户端。";
    private static bool StorageError(Exception e) => e is IOException or InvalidDataException or UnauthorizedAccessException
        or CryptographicException or System.Text.Json.JsonException;

    private void LoadSubscriptions()
    {
        if (!Directory.Exists(SubscriptionRoot)) return;
        if ((File.GetAttributes(SubscriptionRoot) & FileAttributes.ReparsePoint) != 0) throw new IOException();
        foreach (var folder in Directory.EnumerateDirectories(SubscriptionRoot))
        {
            if (!Guid.TryParseExact(Path.GetFileName(folder), "N", out var id)) continue;
            if (!File.Exists(Path.Combine(folder, "source.dpapi"))) { SubscriptionSource.CollectRemoved(folder); continue; }
            try { subscriptions.Add(SubscriptionSource.Load(folder, id)); }
            catch (Exception error) when (StorageError(error)) { SubscriptionNotice.Text = "部分订阅无法解密或读取，未覆盖本机记录。"; }
        }
        subscriptions.Sort((a, b) => a.Current.Number.CompareTo(b.Current.Number));
        PaintSubscriptions(subscriptions.FirstOrDefault());
    }

    private void AddSourceClick(object sender, RoutedEventArgs e)
    {
        var address = SourceUrl.Password.Trim();
        SourceUrl.Password = "";
        Uri url;
        try { url = SubscriptionSource.Parse(address); }
        catch (InvalidDataException) { SubscriptionNotice.Text = "请输入有效的 HTTPS 地址，不含用户名、密码或片段，最多 8192 字节。"; return; }
        var existing = subscriptions.FirstOrDefault(item => item.Url.AbsoluteUri == url.AbsoluteUri);
        if (existing != null)
        {
            SubscriptionNotice.Text = "此地址已添加，已选中原订阅。";
            PaintSubscriptions(existing);
            return;
        }
        if (SubscriptionFormat.SelectedItem is not ComboBoxItem { Tag: string ext }) return;
        try
        {
            if ((Directory.CreateDirectory(SubscriptionRoot).Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
            int number = subscriptions.Count == 0 ? 1 : subscriptions[^1].Current.Number + 1;
            var source = SubscriptionSource.Create(SubscriptionRoot, CacheDirectory, new(number, address, ext));
            subscriptions.Add(source);
            SubscriptionNotice.Text = "已添加。刷新后请审阅候选。";
            PaintSubscriptions(source);
            SubscriptionList.ScrollIntoView(SubscriptionList.SelectedItem);
        }
        catch (Exception error) when (StorageError(error)) { SubscriptionNotice.Text = StorageFailure; }
    }

    private void SubscriptionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (paintingSources) return;
        sourceGeneration++;
        SubscriptionNotice.Text = "";
        PaintSubscriptionDetails();
    }

    private string Health(SubscriptionSource source) => source == fetching ? "正在刷新…" : source.Current.Health switch
    {
        Result.Valid => source.Current.Candidate != null ? "校验通过，待审阅" : "已检查，无待审阅更新",
        Result.Network => "获取失败，请检查网络或地址后重试",
        Result.Invalid => "校验失败，请检查格式或内容后重试",
        Result.Interrupted => "刷新中断，可重试",
        _ => "尚未刷新"
    };

    private void PaintSubscriptions(SubscriptionSource? selected)
    {
        if (selected != SelectedSource) sourceGeneration++;
        paintingSources = true;
        try
        {
            SubscriptionList.ItemsSource = subscriptions.Select(s => $"{s.Current}  │  {Health(s)}" +
                (s.Current.StartFailed ? " · 应用失败" : "") + (s.Current.Automatic ? " · 自动" : "")).ToArray();
            SubscriptionList.SelectedIndex = selected == null ? -1 : subscriptions.IndexOf(selected);
        }
        finally { paintingSources = false; }
        PaintSubscriptionDetails();
    }

    private void PaintSubscriptionDetails()
    {
        PaintSubscriptionControls();
        var source = SelectedSource;
        SubscriptionDetails.Visibility = source == null ? Visibility.Collapsed : Visibility.Visible;
        if (source == null) return;
        var state = source.Current;
        AutomaticSource.IsChecked = state.Automatic;
        Fetch.Content = state.Health is Result.Invalid or Result.Network or Result.Interrupted ? "重试刷新" : "刷新订阅";
        string Time(DateTimeOffset? time) => time?.ToLocalTime().ToString("MM-dd HH:mm") ?? "—";
        SubscriptionHealth.Text = $"{state} · {Health(source)}\n上次检查 {Time(state.Attempt)}  /  上次成功 {Time(state.Success)}" +
            (source.SessionOnly ? "\nWindows 安全存储不可用：此订阅仅本次前台有效，离开窗口即移除。" : "") +
            (source.Warning == null ? "" : "\n" + source.Warning);
        static string Version(Copy? version) => version?.Hash[..12] ?? "—";
        SubscriptionVersions.Text = $"待审阅 {Version(state.Candidate)}\n已确认 {Version(state.Confirmed)}\n上次可用 {Version(state.Applied)}" +
            (state.StartFailed ? "\n应用失败。可恢复上次可用版本，或在策略页检查并清除失效的手选节点。" : "");
        PaintUsage(state.Usage);
    }

    private void PaintSubscriptionControls()
    {
        var source = SelectedSource;
        AddSource.IsEnabled = !busy && !quitting;
        AutomaticSource.IsEnabled = RemoveSource.IsEnabled = source != null && !busy && !quitting;
        Fetch.IsEnabled = RemoveSource.IsEnabled && fetching == null;
        SubscriptionGate.Text = hadRuntime || runtime.Running ? "请先断开再切换配置。" :
            DnsDirty || dnsUnreadable ? "请先在设置中处理本机覆写。" : "";
        SubscriptionGate.Visibility = SubscriptionGate.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        bool review = source != null && source != fetching && !busy && !quitting && !hadRuntime && !runtime.Running && !DnsDirty && !dnsUnreadable;
        ReviewCandidate.IsEnabled = review && source?.Current.Candidate != null;
        ReviewConfirmed.IsEnabled = review && source?.Current.Confirmed != null;
        ReviewApplied.IsEnabled = review && source?.Current.Applied != null;
    }

    private void AutomaticSourceClick(object sender, RoutedEventArgs e)
    {
        if (SelectedSource is not { } source) return;
        bool enabled = AutomaticSource.IsChecked == true;
        try
        {
            source.Save(source.Current with { Automatic = enabled });
            if (!enabled && source == fetching && automaticFetch) download?.Cancel();
        }
        catch (Exception error) when (StorageError(error)) { source.Warning = StorageFailure; }
        PaintSubscriptions(source);
    }

    private async void RemoveSourceClick(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (SelectedSource is not { } source) return;
        var state = source.Current;
        var generation = sourceGeneration;
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = $"移除{state}？", Content = "将删除地址和该订阅的候选、已确认及上次可用副本。当前选用的会话副本和连接不受影响。",
            PrimaryButtonText = "移除订阅", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;
        if (generation != sourceGeneration || source != SelectedSource || state != source.Current)
        { SubscriptionNotice.Text = "订阅已变化，请重新确认。"; return; }
        try { RemoveSubscription(source); }
        catch (Exception error) when (StorageError(error)) { SubscriptionNotice.Text = "移除未确认，请重新打开客户端核对。"; }
    });

    private void RemoveSubscription(SubscriptionSource source)
    {
        var selected = SelectedSource;
        source.Remove();
        subscriptions.Remove(source);
        if (source == adoptedSubscription) adoptedSubscription = null;
        if (source == fetching) download?.Cancel();
        sourceGeneration++;
        SubscriptionNotice.Text = "已移除订阅。";
        PaintSubscriptions(selected == source ? subscriptions.FirstOrDefault() : selected);
    }

    private void SetForeground(bool active)
    {
        foreground = active;
        if (active || quitting) return;
        if (!pickingDocument) CloseDocumentReview();
        CloseProfileReview();
        HideMeasurementSecrets(clearInputs: false);
        ClearSyncSecrets();
        ResetCertificateReview();
        SourceUrl.Password = "";
        if (automaticFetch) download?.Cancel();
        for (int i = subscriptions.Count - 1; i >= 0; --i)
            if (subscriptions[i].SessionOnly) RemoveSubscription(subscriptions[i]);
    }

    private void CloseSubscriptions()
    {
        ForgetBackup();
        download?.Cancel();
        foreach (var source in subscriptions) if (source.SessionOnly) source.Remove();
        subscriptions.Clear();
        adoptedSubscription = null;
        ReplaceSessionCopy();
    }

    private async void FetchSubscription(object sender, RoutedEventArgs e)
    {
        if (!busy && SelectedSource is { } source) await RefreshSubscription(source, DateTimeOffset.UtcNow);
    }

    private Task CheckDueSubscriptions(DateTimeOffset now, Func<CancellationToken, Task<HttpResponseMessage>>? get = null)
    {
        if (!foreground || busy || quitting || fetching != null) return Task.CompletedTask;
        foreach (var source in subscriptions)
        {
            var state = source.Current;
            if (state.Automatic && source.Warning == null && state.Candidate == null &&
                (state.Attempt == null || now - state.Attempt.Value >= TimeSpan.FromHours(1)))
                return RefreshSubscription(source, now, get, automatic: true);
        }
        return Task.CompletedTask;
    }

    // This does not own the runtime action gate. A slow HTTPS server must not block Disconnect.
    private async Task RefreshSubscription(SubscriptionSource source, DateTimeOffset now,
        Func<CancellationToken, Task<HttpResponseMessage>>? get = null, bool automatic = false)
    {
        if (quitting || fetching != null || !subscriptions.Contains(source)) return;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        download = deadline;
        fetching = source;
        automaticFetch = automatic;
        string? staged = null;
        var failure = Result.Network;
        try
        {
            source.Save(source.Current with { Attempt = now, Health = Result.Interrupted });
            PaintSubscriptions(SelectedSource);
            var token = deadline.Token;
            using var response = await (get != null ? get(token) :
                subscriptionClient.GetAsync(source.Url, HttpCompletionOption.ResponseHeadersRead, token));
            token.ThrowIfCancellationRequested();
            if (response.StatusCode != System.Net.HttpStatusCode.OK) throw new HttpRequestException();
            if (response.Content.Headers.ContentLength is 0 or > 8388608) throw new InvalidDataException();
            var path = CachePath(source.Current.Extension);
            await using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                staged = path;
                await using var input = await response.Content.ReadAsStreamAsync(token);
                var chunk = new byte[8192];
                int n;
                while ((n = await input.ReadAsync(chunk, token)) > 0)
                {
                    if (file.Length + n > 8388608) throw new InvalidDataException();
                    await file.WriteAsync(chunk.AsMemory(0, n), token);
                }
                if (file.Length == 0) throw new InvalidDataException();
            }
            failure = Result.Invalid;
            string hash;
            using (var stable = File.OpenRead(path))
            {
                var check = await Tool("profile", "inspect", "--profile", path, "--format", Format(path));
                if ((string?)check["status"] != "ok") throw new InvalidDataException();
                hash = Convert.ToHexString(await SHA256.HashDataAsync(stable, token));
            }
            token.ThrowIfCancellationRequested();
            if (quitting || !subscriptions.Contains(source) || (automatic && (!foreground || !source.Current.Automatic))) return;
            var quota = ParseUsage(response.Headers.TryGetValues("Subscription-Userinfo", out var values) ? string.Join(";", values) : "");
            bool unchanged = false;
            if (source.Current.Confirmed is { } existing && existing.Hash == hash)
            {
                try { using var valid = await source.OpenVerified(existing); unchanged = true; }
                catch (Exception e) when (e is FileNotFoundException or InvalidDataException) { /* Offer a fresh, reviewable copy. */ }
                token.ThrowIfCancellationRequested();
            }
            var state = source.Current;
            Copy? candidate = null;
            if (!unchanged)
            {
                candidate = new(Guid.NewGuid(), hash);
                source.RequireCurrent();
                var destination = source.FileFor(candidate);
                File.Move(path, destination);
                staged = destination;
            }
            source.Save(state with { Success = now, Health = Result.Valid, Candidate = candidate, Usage = quota });
            if (candidate != null) staged = null;
        }
        catch (Exception error) when (StorageError(error) || error is HttpRequestException or OperationCanceledException
            or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            if (quitting || !subscriptions.Contains(source)) return;
            if (error is InvalidDataException) failure = Result.Invalid;
            try { source.Save(source.Current with { Health = deadline.IsCancellationRequested ? Result.Interrupted : failure }); }
            catch (Exception write) when (StorageError(write)) { source.Warning = StorageFailure; }
        }
        finally
        {
            if (staged != null) ReleaseCache(staged);
            download = null;
            automaticFetch = false;
            fetching = null;
            if (!quitting) PaintSubscriptions(SelectedSource);
        }
    }

    private sealed record SubscriptionReview(SubscriptionSource Source, SubscriptionSource.State State, Copy Version,
        int Generation, ClashNext.Windows.Runtime.SelectionScope? Baseline);

    private async void ReviewSourceClick(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (sender is Button { Tag: string role }) await ReviewSubscription(role, ConfirmProfile);
    });

    private async Task<bool> ReviewSubscription(string role, Func<string, Task<bool>> confirm)
    {
        if (SelectedSource is not { } source || source == fetching || hadRuntime || runtime.Running || quitting) return false;
        var state = source.Current;
        var version = role switch { "candidate" => state.Candidate, "confirmed" => state.Confirmed, "applied" => state.Applied, _ => null };
        if (version == null) return false;
        var review = new SubscriptionReview(source, state, version, sourceGeneration, selections);
        string label = role switch { "candidate" => "候选", "confirmed" => "已确认", _ => "上次可用" };
        string? sessionPath = null;
        try
        {
            // Keep a separate session copy: removing the subscription must not destroy the running profile.
            using var stable = await source.OpenVerified(version);
            var path = CachePath(state.Extension);
            File.Copy(stable.Name, path);
            sessionPath = path;
            bool accepted = await Preview(path, owned: true, subscription: review, confirm: summary =>
                confirm($"{state} · {label} {version.Hash[..12]}\n{summary}\n仅切换配置，不会自动连接。"));
            SubscriptionNotice.Text = accepted ? $"已选用{state}，请在首页连接。" : "已取消，当前配置未切换。";
            return accepted;
        }
        catch (Exception error) when (StorageError(error) || error is InvalidOperationException or OperationCanceledException)
        {
            SubscriptionNotice.Text = "未能确认版本。请核对来源、本机覆写或重新刷新。";
            return false;
        }
        finally
        {
            if (sessionPath != null && profilePath != sessionPath) ReleaseCache(sessionPath);
            PaintSubscriptions(SelectedSource);
        }
    }

    // Called under PickProfile's read share, immediately before publishing the selected profile.
    private void AcceptSubscription(SubscriptionReview review, string hash)
    {
        RequireDnsReviewed();
        var source = review.Source;
        if (source != SelectedSource || source == fetching || review.Generation != sourceGeneration ||
            !ReferenceEquals(review.State, source.Current) || !ReferenceEquals(review.Baseline, selections) ||
            review.Version.Hash != hash) throw new InvalidDataException();
        var state = source.Current;
        source.Save(state with { Confirmed = review.Version, Candidate = state.Candidate == review.Version ? null : state.Candidate,
            StartFailed = state.Confirmed == review.Version && state.StartFailed });
    }

    private async Task RecordSubscriptionStart(bool verified)
    {
        if (adoptedSubscription is not { } source || source.Current.Confirmed is not { } confirmed || confirmed.Hash != reviewedHash) return;
        if (verified && source.Current.Applied == confirmed && !source.Current.StartFailed) return;
        try
        {
            using var checkpoint = verified ? await source.OpenVerified(confirmed) : null;
            if (adoptedSubscription != source || source.Current.Confirmed != confirmed) return;
            var state = source.Current;
            source.Save(state with { Applied = verified ? confirmed : state.Applied, StartFailed = !verified });
        }
        catch (Exception error) when (StorageError(error)) { source.Warning = "无法记录本次启动结果，上次可用版本未更新。"; }
        PaintSubscriptions(SelectedSource);
    }
}
