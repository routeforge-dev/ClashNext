using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private sealed record SyncDestination(bool S3, string[] Options, string Id, string Label);
    private sealed class StorageDenied : Exception { }
    private sealed class PreferenceReviewChanged : IOException { }
    private ulong syncAuthorization;
    // Equal YAML in a different file or subscription does not inherit a slot's undo.
    private SyncSlot.Version? adoptedSync;
    private (string Operation, string Target, string? Profile, string? Hash, string? Account)? retrySync;

    private void BindSyncForm()
    {
        foreach (var field in new[] { SyncTarget, DavUser, SyncRegion, SyncBucket, SyncKey, PreferenceObject })
            field.TextChanging += (_, _) => SyncTargetEdited();
        PathStyle.Checked += (_, _) => SyncTargetEdited();
        PathStyle.Unchecked += (_, _) => SyncTargetEdited();
        // Entering a different ID must never reuse the previous account's secrets.
        // A retry still needs to let the user re-enter the ID after automatic clearing.
        AccessId.PasswordChanging += (_, _) =>
        {
            syncAuthorization++;
            StorageSecret.Password = VaultPassword.Password = "";
        };
        SyncTargetEdited();
    }

    private void ClearSyncSecrets()
    {
        syncAuthorization++;
        AccessId.Password = StorageSecret.Password = VaultPassword.Password = "";
        backupPrompt?.Hide();
    }

    private void SyncTargetEdited()
    {
        ClearSyncSecrets();
        retrySync = null;
        SyncRetry.Visibility = Visibility.Collapsed;
        SyncReport.Text = remotePreferences ? "尚未同步偏好" : "尚未同步";
        try { SyncDestinationLabel.Text = Destination().Label; }
        catch (Exception error) when (error is ArgumentException or UriFormatException)
        { SyncDestinationLabel.Text = remotePreferences ? "请填写独立的偏好文件地址或对象键。" : "请先填写有效的 HTTPS 存储目标。"; }
    }

    private void SyncProviderChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SyncReport == null) return;
        bool s3 = SyncProvider.SelectedIndex == 1;
        S3Fields.Visibility = Show(s3);
        DavUser.Visibility = Show(!s3);
        SyncTarget.Header = s3 ? "S3 端点（使用 AWS 区域地址时留空）" : "HTTPS 文件地址";
        StorageSecret.Header = s3 ? "Secret Access Key" : "WebDAV 密码";
        SyncTarget.Text = DavUser.Text = SyncRegion.Text = SyncBucket.Text = SyncKey.Text = PreferenceObject.Text = "";
        PathStyle.IsChecked = false;
        ShowSyncObject();
        SyncTargetEdited();
    }

    private SyncDestination Destination()
    {
        bool s3 = SyncProvider.SelectedIndex == 1;
        string target = SyncTarget.Text.Trim(), user = DavUser.Text.Trim();
        string region = SyncRegion.Text.Trim(), bucket = SyncBucket.Text.Trim(), key = SyncKey.Text.Trim();
        if (remotePreferences)
        {
            string name = PreferenceObject.Text.Trim();
            if (s3 ? name == key : Uri.TryCreate(name, UriKind.Absolute, out var preferencesUri) &&
                Uri.TryCreate(target, UriKind.Absolute, out var profileUri) && preferencesUri == profileUri)
                throw new ArgumentException();
            if (s3) key = name;
            else target = name;
        }
        if (s3 ? region.Length == 0 || bucket.Length == 0 || key.Length == 0 || key.IndexOfAny(['?', '#', '\\']) >= 0 :
            user.Length == 0 || user.Contains(':') || target.Length == 0) throw new ArgumentException();
        var origin = target.Length > 0 ? target : $"https://s3.{region}.amazonaws.com";
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            origin.IndexOfAny(['@', '?', '#', '\\']) >= 0 || origin.Any(char.IsControl) ||
            (s3 && uri.AbsolutePath != "/")) throw new ArgumentException();
        var args = new List<string>();
        if (s3)
        {
            args.AddRange(["--region", region, "--bucket", bucket, "--key", key]);
            if (target.Length > 0) args.AddRange(["--endpoint", target]);
            if (PathStyle.IsChecked == true) args.Add("--path-style");
        }
        else args.AddRange(["--target", target, "--username", user]);
        var digest = Convert.ToHexString(SHA256.HashData(StrictUtf8.GetBytes(string.Join("\0", args))));
        var host = uri.HostNameType == UriHostNameType.IPv6 ? $"[{uri.IdnHost}]" : uri.IdnHost;
        if (!uri.IsDefaultPort) host += $":{uri.Port}";
        return new(s3, args.ToArray(), digest, $"{(s3 ? "S3" : "WebDAV")} · {host} · 对象 {digest[..12]}");
    }

    private static ProcessStartInfo SyncProcess(string provider, string operation, string path, string password)
    {
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "cn.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var arg in new[] { "sync", provider, operation, "--profile", path }) start.ArgumentList.Add(arg);
        start.Environment.Remove("AWS_ACCESS_KEY_ID");
        start.Environment.Remove("AWS_SECRET_ACCESS_KEY");
        start.Environment.Remove("CN_WEBDAV_PASSWORD");
        start.Environment["CN_SYNC_PASSWORD"] = password;
        return start;
    }

    private static ProcessStartInfo SyncCommand(SyncDestination destination, string operation, string path,
        string id, string secret, string password)
    {
        var start = SyncProcess(destination.S3 ? "s3" : "webdav", operation, path, password);
        AuthorizeStorage(start, destination, id, secret);
        return start;
    }

    private static void AuthorizeStorage(ProcessStartInfo start, SyncDestination destination, string id, string secret)
    {
        foreach (var arg in destination.Options) start.ArgumentList.Add(arg);
        if (destination.S3)
        {
            start.Environment["AWS_ACCESS_KEY_ID"] = id;
            start.Environment["AWS_SECRET_ACCESS_KEY"] = secret;
        }
        else start.Environment["CN_WEBDAV_PASSWORD"] = secret;
    }

    private async Task<bool> ConfirmSync(string summary, string operation)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = operation switch
            {
                "compare" => "远端对照 · 只读", "undo" => "撤销上次采用？",
                "file" => "从加密备份恢复？", "file-undo" => "撤销本次文件恢复？", _ => "采用远端配置？"
            },
            Content = ReviewText(summary),
            PrimaryButtonText = operation switch { "compare" => "", "undo" or "file-undo" => "仅恢复本机", _ => "确认采用" },
            CloseButtonText = operation == "compare" ? "关闭" : "取消", DefaultButton = ContentDialogButton.Close
        };
        if (operation is "file" or "file-undo") return await ShowBackupPrompt(dialog);
        return await ShowProfileDialog(dialog) == ContentDialogResult.Primary;
    }

    private async void ManualSync(object sender, RoutedEventArgs e) =>
        await Action(() => RunSync((string)((Button)sender).Tag, SyncStatus));

    private bool SyncOffline => !quitting && !hadRuntime && !runtime.Running && !guard.Active && (smoke || !GuardClient.Pending);

    private async Task RunSync(string operation, Func<ProcessStartInfo, Task<string>> send,
        Func<string, Task<bool>>? confirm = null)
    {
        if (remotePreferences) { ClearSyncSecrets(); return; }
        var retry = retrySync;
        retrySync = null;
        SyncRetry.Visibility = Visibility.Collapsed;
        string id = AccessId.Password, secret = StorageSecret.Password, password = VaultPassword.Password;
        ClearSyncSecrets();
        var authorization = syncAuthorization;
        if (!SyncOffline) { SyncReport.Text = "请先断开连接并恢复系统代理。"; return; }
        if (DnsDirty || dnsUnreadable) { SyncReport.Text = "请先在设置中处理本机覆写。"; return; }
        var selected = profilePath;
        var reviewed = reviewedHash;
        var scope = selections;
        var session = runtime.SessionId;
        var settings = dns;
        SyncDestination destination;
        try { destination = Destination(); }
        catch (Exception error) when (error is ArgumentException or UriFormatException)
        { SyncReport.Text = "请填写存储目标。仅支持 HTTPS，地址不能含认证信息、查询或片段。"; return; }
        // The persistent slot excludes S3 credentials; a one-shot retry must
        // nevertheless be bound to the account that authorized the first request.
        string? Account() => destination.S3 ? Convert.ToHexString(SHA256.HashData(StrictUtf8.GetBytes(id))) : null;
        if (operation == "retry")
        {
            if (retry is not { } prior || prior.Target != destination.Id || prior.Profile != selected ||
                prior.Hash != reviewed || prior.Account != Account())
            { SyncReport.Text = "目标、账号或配置已变化，请重新选择同步操作。"; return; }
            operation = prior.Operation;
        }
        if (operation != "undo" && (secret.Length == 0 || password.Length == 0 || destination.S3 && id.Length == 0))
        { SyncReport.Text = "请填写本次操作的存储凭据和同步加密口令。"; return; }
        if (selected != null && (Format(selected) != "clash" || reviewed == null || ruleStore != null) ||
            operation == "push" && selected == null)
        { SyncReport.Text = "请选择已审阅、未附加签名规则的 Clash YAML。"; return; }
        var parent = Path.GetDirectoryName(DnsFile)!;
        void RequireSession()
        {
            RequireDnsReviewed();
            if (!SyncOffline || authorization != syncAuthorization || runtime.SessionId != session || !ReferenceEquals(settings, dns) ||
                !ReferenceEquals(selections, scope) || selected != profilePath || reviewed != reviewedHash || ruleStore != null ||
                Destination().Id != destination.Id || selected != null && SyncSlot.Hash(selected) != reviewed)
                throw new InvalidOperationException();
        }
        async Task<string> Transfer(string action, string path)
        {
            try { return await send(SyncCommand(destination, action, path, id, secret, password)); }
            catch (Exception error) when (error is IOException or InvalidDataException or OperationCanceledException or System.ComponentModel.Win32Exception)
            {
                retrySync = (operation, destination.Id, selected, reviewed, Account());
                throw;
            }
        }
        SyncReport.Text = operation == "undo" ? "正在读取本机版本…" : "正在检查加密副本…";
        try
        {
            RequireSession();
            using var slot = new SyncSlot(parent, destination.Id);
            if (operation == "undo" && (slot.Baseline.PreviousHash == null || selected != null &&
                (reviewed != slot.Baseline.Hash || adoptedSync != slot.Baseline)))
            { SyncReport.Text = "没有可撤销的采用记录，或当前配置已变化。请核对目标和本机版本。"; return; }
            slot.Prepare(operation, selected, reviewed);
            var status = operation == "undo" ? "offline" : await Transfer(operation == "compare" ? "pull" : operation, slot.Profile);
            RequireSession();
            slot.RequireCurrent();
            if (status == "conflict")
            { SyncReport.Text = "同步冲突，未覆盖任何版本。重新填写凭据，选择“对照远端”查看差异。"; return; }
            if (operation == "status")
            {
                SyncReport.Text = status switch
                {
                    "unchanged" => "无变更。",
                    "local_changed" => "本机有变更。确认后可手动推送。",
                    "remote_changed" => "远端已变更，请拉取并审阅。",
                    _ => throw new InvalidDataException()
                };
                return;
            }
            var candidate = slot.Candidate(operation);
            void Publish(string hash)
            {
                using var local = selected == null ? null : File.OpenRead(selected);
                RequireSession();
                if (candidate.Hash != hash) throw new InvalidDataException();
                slot.Publish(candidate, operation, selected, reviewed);
            }
            if (operation == "push" && status is "pushed" or "unchanged")
            {
                Publish(reviewed!);
                if (adoptedSync == slot.Baseline) adoptedSync = slot.Published;
                SyncReport.Text = status == "pushed" ? "已加密推送当前 YAML。" : "当前配置与远端一致。";
                return;
            }
            if (operation == "undo" ? status != "offline" : status != "pulled") throw new InvalidDataException();
            var review = CachePath("yaml");
            try
            {
                File.Copy(slot.Profile, review);
                var previous = reviewed ?? slot.Baseline.Hash;
                string from = previous == null ? "本机尚无副本" : $"本机 {previous[..12]}";
                string to = operation == "undo" ? "上一本机版本" : "远端";
                string effect = operation switch
                {
                    "compare" => "只读对照，不采用、不推送。",
                    "undo" => "仅恢复本机，待重连生效。下次同步视为本机编辑。远端不变。",
                    _ => "仅切换本机副本，不修改原文件，待重连生效。"
                };
                bool adopted = await Preview(review, owned: true, compareWith: selected ?? (slot.Baseline.Hash != null ? slot.Baseline.Profile : null),
                    publishSync: Publish, candidateLabel: to, confirm: async summary =>
                    {
                        RequireSession();
                        slot.RequireCurrent();
                        if (SyncSlot.Hash(review) != candidate.Hash) throw new InvalidDataException();
                        string text = $"{destination.Label}\n{from} → {to} {candidate.Hash![..12]}\n{summary}\n{effect}";
                        bool accepted = await (confirm != null ? confirm(text) : ConfirmSync(text, operation));
                        if (!accepted || operation == "compare") return false;
                        RequireSession();
                        slot.RequireCurrent();
                        if (operation == "pull")
                        {
                            // A remote write while the dialog was open invalidates consent, even
                            // when only the strong ETag changed. Never re-use a stale confirmation.
                            using var latest = new SyncSlot(parent, destination.Id);
                            if (await Transfer("pull", latest.Profile) != "pulled" ||
                                latest.Candidate("pull") != (candidate with { Directory = Path.GetDirectoryName(latest.Profile)! }))
                                throw new InvalidOperationException();
                        }
                        return true;
                    });
                if (adopted) adoptedSync = slot.Published;
                SyncReport.Text = operation == "compare" ? "已对照远端，未更改本机或远端。" :
                    !adopted ? "已取消，本机配置和同步记录未改变。" :
                    operation == "undo" ? "已离线撤销。远端未改变，下次同步将显示本机变更。" : "已采用审阅版本，尚未连接。";
            }
            finally { if (profilePath != review) ReleaseCache(review); }
        }
        catch (StorageDenied)
        {
            // The one-shot credentials were already cleared on dispatch. Never
            // offer the previous push or confirmation as a network retry.
            SyncReport.Text = "存储服务拒绝访问。请核对账号和权限，重新填写凭据。若刚才推送，请先检查状态。";
        }
        catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException
            or ArgumentException or OperationCanceledException or System.ComponentModel.Win32Exception or System.Text.Json.JsonException)
        {
            if (retrySync != null)
            {
                SyncRetry.Visibility = Visibility.Visible;
                SyncRetry.Content = operation switch { "push" => "重试推送", "status" => "重试检查", "compare" => "重试对照", _ => "重试拉取" };
                SyncReport.Text = "同步未确认。请检查网络、权限及配置，重新填写凭据后重试。推送结果不明时请先检查状态。";
            }
            else SyncReport.Text = "未能确认版本。请核对本机文件、同步记录和远端版本后重新审阅。";
        }
    }

    private static async Task<string> SyncStatus(ProcessStartInfo start) =>
        (string?)(await SyncResponse(start))["status"] ?? throw new InvalidDataException();

    private static async Task<JsonObject> SyncResponse(ProcessStartInfo start)
    {
        using var child = Process.Start(start) ?? throw new IOException();
        start.Environment.Remove("CN_SYNC_PASSWORD");
        start.Environment.Remove("CN_WEBDAV_PASSWORD");
        start.Environment.Remove("AWS_ACCESS_KEY_ID");
        start.Environment.Remove("AWS_SECRET_ACCESS_KEY");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            var stdout = child.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = child.StandardError.ReadToEndAsync(timeout.Token);
            await child.WaitForExitAsync(timeout.Token);
            string output = await stdout, error = await stderr;
            if (child.ExitCode != 0)
            {
                if (error.TrimEnd() == "cn: unauthorized sync request") throw new StorageDenied();
                if (error.TrimEnd() is "cn: preference review changed; preview again" or
                    "cn: preference object changed; review again" or "cn: backup directory changed; select it again")
                    throw new PreferenceReviewChanged();
                if (error.Contains("sync conflict:") || error.Contains("vault revision conflict"))
                    return new JsonObject { ["status"] = "conflict" };
                throw new InvalidDataException();
            }
            return JsonNode.Parse(output)?.AsObject() ?? throw new InvalidDataException();
        }
        finally
        {
            if (!child.HasExited) { child.Kill(true); await child.WaitForExitAsync(); }
        }
    }
}
