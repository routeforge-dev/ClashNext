using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.Win32.SafeHandles;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private sealed record PreferenceChange(string Key, string? Before, string After);
    private sealed record PreferenceHistory(SettingsFolderId Folder, string Revision, PreferenceChange[] Changes);

    // FILE_ID_INFO: the volume serial number followed by a 128-bit file ID.
    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct SettingsFolderId(ulong Volume, ulong Low, ulong High);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle OpenSettingsFolder(string directory, uint access, FileShare share,
        IntPtr security, FileMode mode, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true, SetLastError = true)]
    private static extern bool ReadSettingsFolder(SafeFileHandle handle, int kind, out SettingsFolderId info, uint size);

    // Keep the original directory from being renamed during the actual save,
    // not while the user is deciding. A copied file has the same content hash.
    private SafeFileHandle HoldSettingsFolder(out SettingsFolderId id)
    {
        const uint readAttributes = 0x80, backupSemantics = 0x02000000;
        const int fileIdInfo = 18;
        var handle = OpenSettingsFolder(Path.GetDirectoryName(DnsFile)!, readAttributes, FileShare.ReadWrite,
            IntPtr.Zero, FileMode.Open, backupSemantics, IntPtr.Zero);
        if (!handle.IsInvalid && ReadSettingsFolder(handle, fileIdInfo, out id, (uint)Marshal.SizeOf<SettingsFolderId>()))
            return handle;
        handle.Dispose();
        throw new InvalidDataException();
    }
    private PreferenceHistory? previousPreferences;
    private bool remotePreferences;

    private void ShowSyncObject()
    {
        bool s3 = SyncProvider.SelectedIndex == 1;
        SyncTarget.Visibility = Show(!remotePreferences || s3);
        SyncKey.Visibility = Show(!remotePreferences);
        PreferenceObject.Visibility = Show(remotePreferences);
        PreferenceObject.Header = s3 ? "偏好对象键" : "偏好文件 HTTPS 地址";
    }

    private void SetPreferenceStorage(bool remote)
    {
        remotePreferences = remote;
        PreferenceStorageToggle.Content = remote ? "返回配置同步" : "通过 WebDAV / S3 同步偏好…";
        SyncHeading.Text = remote ? "// PREFERENCE SYNC" : "// PROFILE SYNC";
        SyncTitle.Text = remote ? "同步所选偏好" : "手动同步";
        ProfileSyncHint.Visibility = ProfileActions.Visibility = Show(!remote);
        PreferenceSyncHint.Visibility = PreferenceActions.Visibility = Show(remote);
        ShowSyncObject();
        SyncTargetEdited();
    }

    private void PreferenceStorageClick(object sender, RoutedEventArgs e)
    {
        SetPreferenceStorage(!remotePreferences);
        PaintPreferenceChoices();
        ScrollTo(PreferenceStorageToggle);
    }

    private static string PreferenceLabel(string key) => key switch
    {
        "mode" => "路由模式", "ipv6" => "节点 IPv6", "dns.ipv6" => "DNS AAAA",
        "dns.enhanced-mode" => "DNS 解析模式", "dns.x-clashnext-exclude-simple-hostnames" => "单标签排除",
        _ => throw new InvalidDataException()
    };

    private static string PreferenceValue(string? value) => value switch
    {
        null => "跟随订阅", "true" => "开启", "false" => "关闭", "fake-ip" => "Fake-IP", "redir-host" => "Redir-Host",
        "rule" or "global" or "direct" => ModeLabel(value), _ => throw new InvalidDataException()
    };

    private string[] SelectedPreferences() => PreferenceChoices.Children.OfType<CheckBox>()
        .Where(box => box.IsChecked == true).Select(box => (string)box.Tag).ToArray();

    private void PaintPreferenceChoices()
    {
        bool enabled = SyncFields.IsEnabled && profilePath != null && ruleStore == null && reviewedHash != null;
        PreferenceToggle.IsEnabled = PreferenceStorageToggle.IsEnabled = enabled;
        PreferenceStorageToggle.Visibility = PreferenceFields.Visibility;
        if (PreferenceFields.Visibility != Visibility.Visible) return;
        bool selected = false, complete = true;
        foreach (var box in PreferenceChoices.Children.OfType<CheckBox>())
        {
            string key = (string)box.Tag;
            var value = dns.Read(key);
            box.Content = $"{PreferenceLabel(key)}  /  {(dnsUnreadable ? "未读取" : PreferenceValue(value))}";
            box.IsEnabled = enabled;
            if (box.IsChecked != true) continue;
            selected = true;
            complete &= value != null;
        }
        PreferenceImport.IsEnabled = PreferencePull.IsEnabled = enabled && selected;
        PreferenceExport.IsEnabled = PreferencePush.IsEnabled = enabled && selected && complete;
        if (remotePreferences)
            PreferenceSelection.Text = selected ? "所选项目：" + string.Join("、", SelectedPreferences().Select(PreferenceLabel)) : "请先在上方选择偏好。";
        PreferenceUndo.Visibility = Show(previousPreferences != null);
        PreferenceUndo.IsEnabled = enabled && previousPreferences != null;
    }

    private void PreferenceToggleClick(object sender, RoutedEventArgs e)
    {
        ClearSyncSecrets();
        bool open = PreferenceFields.Visibility != Visibility.Visible;
        if (remotePreferences) SetPreferenceStorage(false);
        PreferenceFields.Visibility = Show(open);
        PreferenceToggle.Content = open ? "收起偏好" : "选择偏好…";
        PreferenceReport.Text = "";
        foreach (var box in PreferenceChoices.Children.OfType<CheckBox>()) box.IsChecked = false;
        PaintPreferenceChoices();
        if (open) ScrollTo(PreferenceToggle);
    }

    private void PreferenceChanged(object sender, RoutedEventArgs e)
    {
        if (remotePreferences) SyncTargetEdited();
        PreferenceReport.Text = "";
        PaintPreferenceChoices();
    }

    private async void PreferenceExportClick(object sender, RoutedEventArgs e) => await ChooseBackup(true, SelectedPreferences());
    private async void PreferenceImportClick(object sender, RoutedEventArgs e) => await ChooseBackup(false, SelectedPreferences());
    private async void PreferenceUndoClick(object sender, RoutedEventArgs e) => await Action(() => UndoPreferences());

    private async void PreferencePushClick(object sender, RoutedEventArgs e) => await Action(() => RemotePreferences(true));
    private async void PreferencePullClick(object sender, RoutedEventArgs e) => await Action(() => RemotePreferences(false));

    private Task RemotePreferences(bool push, Func<ProcessStartInfo, Task<JsonObject>>? send = null, Func<Task<bool>>? confirm = null) =>
        TransferPreferences(push, null, VaultPassword.Password, SelectedPreferences(), confirm, send);

    private ProcessStartInfo PreferenceCommand(string path, bool push, string password, string[] keys, string? revision)
    {
        if (!ValidBackupKey(password) || keys.Length == 0) throw new InvalidDataException();
        var start = SyncProcess("preferences", push ? "push" : "pull", path, password);
        foreach (string arg in new[] { "--format", Format(path), "--settings-file", DnsFile, "--select", string.Join(',', keys) })
            start.ArgumentList.Add(arg);
        if (revision == null) start.ArgumentList.Add("--preview");
        else { start.ArgumentList.Add("--expect-revision"); start.ArgumentList.Add(revision); }
        return start;
    }

    private Task<bool> ReviewPreferences(PreferenceChange[] changes, string action, bool undo = false, SyncDestination? destination = null)
    {
        var text = string.Join("\n", changes.Select(change =>
        {
            string before = (action is "导出" or "推送") && change.Before == null ? "未创建" : PreferenceValue(change.Before);
            string after = PreferenceValue(change.After);
            return $"{PreferenceLabel(change.Key)}：{(undo ? after : before)} → {(undo ? before : after)}";
        }));
        if (destination != null) text = $"{destination.Label}\n{text}";
        text += action switch
        {
            "导出" => "\n只新建偏好文件，不包含原文、凭据或接管权限。",
            "推送" => "\n只写入以上偏好，不更改远端配置原文。请单独保管加密口令。",
            _ => "\n只修改本机设置，下次连接生效。不会自动连接。"
        };
        if (changes.Any(change => change.Key == "mode")) text += "\n直连模式不经过代理。";
        return ShowBackupPrompt(new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = $"{action}所选偏好？",
            Content = new ScrollViewer { MaxHeight = 360, Content = new TextBlock { TextWrapping = TextWrapping.Wrap, Text = text } },
            PrimaryButtonText = $"确认{action}", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close
        });
    }

    private void RequirePreferenceSource(string path, string hash, Runtime.SelectionScope scope, ulong session, DnsOverrides settings)
    {
        RequireDnsReviewed();
        if (!SyncOffline || currentPage != "profiles" || (!smoke && !foreground) || ruleStore != null || path != profilePath ||
            session != runtime.SessionId || hash != reviewedHash || !ReferenceEquals(scope, selections) ||
            !ReferenceEquals(settings, dns) || SyncSlot.Hash(path) != hash) throw new InvalidDataException();
    }

    private async Task TransferPreferences(bool push, string? target, string password, string[] keys,
        Func<Task<bool>>? confirm = null, Func<ProcessStartInfo, Task<JsonObject>>? send = null)
    {
        string id = target == null ? AccessId.Password : "", secret = target == null ? StorageSecret.Password : "";
        ClearSyncSecrets();
        var authorization = syncAuthorization;
        var result = target == null ? SyncReport : PreferenceReport;
        try
        {
            SyncDestination? remote = null;
            if (target == null)
            {
                if (!remotePreferences) throw new InvalidOperationException();
                remote = Destination();
                if (secret.Length == 0 || !ValidBackupKey(password) || (remote.S3 && id.Length == 0))
                { result.Text = "请填写存储凭据和本次偏好加密口令。"; return; }
            }
            var path = profilePath ?? throw new InvalidDataException();
            var hash = reviewedHash ?? throw new InvalidDataException();
            var scope = selections ?? throw new InvalidDataException();
            var session = runtime.SessionId;
            var local = dns;
            void Check()
            {
                RequirePreferenceSource(path, hash, scope, session, local);
                if (authorization != syncAuthorization || !keys.SequenceEqual(SelectedPreferences()) ||
                    remote != null && (!remotePreferences || Destination().Id != remote.Id)) throw new InvalidDataException();
            }
            Task<JsonObject> Exchange(string? revision)
            {
                var start = PreferenceCommand(path, push, password, keys, revision);
                if (remote == null)
                {
                    start.ArgumentList.Add("file");
                    start.ArgumentList.Add("--target");
                    start.ArgumentList.Add(target!);
                }
                else
                {
                    start.ArgumentList.Add(remote.S3 ? "s3" : "webdav");
                    AuthorizeStorage(start, remote, id, secret);
                }
                return send == null ? SyncResponse(start) : send(start);
            }
            Check();
            Directory.CreateDirectory(Path.GetDirectoryName(DnsFile)!);
            result.Text = remote == null ? "正在核对文件…" : "正在核对远端偏好…";
            var preview = await Exchange(null);
            Check();
            if ((string?)preview["status"] != "preview" || (string?)preview["revision"] is not string revision ||
                (bool?)preview["applied"] != false || (bool?)preview["changed"] is not bool changed ||
                preview["selected"] is not JsonObject chosen || chosen.Count != keys.Length) throw new InvalidDataException();
            static string Scalar(JsonNode? node) => node is JsonValue value
                ? value.TryGetValue<string>(out var text) ? text : value.ToJsonString()
                : throw new InvalidDataException();
            var before = preview["before"]?.AsObject() ?? throw new InvalidDataException();
            var changes = keys.Select(key => new PreferenceChange(key,
                !push ? local.Read(key) : before.Count == 0 ? null : Scalar(before[key]), Scalar(chosen[key]))).ToArray();
            if (!changed) { result.Text = "所选偏好一致，无需修改。"; return; }
            string action = remote == null ? (push ? "导出" : "导入") : (push ? "推送" : "拉取");
            if (!await (confirm != null ? confirm() : ReviewPreferences(changes, action, destination: remote)))
            { result.Text = "已取消，未写入。"; return; }
            using var source = File.OpenRead(path);
            Check();
            using var media = push || target == null ? null : await OpenBackup(target,
                ((string?)preview["vault_sha256"] ?? throw new InvalidDataException()).ToUpperInvariant());
            Check();
            using var folder = HoldSettingsFolder(out var folderId);
            var report = await Exchange(revision);
            if (!JsonNode.DeepEquals(chosen, report["selected"]) || (bool?)report["applied"] != false ||
                (string?)report["status"] != (push ? "pushed" : "saved")) throw new InvalidDataException();
            if (push)
            {
                // For storage, the CLI reports pushed only after checking the
                // complete ciphertext and the new strong revision on a GET.
                Check();
                if ((string?)report["vault_sha256"] is not { Length: 64 } fingerprint || !fingerprint.All(Uri.IsHexDigit))
                    throw new InvalidDataException();
                if (target != null)
                {
                    using var written = await OpenBackup(target, fingerprint.ToUpperInvariant());
                }
                result.Text = $"已核对 {keys.Length} 项偏好，未更改配置。";
                return;
            }
            var expected = local;
            foreach (var change in changes) expected = expected.Edit(change.Key, change.After);
            using var saved = File.OpenRead(DnsFile);
            var check = await ComposeDns(path, expected.Encode());
            if (check.Revision != (string?)report["runtime_revision"] || !expected.Matches(DnsFile)) throw new InvalidDataException();
            LoadDns();
            if (dnsUnreadable || !dns.HasSameValues(expected)) throw new InvalidDataException();
            reviewedDns = check;
            previousPreferences = new(folderId, SyncSlot.Hash(DnsFile, 65536), changes);
            result.Text = $"已保存并回读 {keys.Length} 项偏好，下次连接生效。";
        }
        catch (StorageDenied)
        {
            result.Text = "存储服务拒绝访问。请重新授权。若刚才推送，请先重新审阅远端偏好，确认是否已写入。";
        }
        catch (PreferenceReviewChanged) when (target != null)
        {
            result.Text = "未能确认偏好操作。文件、目录或本机设置已变化，请重新选择并审阅。";
        }
        catch (Exception error) when (BackupFailure(error) || error is UriFormatException)
        {
            result.Text = target == null ? "未能确认远端偏好。请核对独立地址、口令、选择和版本。推送可能已写入，请先重新审阅。" :
                "未能确认偏好操作。请核对口令、所选项目和文件版本，重新读取本机设置后再试。";
        }
        finally
        {
            // An account edit during review invalidates the request, but its
            // replacement ID must not remain in the one-shot credential box.
            if (target == null) ClearSyncSecrets();
        }
    }

    private async Task UndoPreferences(Func<Task<bool>>? confirm = null)
    {
        ClearSyncSecrets();
        if (previousPreferences is not { } history) { PreferenceReport.Text = "没有可撤销的偏好导入。"; return; }
        try
        {
            var path = profilePath ?? throw new InvalidDataException();
            var hash = reviewedHash ?? throw new InvalidDataException();
            var scope = selections ?? throw new InvalidDataException();
            var session = runtime.SessionId;
            var local = dns;
            void Check()
            {
                RequirePreferenceSource(path, hash, scope, session, local);
                if (!ReferenceEquals(history, previousPreferences) || SyncSlot.Hash(DnsFile, 65536) != history.Revision)
                    throw new InvalidDataException();
            }
            using (HoldSettingsFolder(out var current))
            {
                if (current != history.Folder) throw new InvalidDataException();
                Check();
            }
            if (!await (confirm != null ? confirm() : ReviewPreferences(history.Changes, "撤销", undo: true)))
            { PreferenceReport.Text = "已取消撤销。"; return; }
            using var source = File.OpenRead(path);
            using var folder = HoldSettingsFolder(out var confirmed);
            if (confirmed != history.Folder) throw new InvalidDataException();
            Check();
            var next = local;
            foreach (var change in history.Changes) next = next.Edit(change.Key, change.Before);
            var check = await next.Save(DnsFile, async bytes =>
            {
                var result = await ComposeDns(path, bytes);
                Check();
                return result;
            }, local);
            LoadDns();
            if (dnsUnreadable || !dns.HasSameValues(next)) throw new InvalidDataException();
            reviewedDns = check;
            previousPreferences = null;
            PreferenceReport.Text = "已撤销偏好导入，下次连接生效。";
        }
        catch (Exception error) when (BackupFailure(error))
        { PreferenceReport.Text = "未确认撤销。请核对本机设置目录、设置和当前配置，未访问原备份。"; }
    }
}
