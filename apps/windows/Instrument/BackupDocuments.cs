using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using global::Windows.Storage.Pickers;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private sealed record BackupVersion(byte[] Bytes, string Hash);
    private BackupVersion? previousBackup;
    private ContentDialog? backupPrompt;

    private const int BackupLimit = 8388608;
    private const int VaultOverhead = 61;

    // A file restore is a session choice, never a WebDAV/S3 checkpoint. Only
    // a successful selection or exit consumes the previous in-memory version.
    private void ForgetBackup()
    {
        if (previousBackup != null) CryptographicOperations.ZeroMemory(previousBackup.Bytes);
        previousBackup = null;
        BackupReport.Text = "";
        previousPreferences = null;
        if (remotePreferences) SetPreferenceStorage(false);
        PreferenceStorageToggle.Visibility = Visibility.Collapsed;
        PreferenceReport.Text = "";
        PreferenceFields.Visibility = Visibility.Collapsed;
        PreferenceToggle.Content = "选择偏好…";
        foreach (var item in PreferenceChoices.Children.OfType<CheckBox>()) item.IsChecked = false;
    }

    private async Task<bool> ShowBackupPrompt(ContentDialog dialog)
    {
        backupPrompt = dialog;
        try { return await dialog.ShowAsync() == ContentDialogResult.Primary && currentPage == "profiles" && (smoke || foreground); }
        finally { backupPrompt = null; }
    }

    private static bool ValidBackupKey(string key)
    {
        try { return !key.Contains('\0') && StrictUtf8.GetByteCount(key) is >= 1 and <= 1024; }
        catch (System.Text.EncoderFallbackException) { return false; }
    }

    private async Task<string?> BackupPassword(bool create, bool preferences = false)
    {
        // MaxLength trims pasted input by UTF-16 units. Reject the whole value
        // instead, or two different passwords could silently share a prefix.
        var key = new PasswordBox { Header = "文件加密口令", PasswordRevealMode = PasswordRevealMode.Hidden };
        var fields = new StackPanel { Spacing = 10, Children = { key } };
        PasswordBox? repeat = null;
        if (create)
        {
            repeat = new PasswordBox { Header = "再次输入口令", PasswordRevealMode = PasswordRevealMode.Hidden };
            fields.Children.Add(repeat);
        }
        var hint = new TextBlock { TextWrapping = TextWrapping.Wrap };
        fields.Children.Add(hint);
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = preferences ? (create ? "导出偏好" : "导入偏好") : (create ? "新建加密备份" : "打开加密备份"),
            Content = new ScrollViewer { Content = fields }, PrimaryButtonText = preferences ? "查看差异" : create ? "加密并保存" : "解密并审阅",
            CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close, IsPrimaryButtonEnabled = false
        };
        void Validate()
        {
            var first = key.Password;
            var second = repeat?.Password;
            bool valid = ValidBackupKey(first);
            bool same = second == null || first == second;
            dialog.IsPrimaryButtonEnabled = valid && same;
            hint.Text = (!valid && first.Length != 0) || (!same && second is { Length: > 0 } && !ValidBackupKey(second))
                ? "请使用 1 至 1024 个 UTF-8 字节的口令，不能包含空字符。" :
                !same && second?.Length > 0 ? "两次口令不一致，请重新核对。" :
                create ? "请单独保存口令。忘记口令将无法恢复。" : "仅用于本次解密。确认采用前不会切换配置。";
        }
        // Update before either field paints; a routed PasswordChanged can arrive
        // after the user has already edited the other field or tried to submit.
        key.PasswordChanging += (_, _) => Validate();
        if (repeat != null) repeat.PasswordChanging += (_, _) => Validate();
        Validate();
        try
        {
            if (!await ShowBackupPrompt(dialog)) return null;
            Validate();
            return dialog.IsPrimaryButtonEnabled ? key.Password : null;
        }
        finally
        {
            key.Password = "";
            if (repeat != null) repeat.Password = "";
        }
    }

    private async void CreateBackupClick(object sender, RoutedEventArgs e) => await ChooseBackup(true);
    private async void RestoreBackupClick(object sender, RoutedEventArgs e) => await ChooseBackup(false);
    private async void UndoBackupClick(object sender, RoutedEventArgs e) =>
        await Action(() => ApplyBackup(null, null));

    private Task ChooseBackup(bool create, string[]? preferences = null) => Action(async () =>
    {
        ClearSyncSecrets();
        var scope = selections;
        var window = WinRT.Interop.WindowNative.GetWindowHandle(this);
        var report = preferences == null ? BackupReport : PreferenceReport;
        report.Text = "";
        string? target;
        if (create)
        {
            var picker = new FolderPicker();
            WinRT.Interop.InitializeWithWindow.Initialize(picker, window);
            picker.FileTypeFilter.Add("*");
            var folder = await picker.PickSingleFolderAsync();
            var prefix = preferences == null ? "ClashNext" : "ClashNext-Preferences";
            target = folder == null ? null : Path.Combine(folder.Path, $"{prefix}-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..8]}.cns");
        }
        else
        {
            var picker = new FileOpenPicker();
            WinRT.Interop.InitializeWithWindow.Initialize(picker, window);
            picker.FileTypeFilter.Add(".cns");
            target = (await picker.PickSingleFileAsync())?.Path;
        }
        if (target == null || currentPage != "profiles") { report.Text = "已取消文件操作。"; return; }
        if (!Path.IsPathFullyQualified(target) || !string.Equals(Path.GetExtension(target), ".cns", StringComparison.OrdinalIgnoreCase))
        { report.Text = "请选择可在本机访问的目录或 .cns 文件。"; return; }
        var key = await BackupPassword(create, preferences != null);
        if (key == null) { report.Text = "已取消文件操作。"; return; }
        if (!ReferenceEquals(scope, selections)) { report.Text = "配置已变化，请重新选择文件。"; return; }
        if (preferences != null) await TransferPreferences(create, target, key, preferences);
        else if (create) await ExportBackup(target, key);
        else await ApplyBackup(target, key);
    });

    private static ProcessStartInfo BackupCommand(string path, string target, string key, string? expected = null)
    {
        if (!ValidBackupKey(key)) throw new InvalidDataException();
        var command = SyncProcess("file", expected == null ? "pull" : "push", path, key);
        command.ArgumentList.Add("--target");
        command.ArgumentList.Add(target);
        if (expected != null)
        {
            command.ArgumentList.Add("--expected");
            command.ArgumentList.Add(expected);
        }
        return command;
    }

    private static bool BackupFailure(Exception error) => StorageError(error) || error is InvalidOperationException
        or ArgumentException or OperationCanceledException or System.ComponentModel.Win32Exception;

    private static async Task<FileStream> OpenBackup(string path, string digest)
    {
        if (new FileInfo(path).LinkTarget != null) throw new InvalidDataException();
        var file = File.OpenRead(path);
        try
        {
            if (file.Length <= VaultOverhead || file.Length > BackupLimit + VaultOverhead ||
                Convert.ToHexString(await SHA256.HashDataAsync(file)) != digest)
                throw new InvalidDataException();
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    private async Task ExportBackup(string target, string key)
    {
        try
        {
            if (!SyncOffline || ruleStore != null || profilePath == null || reviewedHash == null || Format(profilePath) != "clash")
                throw new InvalidOperationException();
            RequireDnsReviewed();
            var hash = reviewedHash;
            using var source = File.OpenRead(profilePath);
            BackupReport.Text = "正在加密并核对文件…";
            var report = await SyncResponse(BackupCommand(profilePath, target, key, hash));
            if ((string?)report["status"] != "pushed" || !hash.Equals((string?)report["profile_sha256"], StringComparison.OrdinalIgnoreCase)
                || (string?)report["vault_sha256"] is not string vault) throw new InvalidDataException();
            using var written = await OpenBackup(target, vault.ToUpperInvariant());
            BackupReport.Text = $"已核对本机加密文件：{Path.GetFileName(target)}。云盘上传状态请在存储服务中查看。";
        }
        catch (Exception error) when (BackupFailure(error))
        { BackupReport.Text = "未能确认备份。请核对当前配置、设备绑定、敏感字段和目录权限。已有文件不会被覆盖。"; }
    }

    private async Task ApplyBackup(string? target, string? key, Func<string, Task<bool>>? confirm = null)
    {
        bool undo = target == null;
        var previous = previousBackup;
        if (undo && previous == null) { BackupReport.Text = "没有可撤销的文件恢复。"; return; }
        var selected = profilePath;
        var reviewed = reviewedHash;
        var scope = selections;
        var session = runtime.SessionId;
        var settings = dns;
        void RequireCurrent(byte[]? previousBytes = null)
        {
            RequireDnsReviewed();
            if (!SyncOffline || currentPage != "profiles" || session != runtime.SessionId || ruleStore != null ||
                !ReferenceEquals(settings, dns) || !ReferenceEquals(scope, selections) || !ReferenceEquals(previous, previousBackup) ||
                selected != profilePath || reviewed != reviewedHash || selected != null && Format(selected) != "clash")
                throw new InvalidOperationException();
            if (selected != null && reviewed != (previousBytes == null ? SyncSlot.Hash(selected) : Convert.ToHexString(SHA256.HashData(previousBytes))))
                throw new InvalidDataException();
        }
        ClearSyncSecrets();
        string? stage = null;
        bool created = false;
        byte[]? saved = null;
        FileStream? pinned = null;
        try
        {
            RequireCurrent();
            stage = CachePath("yaml");
            string candidate;
            string? vault = null;
            if (undo)
            {
                candidate = previous!.Hash;
                using var file = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                created = true;
                await file.WriteAsync(previous.Bytes);
            }
            else
            {
                BackupReport.Text = "正在解密并检查配置…";
                var report = await SyncResponse(BackupCommand(stage, target!, key!));
                if ((string?)report["status"] != "pulled") throw new InvalidDataException();
                created = true;
                candidate = ((string?)report["profile_sha256"] ?? throw new InvalidDataException()).ToUpperInvariant();
                vault = ((string?)report["vault_sha256"] ?? throw new InvalidDataException()).ToUpperInvariant();
            }
            RequireCurrent();
            if (SyncSlot.Hash(stage) != candidate) throw new InvalidDataException();
            if (!undo && candidate == reviewed)
            {
                using var unchanged = await OpenBackup(target!, vault!);
                RequireCurrent();
                BackupReport.Text = "备份与当前配置相同，未切换。";
                return;
            }
            bool adopted = await Preview(stage, owned: true, compareWith: selected,
                candidateLabel: undo ? "恢复前副本" : "加密备份", confirm: async summary =>
            {
                RequireCurrent();
                if (SyncSlot.Hash(stage) != candidate) throw new InvalidDataException();
                var from = reviewed == null ? "尚未选择配置" : $"本机 {reviewed[..12]}";
                var to = undo ? "上一本机版本" : "加密备份";
                var text = $"{from} → {to} {candidate[..12]}\n{summary}\n仅切换本次会话的明文副本，不修改原件或远端，也不会自动连接。";
                if (!await (confirm != null ? confirm(text) : ConfirmSync(text, undo ? "file-undo" : "file"))) return false;
                RequireCurrent();
                // Re-open after the decision. Even re-encryption of the same YAML
                // invalidates consent. Deny writes/deletes through publication.
                if (vault != null) pinned = await OpenBackup(target!, vault);
                return true;
            }, publishSync: hash =>
            {
                using var local = selected == null ? null : File.OpenRead(selected);
                if (hash != candidate) throw new InvalidDataException();
                if (!undo && local != null)
                {
                    if (local.Length is < 1 or > BackupLimit) throw new InvalidDataException();
                    saved = new byte[(int)local.Length];
                    local.ReadExactly(saved);
                }
                RequireCurrent(saved);
            });
            if (!adopted) { BackupReport.Text = "已取消，当前配置未改变。"; return; }
            if (saved != null) { previousBackup = new(saved, reviewed!); saved = null; }
            BackupReport.Text = undo ? "已离线撤销，未更改远端。" : $"已恢复 {candidate[..12]}，尚未连接。";
        }
        catch (Exception error) when (BackupFailure(error))
        {
            BackupReport.Text = undo ? "撤销未完成，请核对当前配置和本机设置。" :
                "未能确认恢复。请检查文件和口令；如果文件或本机配置已变化，请重新审阅。";
        }
        finally
        {
            pinned?.Dispose();
            if (saved != null) CryptographicOperations.ZeroMemory(saved);
            if (created && stage != profilePath) ReleaseCache(stage!);
        }
    }
}
