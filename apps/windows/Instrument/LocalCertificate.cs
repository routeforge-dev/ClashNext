using System;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private sealed record CertificateSnapshot(string State, string? Fingerprint = null,
        bool KeyProtected = false, bool IdentityValid = false)
    {
        public static CertificateSnapshot Parse(JsonObject response)
        {
            static string? FingerprintOf(JsonNode? node) => node is JsonValue value &&
                value.TryGetValue<string>(out var text) && text is { Length: 64 } &&
                text.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') ? text : null;

            if (response["status"] is JsonValue status && status.TryGetValue<string>(out var state))
            {
                switch (state)
                {
                    case "uninitialized" or "conflict" or "busy" or "io": return new(state);
                    case "ready" when FingerprintOf(response["fingerprint_sha256"]) is string fingerprint &&
                        response["key_protected"] is JsonValue key && key.TryGetValue<bool>(out var keyProtected) &&
                        response["identity_valid"] is JsonValue identity && identity.TryGetValue<bool>(out var valid):
                        return new(state, fingerprint, keyProtected, valid);
                    case "revoked" when response.TryGetPropertyValue("revoked_sha256", out var previous):
                        if (previous == null) return new(state);
                        if (FingerprintOf(previous) is string revoked) return new(state, revoked);
                        break;
                }
            }
            return new("invalid");
        }

        public string Description => State switch
        {
            "uninitialized" => "本机尚未创建证书。",
            "ready" => $"私钥保护：{(KeyProtected ? "已确认" : "未确认")} / 身份校验：{(IdentityValid ? "通过" : "未通过")}" +
                (KeyProtected && IdentityValid ? "" : "。请勿信任此证书。"),
            "revoked" when Fingerprint == null => "已撤销。缺少旧指纹，无法重新创建。",
            "revoked" => "本机证书已撤销。下方为已撤销证书的指纹。",
            "conflict" => "证书状态已变化，请刷新后重新核对。",
            "busy" => "本机证书正在使用中，请稍后刷新。",
            "invalid" => "无法核验证书状态，请勿信任此证书。",
            _ => "无法访问本机证书，请检查应用权限后刷新。"
        };

        public string? ChangeLabel => State switch
        {
            "uninitialized" => "创建证书",
            "revoked" when Fingerprint != null => "重新创建",
            "ready" => "撤销证书",
            _ => null
        };
    }

    private string CertificateDirectory()
    {
        var parent = smoke ? smokeDirectory : Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext");
        if (!Path.IsPathFullyQualified(parent) || parent.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(parent).DriveType != DriveType.Fixed) throw new IOException();
        // The app (or isolated capture) already owns the parent. Never follow a redirected state folder.
        for (DirectoryInfo? dir = new(parent); dir != null; dir = dir.Parent)
            if ((dir.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw new IOException();
        var path = Path.Combine(parent, "LocalCertificate");
        try
        {
            if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw new IOException();
        }
        catch (FileNotFoundException) { /* Only the shared manager may initialize this directory. */ }
        return path;
    }

    private const string CertificateExpired = "证书确认已失效。请刷新状态后重新核对。";
    private sealed record CertificateApproval(CertificateSnapshot Identity, int Page, long Opened)
    {
        public bool Valid(int page, long now) => page == Page && now >= Opened && now - Opened < 60_000;
    }

    private Task<CertificateSnapshot> ManageCertificate(CertificateApproval? approval = null) => Task.Run(async () =>
    {
        byte[] request = approval?.Identity switch
        {
            null => "{\"op\":\"status\"}"u8.ToArray(),
            { State: "uninitialized" } => "{\"op\":\"init\"}"u8.ToArray(),
            { State: "revoked", Fingerprint: string old } => JsonSerializer.SerializeToUtf8Bytes(new { op = "init", revoked_sha256 = old }),
            { State: "ready", Fingerprint: string current } => JsonSerializer.SerializeToUtf8Bytes(new { op = "revoke", fingerprint_sha256 = current }),
            _ => throw new InvalidOperationException()
        };
        try
        {
            var directory = CertificateDirectory();
            // The worker may have been queued, or the window deactivated during path validation.
            if (approval != null && !approval.Valid(certificatePage, Environment.TickCount64))
                return new CertificateSnapshot("expired");
            var result = await CnTool.ToolInput(request, "mitm", "manage", "--state-dir", directory);
            return CertificateSnapshot.Parse(result);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or
            OperationCanceledException or Win32Exception or InvalidOperationException or ArgumentException or JsonException)
        { return new CertificateSnapshot("io"); }
    });

    private CertificateSnapshot? certificateReview;
    private volatile int certificatePage;
    private ContentDialog? certificateDialog;

    private void RenderCertificate(CertificateSnapshot? snapshot, string note = "", bool allowRevoke = false)
    {
        certificateReview = note.Length == 0 || (allowRevoke && snapshot?.State == "ready") ? snapshot : null;
        CertificateStatus.Text = snapshot?.Description ?? "请刷新以查看本机证书状态。";
        CertificateFingerprint.Text = snapshot?.Fingerprint is string value ? "SHA-256\n" + value : "";
        CertificateFingerprint.Visibility = snapshot?.Fingerprint == null ? Visibility.Collapsed : Visibility.Visible;
        CertificateChange.Content = certificateReview?.ChangeLabel;
        CertificateChange.Visibility = certificateReview?.ChangeLabel == null ? Visibility.Collapsed : Visibility.Visible;
        CertificateNote.Text = note;
        CertificateNote.Visibility = note.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ResetCertificateReview()
    {
        certificatePage++;
        if (certificateDialog is { IsLoaded: true } dialog) dialog.Hide();
        RenderCertificate(null);
    }

    private bool OnCertificatePage(int page) => page == certificatePage && !quitting && SettingsPage.Visibility == Visibility.Visible;

    private async void RefreshCertificateClick(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        int page = certificatePage;
        RenderCertificate(null);
        CertificateStatus.Text = "正在读取本机证书…";
        var status = await ManageCertificate();
        if (OnCertificatePage(page)) RenderCertificate(status);
    }, false);

    private async void ChangeCertificateClick(object sender, RoutedEventArgs e) =>
        await ChangeCertificate(async dialog => await dialog.ShowAsync() == ContentDialogResult.Primary);

    private Task ChangeCertificate(Func<ContentDialog, Task<bool>> confirm, Func<long>? clock = null) => Action(async () =>
    {
        int page = certificatePage;
        if (!OnCertificatePage(page) || certificateReview is not { ChangeLabel: not null } reviewed) return;
        bool revoke = reviewed.State == "ready";
        string prompt = revoke ? "请核对要撤销的完整指纹。撤销不会移除 Windows 中已有的信任。" :
            "仅在本机创建证书，不会安装、启用证书或解密流量。";
        prompt += " 请在 60 秒内确认。";
        if (reviewed.Fingerprint != null)
            prompt += $"\n\n{(revoke ? "当前" : "上次撤销的")}证书 SHA-256\n{reviewed.Fingerprint}";
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = revoke ? "撤销本机证书？" : "创建新的本机证书？",
            Content = new TextBlock { Text = prompt, TextWrapping = TextWrapping.Wrap },
            PrimaryButtonText = revoke ? "确认撤销" : "确认创建", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close
        };
        long Now() => clock?.Invoke() ?? Environment.TickCount64;
        var approval = new CertificateApproval(reviewed, page, Now());
        certificateDialog = dialog;
        try { if (!await confirm(dialog) || !OnCertificatePage(page)) return; }
        finally { certificateDialog = null; }
        if (!approval.Valid(certificatePage, Now())) { RenderCertificate(null, CertificateExpired); return; }
        RenderCertificate(null);
        CertificateStatus.Text = "正在更新并核对本机证书…";
        var result = await ManageCertificate(approval);
        if (!OnCertificatePage(page)) return;
        if (result.State == "expired") { RenderCertificate(null, CertificateExpired); return; }
        var current = await ManageCertificate();
        if (!OnCertificatePage(page)) return;
        RenderCertificateChange(reviewed, result, current);
    }, false);

    private void RenderCertificateChange(CertificateSnapshot reviewed, CertificateSnapshot result, CertificateSnapshot current)
    {
        // A permission or key mismatch can leave the certificate fingerprint unchanged.
        // Only this same, new identity may be reviewed for revocation without refreshing.
        if (reviewed.State != "ready" && result.State == "ready" && current.State == "ready" &&
            result.Fingerprint == current.Fingerprint && current.Fingerprint != reviewed.Fingerprint)
        {
            bool confirmed = result.KeyProtected && result.IdentityValid && current.KeyProtected && current.IdentityValid;
            RenderCertificate(current, confirmed ? "" : "创建未确认。请勿信任此证书，请核对当前指纹后撤销。", allowRevoke: true);
            return;
        }
        bool revoked = reviewed.State == "ready" && result == current && result.State == "revoked" &&
            result.Fingerprint == reviewed.Fingerprint;
        RenderCertificate(current, revoked ? "" : result.State switch
        {
            "conflict" or "busy" => result.Description,
            _ => "未能确认操作结果，请刷新后重新核对。"
        });
    }
}
