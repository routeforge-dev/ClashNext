using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private void SyncProviderChanged(object sender, SelectionChangedEventArgs e)
    {
        if (S3Fields == null || VaultPassword == null) return;
        bool s3 = SyncProvider.SelectedIndex == 1;
        S3Fields.Visibility = s3 ? Visibility.Visible : Visibility.Collapsed;
        DavUser.Visibility = s3 ? Visibility.Collapsed : Visibility.Visible;
        SyncTarget.Text = AccessId.Password = StorageSecret.Password = VaultPassword.Password = "";
        SyncReport.Text = "尚未同步";
    }

    private async void ManualSync(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (DnsDirty || dnsUnreadable) { SyncReport.Text = "请先在设置中处理 DNS 覆写。"; return; }
        var op = (string)((Button)sender).Tag;
        bool s3 = SyncProvider.SelectedIndex == 1;
        string target = SyncTarget.Text.Trim(), user = DavUser.Text.Trim();
        string id = AccessId.Password, secret = StorageSecret.Password, password = VaultPassword.Password;
        AccessId.Password = StorageSecret.Password = VaultPassword.Password = "";
        if (hadRuntime || runtime.Running) { SyncReport.Text = "请先断开连接。"; return; }
        if (secret.Length == 0 || password.Length == 0 ||
            (s3 && (id.Length == 0 || string.IsNullOrWhiteSpace(SyncRegion.Text) ||
                string.IsNullOrWhiteSpace(SyncBucket.Text) || string.IsNullOrWhiteSpace(SyncKey.Text))) ||
            (!s3 && (user.Length == 0 || user.Contains(':') || target.Length == 0)) ||
            (target.Length > 0 && (!Uri.TryCreate(target, UriKind.Absolute, out var uri) ||
                uri.Scheme != Uri.UriSchemeHttps || target.IndexOfAny(['@', '?', '#', '\\']) >= 0)))
        {
            SyncReport.Text = "请填写凭据和目标，地址不能含认证信息、查询或片段。";
            return;
        }
        var args = new List<string>();
        if (s3)
        {
            args.AddRange(["--region", SyncRegion.Text.Trim(), "--bucket", SyncBucket.Text.Trim(), "--key", SyncKey.Text.Trim()]);
            if (target.Length > 0) args.AddRange(["--endpoint", target]);
            if (PathStyle.IsChecked == true) args.Add("--path-style");
        }
        else args.AddRange(["--target", target, "--username", user]);
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\0", args))));
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext", "Sync", digest);
        var path = Path.Combine(dir, "profile.yaml");
        SyncFields.Visibility = Visibility.Collapsed;
        SyncReport.Text = "正在同步…";
        try
        {
            if ((Directory.CreateDirectory(dir).Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
            if (op == "push")
            {
                if (profilePath == null || Format(profilePath) != "clash" || reviewedHash == null)
                {
                    SyncReport.Text = "请选择已审阅的 Clash YAML。";
                    return;
                }
                using var stable = File.OpenRead(profilePath);
                if (stable.Length is < 1 or > 8388608 || Convert.ToHexString(await SHA256.HashDataAsync(stable)) != reviewedHash)
                    throw new InvalidDataException();
                var tmp = Path.Combine(dir, Guid.NewGuid().ToString("N"));
                try
                {
                    File.Copy(profilePath, tmp);
                    File.Move(tmp, path, true);
                }
                finally { ReleaseCache(tmp); }
            }
            var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "cn.exe"))
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            foreach (var arg in new[] { "sync", s3 ? "s3" : "webdav", op, "--profile", path }.Concat(args))
                start.ArgumentList.Add(arg);
            start.Environment["CN_SYNC_PASSWORD"] = password;
            if (s3)
            {
                start.Environment["AWS_ACCESS_KEY_ID"] = id;
                start.Environment["AWS_SECRET_ACCESS_KEY"] = secret;
            }
            else start.Environment["CN_WEBDAV_PASSWORD"] = secret;
            string status = await SyncStatus(start);
            SyncReport.Text = status switch
            {
                "unchanged" => "无变更",
                "local_changed" => "私有副本已变更",
                "remote_changed" => "远端已变更",
                "conflict" => "同步冲突，保留本地版本。远端冲突副本（如有）位于 " + dir + "\\profile.remote-*.yaml",
                "pushed" => "已加密推送",
                "pulled" => "已拉取，待审阅。",
                _ => throw new InvalidDataException()
            };
            if (op == "pull" && status is ("pulled" or "unchanged") && !quitting)
            {
                // The sync baseline may already have advanced on a cancelled review.
                using var stable = File.OpenRead(path);
                if (stable.Length is < 1 or > 8388608) throw new InvalidDataException();
                var hash = Convert.ToHexString(await SHA256.HashDataAsync(stable));
                if (hash == reviewedHash) { SyncReport.Text = "当前配置与远端一致。"; return; }
                var review = CachePath("yaml");
                try
                {
                    File.Copy(path, review);
                    SyncReport.Text = await Preview(review, owned: true)
                        ? "已确认副本，尚未启动。" : "未采用拉取的副本。";
                }
                finally { if (profilePath != review) ReleaseCache(review); }
            }
        }
        catch { SyncReport.Text = "同步或审阅失败，请检查权限、凭据及配置。"; }
        finally { SyncFields.Visibility = Visibility.Visible; }
    });

    private static async Task<string> SyncStatus(ProcessStartInfo start)
    {
        using var child = Process.Start(start) ?? throw new IOException();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            var stdout = child.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = child.StandardError.ReadToEndAsync(timeout.Token);
            await child.WaitForExitAsync(timeout.Token);
            string output = await stdout, error = await stderr;
            if (child.ExitCode != 0)
            {
                if (error.Contains("sync conflict:") || error.Contains("vault revision conflict")) return "conflict";
                throw new InvalidDataException();
            }
            return (string?)JsonNode.Parse(output)?["status"] ?? throw new InvalidDataException();
        }
        finally { if (!child.HasExited) child.Kill(true); }
    }
}
