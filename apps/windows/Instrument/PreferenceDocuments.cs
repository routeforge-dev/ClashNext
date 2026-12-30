using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private sealed record PreferenceChange(string Key, string? Before, string After);
    private sealed record PreferenceHistory(string Revision, PreferenceChange[] Changes);
    private PreferenceHistory? previousPreferences;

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
        PreferenceToggle.IsEnabled = enabled;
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
        PreferenceImport.IsEnabled = enabled && selected;
        PreferenceExport.IsEnabled = enabled && selected && complete;
        PreferenceUndo.Visibility = Show(previousPreferences != null);
        PreferenceUndo.IsEnabled = enabled && previousPreferences != null;
    }

    private void PreferenceToggleClick(object sender, RoutedEventArgs e)
    {
        ClearSyncSecrets();
        bool open = PreferenceFields.Visibility != Visibility.Visible;
        PreferenceFields.Visibility = Show(open);
        PreferenceToggle.Content = open ? "收起偏好" : "选择偏好…";
        PreferenceReport.Text = "";
        foreach (var box in PreferenceChoices.Children.OfType<CheckBox>()) box.IsChecked = false;
        PaintPreferenceChoices();
        if (open) ScrollTo(PreferenceToggle);
    }

    private void PreferenceChanged(object sender, RoutedEventArgs e)
    {
        PreferenceReport.Text = "";
        PaintPreferenceChoices();
    }

    private async void PreferenceExportClick(object sender, RoutedEventArgs e) => await ChooseBackup(true, SelectedPreferences());
    private async void PreferenceImportClick(object sender, RoutedEventArgs e) => await ChooseBackup(false, SelectedPreferences());
    private async void PreferenceUndoClick(object sender, RoutedEventArgs e) => await Action(() => UndoPreferences());

    private ProcessStartInfo PreferenceCommand(string path, bool push, string target, string password, string[] keys, string? revision)
    {
        if (!ValidBackupKey(password) || keys.Length == 0) throw new InvalidDataException();
        var start = SyncProcess("preferences", push ? "push" : "pull", path, password);
        foreach (string arg in new[] { "--format", Format(path), "--settings-file", DnsFile, "--select", string.Join(',', keys) })
            start.ArgumentList.Add(arg);
        if (revision == null) start.ArgumentList.Add("--preview");
        else { start.ArgumentList.Add("--expect-revision"); start.ArgumentList.Add(revision); }
        start.ArgumentList.Add("file");
        start.ArgumentList.Add("--target");
        start.ArgumentList.Add(target);
        return start;
    }

    private Task<bool> ReviewPreferences(PreferenceChange[] changes, string action, bool undo = false)
    {
        var text = string.Join("\n", changes.Select(change =>
        {
            string before = action == "导出" ? "未创建" : PreferenceValue(change.Before);
            string after = PreferenceValue(change.After);
            return $"{PreferenceLabel(change.Key)}：{(undo ? after : before)} → {(undo ? before : after)}";
        }));
        text += action == "导出" ? "\n只新建偏好文件，不包含原文、凭据或接管权限。" :
            "\n只修改本机设置，下次连接生效。不会自动连接。";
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

    private async Task TransferPreferences(bool push, string target, string password, string[] keys,
        Func<Task<bool>>? confirm = null)
    {
        ClearSyncSecrets();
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
                if (!keys.SequenceEqual(SelectedPreferences())) throw new InvalidDataException();
            }
            Check();
            Directory.CreateDirectory(Path.GetDirectoryName(DnsFile)!);
            var preview = await SyncResponse(PreferenceCommand(path, push, target, password, keys, null));
            Check();
            if ((string?)preview["status"] != "preview" || (string?)preview["revision"] is not string revision ||
                preview["selected"] is not JsonObject chosen || chosen.Count != keys.Length) throw new InvalidDataException();
            var changes = keys.Select(key => new PreferenceChange(key, local.Read(key), chosen[key] is JsonValue value
                ? value.TryGetValue<string>(out var text) ? text : value.ToJsonString()
                : throw new InvalidDataException())).ToArray();
            if ((bool?)preview["changed"] == false) { PreferenceReport.Text = "所选偏好一致，无需修改。"; return; }
            if (!await (confirm != null ? confirm() : ReviewPreferences(changes, push ? "导出" : "导入")))
            { PreferenceReport.Text = "已取消，未写入。"; return; }
            using var source = File.OpenRead(path);
            Check();
            using var media = push ? null : await OpenBackup(target,
                ((string?)preview["vault_sha256"] ?? throw new InvalidDataException()).ToUpperInvariant());
            Check();
            var report = await SyncResponse(PreferenceCommand(path, push, target, password, keys, revision));
            if (!JsonNode.DeepEquals(chosen, report["selected"]) || (bool?)report["applied"] != false ||
                (string?)report["status"] != (push ? "pushed" : "saved")) throw new InvalidDataException();
            if (push)
            {
                using var written = await OpenBackup(target,
                    ((string?)report["vault_sha256"] ?? throw new InvalidDataException()).ToUpperInvariant());
                PreferenceReport.Text = $"已核对 {keys.Length} 项偏好，未更改配置。";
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
            previousPreferences = new(SyncSlot.Hash(DnsFile, 65536), changes);
            PreferenceReport.Text = $"已保存并回读 {keys.Length} 项偏好，下次连接生效。";
        }
        catch (Exception error) when (BackupFailure(error))
        {
            PreferenceReport.Text = "未能确认偏好操作。请核对口令、所选项目和文件版本，重新读取本机设置后再试。";
        }
    }

    private async Task UndoPreferences(Func<Task<bool>>? confirm = null)
    {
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
            Check();
            if (!await (confirm != null ? confirm() : ReviewPreferences(history.Changes, "撤销", undo: true)))
            { PreferenceReport.Text = "已取消撤销。"; return; }
            using var source = File.OpenRead(path);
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
        { PreferenceReport.Text = "未确认撤销。请核对本机设置和当前配置，未访问原备份。"; }
    }
}
