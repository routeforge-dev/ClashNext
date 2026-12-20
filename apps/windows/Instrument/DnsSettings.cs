using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Automation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private string DnsFile => Path.Combine(smoke ? smokeDirectory : Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext"), "dns-overrides.json");
    private DnsOverrides dns = new();
    private bool dnsReady, dnsUnreadable;
    private string dnsSummary = "跟随订阅";
    private sealed record DnsCheck(string Revision, string Summary);

    // Keep the profile in memory only. The UI receives a digest and known boolean fields.
    private static async Task<DnsCheck> ComposeDns(string path, byte[] settings)
    {
        var response = await ToolInput(settings, "profile", "runtime", "--profile", path,
            "--format", Format(path), "--settings-stdin");
        if ((string?)response["status"] != "ok" || (int?)response["format"] is not (0 or 1 or 2) ||
            response["effective"] is not JsonObject effective || (string?)response["profile"] is not string text ||
            StrictUtf8.GetByteCount(text) is < 1 or > 8388608) throw new InvalidDataException();
        string Label(string key) => (bool?)effective[key] switch { true => "开启", false => "关闭", null => "跟随订阅" };
        var hash = Convert.ToHexString(SHA256.HashData(StrictUtf8.GetBytes(text))).ToLowerInvariant();
        return new(hash, $"合成配置 · DNS {Label("dns.enable")} / IPv6 {Label("dns.ipv6")}");
    }

    private string dnsBaseline = "";
    private string DnsKey => (string)((ComboBoxItem)DnsField.SelectedItem).Tag;
    private bool DnsDirty => dnsReady && DnsUpstream.Text != dnsBaseline;

    private void LoadDns()
    {
        dnsReady = false;
        try { dns = DnsOverrides.Load(DnsFile); dnsUnreadable = false; }
        catch { dns = new(); dnsUnreadable = true; }
        DnsListen.IsChecked = false;
        DnsNote.Text = "";
        dnsSummary = dns.Empty ? "跟随订阅" : "已读取本机偏好";
        Modes.SelectedItem = dnsUnreadable ? null : dns.Mode;
        if (DnsField.SelectedIndex < 0) DnsField.SelectedIndex = 0;
        ShowDnsChoices();
        ShowDnsField();
        dnsReady = true;
    }

    // The policy and settings pages open on the saved file, not on values read earlier.
    // An unsaved draft stays and is refused on save instead.
    private void ReopenDns()
    {
        if (!dnsReady || busy || quitting || hadRuntime || runtime.Running || DnsDirty) return;
        try { if (!dnsUnreadable && dns.Matches(DnsFile)) return; }
        catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException) { }
        LoadDns();
        if (!dnsUnreadable) Notice.Text = DnsNote.Text = "应用偏好已在应用外更改，已重新读取。";
        PaintControls();
    }

    private void ShowDnsChoices()
    {
        foreach (var choice in new[] { DnsEnable, DnsIpv6, NodeIpv6, DnsEnhanced, DnsExcludeSimple })
            choice.SelectedIndex = dnsUnreadable ? -1 : dns.Read((string)choice.Tag) switch
            {
                "true" or "fake-ip" => 1, "false" or "redir-host" => 2, _ => 0
            };
    }

    private void ShowDnsField()
    {
        string key = DnsKey;
        string? current = dns.Read(key);
        string source = dnsUnreadable ? "无法读取" : !dns.Contains(key) ? "跟随订阅" :
            current == null ? "本机覆写，已隐藏私密地址。保存将替换整项。" : "本机覆写";
        DnsOrigin.Text = $"{key} │ {source}";
        var (hint, example) = key switch
        {
            "hosts" => ("域名与 IP 或别名的 JSON 映射，域名不能重复。", "{\"local.test\":\"192.0.2.1\"}"),
            "dns.nameserver-policy" => ("域名与上游的 JSON 映射，域名不能重复。", "{\"*.example.org\":\"127.0.0.1:5353\"}"),
            "dns.fake-ip-range" => ("IPv4 网段（CIDR）", "198.18.0.0/16"),
            "dns.fake-ip-range6" => ("IPv6 网段（CIDR）", "fd00::/64"),
            "dns.fake-ip-filter" => ("每行一条规则，[] 表示空列表。", "*.example.org"),
            "dns.listen" => ("仅限回环地址和非零端口。保存不会开启监听。", "127.0.0.1:1053"),
            "dns.default-nameserver" => ("引导解析使用 IP 地址，每行一个或用英文逗号分隔。", "127.0.0.1:5353"),
            _ => ("每行一个地址或用英文逗号分隔。含逗号的地址请用 JSON 数组。", "127.0.0.1:5353")
        };
        DnsHint.Text = hint;
        DnsUpstream.PlaceholderText = example;
        AutomationProperties.SetName(DnsUpstream, $"{((ComboBoxItem)DnsField.SelectedItem).Content}，{source}");
        AutomationProperties.SetHelpText(DnsUpstream, hint);
        dnsBaseline = current ?? "";
        DnsUpstream.Text = dnsBaseline;
    }

    private void RequireDnsReviewed()
    {
        if (!dnsReady || dnsUnreadable || DnsDirty || !dns.Matches(DnsFile))
            throw new InvalidDataException();
    }

    private void PaintDns()
    {
        bool offline = !busy && !quitting && !runtime.Running && !hadRuntime;
        bool editable = offline && !dnsUnreadable && profilePath != null;
        bool dirty = DnsDirty;
        DnsUpstream.IsEnabled = editable;
        DnsField.IsEnabled = !busy && !quitting && !dirty && !dnsUnreadable;
        DnsEnable.IsEnabled = DnsIpv6.IsEnabled = NodeIpv6.IsEnabled = DnsEnhanced.IsEnabled =
            DnsExcludeSimple.IsEnabled = editable && !dirty;
        bool hasDraft = dirty && !string.IsNullOrWhiteSpace(DnsUpstream.Text);
        DnsClear.IsEnabled = editable && !hasDraft && dns.Contains(DnsKey);
        DnsSave.IsEnabled = editable && hasDraft;
        DnsDiscard.Content = dirty ? "放弃修改" : "重新读取偏好";
        DnsDiscard.IsEnabled = offline;
        DnsStatus.Text = dnsUnreadable ? "无法读取应用偏好，已阻止连接。请检查应用设置文件。" :
            profilePath == null ? "选择配置后可校验覆写。" : dirty ? "尚未保存。保存或放弃后可切换选项和连接。" :
            runtime.Running ? (bool?)sample?["takeover"]?["dns_enabled"] switch
            {
                true => "当前连接的 DNS 已生效。断开后可修改。",
                false => "当前连接未启用 DNS。断开后可修改。",
                _ => "正在确认当前连接的 DNS 状态。"
            } : hadRuntime ? "等待断开连接。" : $"{dnsSummary} · 下次连接使用。";
    }

    private void DnsFieldChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!dnsReady || DnsField.SelectedIndex < 0) return;
        DnsNote.Text = "";
        ShowDnsField();
        PaintDns();
    }

    private async void DnsChoiceChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!dnsReady || busy || quitting || DnsDirty || sender is not ComboBox choice || choice.SelectedIndex < 0) return;
        var key = (string)choice.Tag;
        string? value = choice.SelectedIndex switch
        {
            1 => choice == DnsEnhanced ? "fake-ip" : "true",
            2 => choice == DnsEnhanced ? "redir-host" : "false",
            _ => null
        };
        if (value != dns.Read(key)) await CommitDns(key, value);
    }

    private void DnsTextChanging(TextBox sender, TextBoxTextChangingEventArgs e)
    {
        if (!dnsReady || busy || quitting) return;
        DnsNote.Text = "";
        PaintControls();
    }

    private void DiscardDns(object sender, RoutedEventArgs e) { LoadDns(); PaintControls(); }
    private async void SaveDns(object sender, RoutedEventArgs e) => await CommitDns(DnsKey, DnsUpstream.Text);
    private async void ClearDns(object sender, RoutedEventArgs e) => await CommitDns(DnsKey, null);

    private Task CommitDns(string key, string? value) => Action(async () =>
    {
        if (dnsUnreadable || profilePath is not string path || hadRuntime || runtime.Running ||
            (DnsDirty && key != DnsKey)) return;
        DnsNote.Text = "正在校验 DNS 覆写…";
        try
        {
            using var source = File.OpenRead(path);
            if (source.Length is < 1 or > 8388608 || Convert.ToHexString(await SHA256.HashDataAsync(source)) != reviewedHash)
            {
                DnsNote.Text = "版本冲突：配置文件已在应用外更改，未保存。请重新打开该配置后再试。";
                return;
            }
            if (!dns.Matches(DnsFile))
            {
                DnsNote.Text = $"版本冲突：应用偏好已在应用外更改，草稿未保存。请先点“{(DnsDirty ? "放弃修改" : "重新读取偏好")}”，再重新编辑。";
                return;
            }
            var next = dns.Edit(key, value);
            var check = await next.Save(DnsFile, bytes => ComposeDns(path, bytes), dns);
            dns = next;
            dnsSummary = dns.Empty ? "跟随订阅" : check.Summary;
            DnsListen.IsChecked = false;
            ShowDnsField();
            DnsNote.Text = value == null ? "此项已恢复跟随订阅，待重连。" : "此项已保存，待重连。";
        }
        catch (OperationCanceledException) { DnsNote.Text = "校验超时，未保存。请重试。"; }
        catch (Exception error) when (Lossy(error)) { DnsNote.Text = LossyNotice; }
        catch (InvalidDataException) { DnsNote.Text = "未确认保存。请检查格式、重复域名或配置版本，必要时重新读取偏好。"; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { DnsNote.Text = "未确认保存。请检查文件权限或重新读取偏好。"; }
        finally { ShowDnsChoices(); }
    });
}
