using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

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

    private static int ChoiceIndex(bool? value) => value switch { true => 1, false => 2, null => 0 };
    private static bool? ChoiceValue(int index) => index switch { 1 => true, 2 => false, 0 => null, _ => throw new InvalidDataException() };
    private bool DnsDirty => dnsReady && (DnsEnable.SelectedIndex != ChoiceIndex(dns.Enable) ||
        NodeIpv6.SelectedIndex != ChoiceIndex(dns.OutboundIpv6) ||
        DnsIpv6.SelectedIndex != ChoiceIndex(dns.Ipv6) || DnsUpstream.Text != dns.Upstream);

    private void LoadDns()
    {
        dnsReady = false;
        try { dns = DnsOverrides.Load(DnsFile); dnsUnreadable = false; }
        catch { dnsUnreadable = true; }
        DnsEnable.SelectedIndex = ChoiceIndex(dns.Enable);
        DnsIpv6.SelectedIndex = ChoiceIndex(dns.Ipv6);
        NodeIpv6.SelectedIndex = ChoiceIndex(dns.OutboundIpv6);
        DnsUpstream.Text = dns.Upstream;
        DnsNote.Text = "";
        dnsSummary = dns.Empty ? "跟随订阅" : "已读取本机偏好";
        Modes.SelectedItem = dnsUnreadable ? null : dns.Mode;
        dnsReady = true;
    }

    private void RequireDnsReviewed()
    {
        if (!dnsReady || dnsUnreadable || DnsDirty || !dns.Matches(DnsFile))
            throw new InvalidDataException();
    }

    private void PaintDns()
    {
        bool editable = !busy && !quitting && !runtime.Running && !hadRuntime && !dnsUnreadable && profilePath != null;
        DnsUpstream.IsEnabled = editable;
        DnsEnable.IsEnabled = DnsIpv6.IsEnabled = NodeIpv6.IsEnabled = editable && DnsUpstream.Text == dns.Upstream;
        DnsClear.IsEnabled = editable && DnsUpstream.Text.Length > 0;
        DnsSave.IsEnabled = editable && DnsDirty;
        DnsDiscard.Content = DnsDirty ? "放弃修改" : "重新读取偏好";
        DnsDiscard.IsEnabled = !busy && !quitting && !runtime.Running && !hadRuntime;
        DnsStatus.Text = dnsUnreadable ? "无法读取应用偏好，已阻止连接。请检查应用设置文件。" :
            profilePath == null ? "选择配置后可校验覆写。" : DnsDirty ? "尚未保存，仍使用上一版。请保存或放弃后再连接。" :
            runtime.Running || hadRuntime ? $"{dnsSummary} · 断开连接后可修改。" : $"{dnsSummary} · 下次连接使用。";
    }

    private void DnsChanged()
    {
        if (!dnsReady || busy || quitting) return;
        DnsNote.Text = "";
        PaintControls();
    }
    private void DnsChoiceChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!dnsReady || busy || quitting || !DnsDirty || DnsUpstream.Text != dns.Upstream) return;
        SaveDns(sender, e);
    }
    private void DnsTextChanged(object sender, TextChangedEventArgs e) => DnsChanged();
    private void ClearDnsUpstream(object sender, RoutedEventArgs e) => DnsUpstream.Text = "";
    private void DiscardDns(object sender, RoutedEventArgs e) { LoadDns(); PaintControls(); }

    private async void SaveDns(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (!DnsDirty || dnsUnreadable || profilePath is not string path || hadRuntime || runtime.Running) return;
        DnsNote.Text = "正在校验 DNS 覆写…";
        try
        {
            using var source = File.OpenRead(path);
            if (source.Length is < 1 or > 8388608 || Convert.ToHexString(await SHA256.HashDataAsync(source)) != reviewedHash ||
                !dns.Matches(DnsFile)) throw new InvalidDataException();
            var next = dns.Edit(ChoiceValue(DnsEnable.SelectedIndex), ChoiceValue(DnsIpv6.SelectedIndex),
                ChoiceValue(NodeIpv6.SelectedIndex), DnsUpstream.Text);
            var check = await next.Save(DnsFile, bytes => ComposeDns(path, bytes), dns);
            dns = next;
            dnsSummary = check.Summary;
            DnsNote.Text = "已保存，待连接。";
        }
        catch { DnsNote.Text = "覆写未保存，已保留上一版。请检查上游地址、配置版本和写入权限。"; }
    });
}
