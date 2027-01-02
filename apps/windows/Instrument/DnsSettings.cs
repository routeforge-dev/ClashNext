using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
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
    private static readonly Choice[] LogLevels = [new("silent", "静默"), new("error", "错误"), new("warning", "警告"), new("info", "信息"), new("debug", "调试")];
    private static readonly Choice[] SwitchValues = [new("true", "开启"), new("false", "关闭")];
    private static readonly Choice[] LanChoices = [new("", "跟随订阅"), new("false", "仅本机")];
    private static readonly Choice[] DnsModes = [new("fake-ip", "Fake-IP"), new("redir-host", "Redir-Host")];
    private DnsOverrides dns = new();
    private bool dnsReady, dnsUnreadable;
    private DnsCheck? reviewedDns;
    private string DnsSummary => reviewedDns?.Summary ?? (dns.Empty ? "跟随订阅" : "已读取本机偏好");
    private const string LanBlocked = "订阅要求开放局域网访问，内核无法启动。请在本机覆写中将“局域网访问”设为“仅本机”。";
    private sealed record DnsCheck(string Revision, string Summary, string Preview, bool RequiresLan, string? TunBlock,
        bool? DnsEnabled, string? Mode, bool? Sniffing)
    {
        public string Description => TunBlock == null ? Summary : $"{Summary}\n{TunBlock}";
    }

    // Never render profile text or inherited domains in the preview.
    private static async Task<DnsCheck> ComposeDns(string path, byte[] settings, string? key = null)
    {
        var composed = await CnTool.Compose(path, Format(path), settings);
        var effective = composed.Effective;
        if ((bool?)effective["allow-lan"] is not bool requiresLan) throw new InvalidDataException();
        string Label(string key) => (bool?)effective[key] switch { true => "开启", false => "关闭", null => "跟随订阅" };
        string summary = requiresLan ? LanBlocked : $"合成配置 · DNS {Label("dns.enable")} / IPv6 {Label("dns.ipv6")} / 局域网访问：仅本机";
        string preview = key switch
        {
            "allow-lan" => requiresLan ? "跟随订阅" : "仅本机",
            "mixed-port" or "tun.mtu" => effective[key]?.GetValue<int>().ToString() ?? "未指定",
            "log-level" => Array.Find(LogLevels, level => level.Key == (string?)effective[key])?.Label ?? "其他级别",
            "sniffer.enable" or "tun.auto-route" or "tun.auto-detect-interface" or "tun.strict-route" => Label(key),
            "sniffer.protocols" => string.Join(" + ", effective[key]!.AsArray().Select(ProtocolLabel)),
            "sniffer.skip-domain" => $"{effective[key]?.AsArray().Count ?? 0} 项",
            _ => summary
        };
        return new(composed.Revision, summary, preview, requiresLan, composed.TunBlock,
            (bool?)effective["dns.enable"], (string?)effective["dns.enhanced-mode"], (bool?)effective["sniffer.enable"]);
    }

    private string dnsBaseline = "";
    private string DnsKey => (string)((ComboBoxItem)DnsField.SelectedItem).Tag;
    private string DnsTitle => (string)((ComboBoxItem)DnsField.SelectedItem).Content;
    private bool DnsDirty => dnsReady && DnsUpstream.Text != dnsBaseline;
    private string? DraftValue => DnsKey == "allow-lan" && DnsUpstream.Text == "" ? null : DnsUpstream.Text;

    private void LoadDns()
    {
        dnsReady = false;
        try
        {
            var loaded = DnsOverrides.Load(DnsFile);
            if (reviewedDns != null && !dns.HasSameValues(loaded)) reviewedDns = null;
            dns = loaded;
            dnsUnreadable = false;
        }
        catch { dns = new(); dnsUnreadable = true; reviewedDns = null; }
        DnsListen.IsChecked = false;
        DnsNote.Text = "";
        SelectedMode = dnsUnreadable ? null : dns.Mode;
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
        DnsOrigin.Text = $"{DnsTitle} │ {source}";
        var (hint, example) = key switch
        {
            "hosts" => ("域名与 IP 或别名的 JSON 映射，域名不能重复。", "{\"local.test\":\"192.0.2.1\"}"),
            "dns.nameserver-policy" => ("域名与上游的 JSON 映射，域名不能重复。", "{\"*.example.org\":\"127.0.0.1:5353\"}"),
            "dns.fake-ip-range" => ("IPv4 网段（CIDR）", "198.18.0.0/16"),
            "dns.fake-ip-range6" => ("IPv6 网段（CIDR）", "fd00::/64"),
            "dns.fake-ip-filter" => ("每行一条规则，[] 表示空列表。", "*.example.org"),
            "dns.listen" => ("仅限回环地址和非零端口。保存不会开启监听。", "127.0.0.1:1053"),
            "mixed-port" => ("1 至 65535，仅回环监听。临时指定端口优先，以连接后的监听地址为准。", "7890"),
            "allow-lan" => ("选择“仅本机”后，只有这台电脑能使用代理。若跟随要求开放局域网访问的订阅，内核将无法启动。", ""),
            "log-level" => ("合成配置中的日志级别，不改变 Windows 事件日志。", ""),
            "sniffer.enable" => ("合成配置中的嗅探开关，不开启系统接管。", ""),
            "sniffer.protocols" => ("至少指定一种协议（TLS、HTTP）。按配置原文输入小写名称，用英文逗号分隔。", "tls, http"),
            "sniffer.skip-domain" => ("每行一个域名，最多 128 项，每项最多 255 字节。[] 表示空列表。", "example.org"),
            "tun.mtu" => ("1280 至 9000。启用 Wintun 后应用并核对双栈 MTU；未在本机覆写时使用 1500。", "1500"),
            "tun.auto-route" or "tun.auto-detect-interface" or "tun.strict-route" =>
                ("Wintun 只支持自动双栈路由、自动检测接口和严格路由。三项默认开启，任一关闭都无法启用增强模式，不影响本地端口。保存不授权接管，启用仍需单独确认和系统检查。严格路由不是断网保护。", ""),
            "dns.default-nameserver" => ("引导解析使用 IP 地址，每行一个或用英文逗号分隔。", "127.0.0.1:5353"),
            _ => ("每行一个地址或用英文逗号分隔。含逗号的地址请用 JSON 数组。", "127.0.0.1:5353")
        };
        DnsHint.Text = hint;
        DnsUpstream.PlaceholderText = example;
        string fieldName = $"{DnsTitle}，{source}";
        AutomationProperties.SetName(DnsUpstream, fieldName);
        AutomationProperties.SetHelpText(DnsUpstream, hint);
        Choice[]? choices = key switch
        {
            "allow-lan" => LanChoices,
            "log-level" => LogLevels,
            "sniffer.enable" or "tun.auto-route" or "tun.auto-detect-interface" or "tun.strict-route" => SwitchValues,
            _ => null
        };
        LocalChoice.Visibility = choices == null ? Visibility.Collapsed : Visibility.Visible;
        DnsUpstream.Visibility = choices == null ? Visibility.Visible : Visibility.Collapsed;
        AutomationProperties.SetName(LocalChoice, fieldName);
        AutomationProperties.SetHelpText(LocalChoice, hint);
        LocalChoice.ItemsSource = choices;
        dnsBaseline = current ?? "";
        LocalChoice.SelectedItem = choices == null || dnsUnreadable ? null : Array.Find(choices, item => item.Key == dnsBaseline);
        DnsUpstream.Text = dnsBaseline;
    }

    private void LocalChoiceChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!dnsReady || busy || LocalChoice.SelectedItem is not Choice value) return;
        DnsUpstream.Text = value.Key;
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
        LocalChoice.IsEnabled = editable;
        bool hasDraft = dirty && (DraftValue == null || !string.IsNullOrWhiteSpace(DnsUpstream.Text));
        LocalPreview.IsEnabled = editable && (!dirty || hasDraft);
        DnsField.IsEnabled = !busy && !quitting && !dirty && !dnsUnreadable;
        DnsEnable.IsEnabled = DnsIpv6.IsEnabled = NodeIpv6.IsEnabled = DnsEnhanced.IsEnabled =
            DnsExcludeSimple.IsEnabled = editable && !dirty;
        DnsClear.IsEnabled = editable && !hasDraft && dns.Contains(DnsKey);
        DnsSave.IsEnabled = editable && hasDraft;
        DnsDiscard.Content = dirty ? "放弃修改" : "重新读取偏好";
        DnsDiscard.IsEnabled = offline;
        DnsStatus.Text = dnsUnreadable ? "无法读取应用偏好，已阻止连接。请检查应用设置文件。" :
            profilePath == null ? "选择配置后可校验覆写。" : dirty ? "尚未保存。保存或放弃后可切换选项和连接。" :
            runtime.Running ? Runtime.NetworkFlag(FreshTakeover, "dns_enabled") switch
            {
                true => "当前连接的 DNS 已生效。断开后可修改。",
                false => "当前连接未启用 DNS。断开后可修改。",
                _ => "正在确认当前连接的 DNS 状态。"
            } : hadRuntime ? "等待断开连接。" : reviewedDns is { RequiresLan: true } or { TunBlock: not null }
                ? reviewedDns.Description : $"{DnsSummary} · 下次连接使用。";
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
    private async void SaveDns(object sender, RoutedEventArgs e) => await SaveLocalDraft();
    private Task SaveLocalDraft() => CommitDns(DnsKey, DraftValue);
    private async void ClearDns(object sender, RoutedEventArgs e) => await CommitDns(DnsKey, null);

    private async void PreviewLocal(object sender, RoutedEventArgs e) => await PreviewLocalDraft();
    private Task PreviewLocalDraft() => CommitDns(DnsKey, DnsDirty ? DraftValue : null, preview: true);

    private Task CommitDns(string key, string? value, bool preview = false) => Action(async () =>
    {
        if (dnsUnreadable || profilePath is not string path || hadRuntime || runtime.Running ||
            (DnsDirty && key != DnsKey)) return;
        DnsNote.Text = "正在校验本机覆写…";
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
            var next = preview && !DnsDirty ? dns : dns.Edit(key, value);
            if (preview)
            {
                var candidate = await ComposeDns(path, next.Encode(), key);
                string warning = candidate.RequiresLan && candidate.Preview != LanBlocked ? LanBlocked : "";
                warning += candidate.TunBlock;
                DnsNote.Text = dns.Matches(DnsFile) ? $"合成候选 · {DnsTitle}：{candidate.Preview}。{warning}未写入或启动。" :
                    "版本冲突：应用偏好已更改，请重新读取。";
                return;
            }
            var check = await next.Save(DnsFile, bytes => ComposeDns(path, bytes), dns);
            dns = next;
            reviewedDns = check;
            if (!check.RequiresLan && connectionFailure == LanBlocked) connectionFailure = null;
            DnsListen.IsChecked = false;
            ShowDnsField();
            DnsNote.Text = (value == null ? "此项已恢复跟随订阅" : "此项已保存") +
                (key is "tun.auto-route" or "tun.auto-detect-interface" or "tun.strict-route"
                    ? "。" + (check.TunBlock ?? "启用增强模式仍需单独确认和系统检查。")
                    : check.RequiresLan ? "。" : "，待重连。");
        }
        catch (OperationCanceledException) { DnsNote.Text = "校验超时，未保存。请重试。"; }
        catch (Exception error) when (Lossy(error)) { DnsNote.Text = LossyNotice; }
        catch (InvalidDataException) { DnsNote.Text = "未确认保存。请检查格式、重复域名或配置版本，必要时重新读取偏好。"; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { DnsNote.Text = "未确认保存。请检查文件权限或重新读取偏好。"; }
        finally { ShowDnsChoices(); }
    });
}
