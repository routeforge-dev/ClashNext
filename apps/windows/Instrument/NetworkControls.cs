using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    // Use the same freshness boundary as the diagnostics and tray readings. A malformed
    // guard pair does not by itself invalidate an independent DNS or sniffing reading.
    private JsonObject? FreshTakeover => displayedBlock is KernelBlock.Disconnected or KernelBlock.NoSample ? null : SampleTakeover;
    private ContentDialog? networkPrompt;

    private static string? DnsModeLabel(string? mode) => Array.Find(DnsModes, item => item.Key == mode)?.Label;
    private static string? FlagLabel(bool? enabled) => enabled switch { true => "开启", false => "关闭", _ => null };

    private void PaintNetwork()
    {
        var takeover = FreshTakeover;
        string unknown = displayedBlock == KernelBlock.Disconnected ? "未连接" : "未确认";
        bool? enabled = Runtime.NetworkFlag(takeover, "dns_enabled");
        bool? sniff = Runtime.NetworkFlag(takeover, "sniff_enabled");
        var mode = enabled == true ? Runtime.DnsMode(takeover) : null;
        NetworkDnsReading.Text = "当前 DNS │ " + (enabled == false ? "未启用" : DnsModeLabel(mode) ?? unknown);
        NetworkSniffReading.Text = "当前嗅探 │ " + (FlagLabel(sniff) ?? unknown);
        if (dnsUnreadable)
            NetworkDnsSaved.Text = NetworkSniffSaved.Text = "下次启动 │ 无法读取本机覆写";
        else
        {
            static string Source(bool local, string? value) => (local ? "已保存" : "跟随订阅") + (value == null ? "" : " / " + value);
            static string Pending(bool changed) => changed ? " │ 待重启内核" : "";
            bool? nextEnabled = dns.Enable ?? reviewedDns?.DnsEnabled;
            string? nextMode = dns.Read("dns.enhanced-mode") ?? reviewedDns?.Mode;
            bool? nextSniff = dns.Read("sniffer.enable") switch { "true" => true, "false" => false, _ => reviewedDns?.Sniffing };
            bool dnsChanged = (enabled != null && nextEnabled != null && enabled != nextEnabled) ||
                (mode != null && nextMode != null && mode != nextMode);
            NetworkDnsSaved.Text = "下次启动 │ " + Source(dns.Enable.HasValue, FlagLabel(nextEnabled)) +
                "\n解析模式 │ " + Source(dns.Contains("dns.enhanced-mode"), DnsModeLabel(nextMode)) + Pending(dnsChanged);
            NetworkSniffSaved.Text = "下次启动 │ " + Source(dns.Contains("sniffer.enable"), FlagLabel(nextSniff)) +
                Pending(sniff != null && nextSniff != null && sniff != nextSniff);
        }

        NetworkBlockReading.Text = displayedBlock switch
        {
            KernelBlock.Off => "本次连接未开启",
            KernelBlock.Armed => "待命，尚未阻断",
            KernelBlock.Tripped => "阻断中。排除故障后手动重置，重置后仍待命。",
            _ => unknown
        };
        BlockChange.Tag = displayedBlock switch
        {
            KernelBlock.Off => "arm", KernelBlock.Armed => "disarm", KernelBlock.Tripped => "reset", _ => null
        };
        BlockChange.Content = BlockChange.Tag switch
        {
            "disarm" => "关闭故障阻断…", "reset" => "解除阻断并保持待命…", _ => "本次开启故障阻断…"
        };
        BlockChange.IsEnabled = !busy && !quitting && BlockChange.Tag != null;
    }

    private async Task<bool> ReviewNetwork(string op)
    {
        var (title, message, accept) = op switch
        {
            "arm" => ("本次连接开启内核故障阻断？", "内核触发故障阻断时将关闭已有连接，拒绝新流量并停止自动组测速。\n" + KernelBlockScope.Text, "开启并待命"),
            "disarm" => ("关闭本次连接的故障阻断？", "关闭后内核不再因故障阻断流量。\n" + KernelBlockScope.Text, "关闭故障阻断"),
            "reset" => ("已排除故障，解除阻断？", "内核将重新允许流量，故障阻断仍保持待命。不会重新授权自动组测速。\n" + KernelBlockScope.Text, "解除并保持待命"),
            "start" => ("本次连接授权自动组定期测速？", PeriodicScope.Text, "授权并测速"),
            "stop" => ("停止自动组定期测速？", "撤销本次授权，保持当前连接。不再访问配置指定的测速地址。", "停止测速"),
            _ => throw new InvalidOperationException()
        };
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = title, Content = message,
            PrimaryButtonText = accept, CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close,
            PrimaryButtonStyle = ConsoleStyle("PrimaryButton"), CloseButtonStyle = ConsoleStyle("CutButton")
        };
        networkPrompt = dialog;
        try { return await dialog.ShowAsync() == ContentDialogResult.Primary; }
        finally { networkPrompt = null; }
    }

    private async void NetworkClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { IsEnabled: true, Tag: string op }) return;
        var page = currentPage;
        var session = runtime.SessionId;
        bool testing = sender == PeriodicChange;
        if (page != (testing ? "test" : "network")) return;
        var receipt = testing ? PeriodicReceipt : BlockReceipt;
        bool Current() => hadRuntime && runtime.Running && session == runtime.SessionId && !quitting;
        await Action(async () =>
        {
            receipt.Text = "";
            if (!Current() || FreshTakeover == null) return;
            Runtime.NetworkReading? changed = null;
            string? failure = null;
            try
            {
                // Read before asking. A change during the dialog must conflict, never retry
                // with a newer revision or silently turn a reset into a disarm.
                var reviewed = await runtime.ReadNetwork();
                if (!Current() || currentPage != page) return;
                if (!reviewed.Matches(sample)) throw new InvalidDataException();
                if (!await ReviewNetwork(op)) { receipt.Text = "已取消，未提交更改。"; return; }
                if (!Current() || currentPage != page) return;
                changed = await runtime.ChangeNetwork(reviewed, op);
            }
            catch (Exception error) when (error is HttpRequestException or IOException or InvalidDataException or
                InvalidOperationException or JsonException or ArgumentException or OperationCanceledException)
            {
                failure = error switch
                {
                    HttpRequestException { StatusCode: HttpStatusCode.Conflict } => "状态已变化，本次更改未生效。请重新确认。",
                    HttpRequestException { StatusCode: HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden } => "本机控制器拒绝授权。",
                    _ when op == "start" => "未确认开启。请核对当前状态和配置中可测速的自动组。",
                    _ => "未确认更改，请核对当前状态。"
                };
            }
            finally
            {
                if (session == runtime.SessionId && !quitting) await Refresh();
            }
            if (!Current()) return;
            if (failure != null || changed == null || !changed.Matches(sample))
                receipt.Text = failure ?? "未确认更改，请核对当前状态。";
        });
        if (currentPage == page && sender is Button { IsEnabled: true } button) button.Focus(FocusState.Keyboard);
    }
}
