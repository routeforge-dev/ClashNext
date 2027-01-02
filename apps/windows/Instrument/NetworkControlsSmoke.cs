using System;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private async Task ExerciseNetworkControls(TcpListener endpoint, string theme, string commit, string output)
    {
        var session = runtime.SessionId;
        async Task Decide(Button action, string accept, bool cancel = false)
        {
            await ActivateReading(action);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (busy && networkPrompt == null) await Task.Delay(16, deadline.Token);
            var prompt = networkPrompt ?? throw new InvalidDataException("Missing network review");
            await WaitForLayout(prompt);
            if (prompt.DefaultButton != ContentDialogButton.Close || prompt.Content is not string scope ||
                prompt.ActualTheme != Surface.ActualTheme || scope.Contains("127.0.0.1") || scope.Contains("local-node") ||
                (action == BlockChange && (!scope.Contains("含直连") || !scope.Contains("系统可能直连"))) ||
                (accept == "授权并测速" && (!scope.Contains("300 秒") || !scope.Contains("配置指定") || !scope.Contains("新连接"))))
                throw new InvalidDataException("Network decision scope or privacy");
            var decision = DialogButton(prompt, cancel ? "取消" : accept) ?? throw new InvalidDataException("Missing decision button");
            await WaitForLayout(decision);
            await InvokeReading(decision);
            while (busy) await Task.Delay(16, deadline.Token);
            if (!runtime.Running || runtime.TunActive || guard.Active || runtime.SessionId != session ||
                !(await runtime.ReadNetwork()).Matches(sample)) throw new InvalidDataException("Network control changed session or lost readback");
        }

        await Refresh();
        await ActivateReading(destinations["network"]);
        await WaitForLayout(BlockChange);
        if (Heading.Text != "网络增强" || NetworkPage.Visibility != Visibility.Visible || NetworkSettings.Visibility != Visibility.Visible ||
            NetworkTun.IsEnabled || TestPage.Visibility == Visibility.Visible || SettingsPage.Visibility == Visibility.Visible ||
            NetworkDnsReading.Text != "当前 DNS │ Redir-Host" || !NetworkDnsSaved.Text.Contains("跟随订阅 / Redir-Host") ||
            NetworkSniffReading.Text != "当前嗅探 │ 开启" || !NetworkSniffSaved.Text.Contains("跟随订阅 / 开启"))
            throw new InvalidDataException("Network settings did not distinguish inherited from active");
        await ActivateReading(NetworkSniffEntry);
        if (DnsKey != "sniffer.enable" || LocalChoice.IsEnabled || DnsDirty) throw new InvalidDataException("Live sniffing editor");
        await ActivateReading(NetworkDnsEntry);
        if (currentPage != "dns" || DnsPanel.Visibility != Visibility.Visible) throw new InvalidDataException("Wrong DNS shortcut");
        await ActivateReading(destinations["network"]);
        await Decide(BlockChange, "开启并待命", cancel: true);
        if (!BlockReceipt.Text.Contains("已取消") || displayedBlock != KernelBlock.Off) throw new InvalidDataException("Cancelled arm");
        await Decide(BlockChange, "开启并待命");
        if (displayedBlock != KernelBlock.Armed || !NetworkBlockReading.Text.Contains("待命") || BlockReceipt.Text.Length != 0)
            throw new InvalidDataException("Guard did not arm in the current session");
        ScrollTo(NetworkPage);
        await Capture(NetworkPage, "network-enhancements", theme, commit, output);
        await Decide(BlockChange, "关闭故障阻断");
        if (displayedBlock != KernelBlock.Off || BlockReceipt.Text.Length != 0) throw new InvalidDataException("Guard did not disarm");
        await ActivateReading(destinations["test"]);
        await Decide(PeriodicChange, "授权并测速", cancel: true);
        if (!PeriodicReceipt.Text.Contains("已取消") || endpoint.Pending() || !PeriodicStatus.Text.Contains("未开启"))
            throw new InvalidDataException("Declined live test contacted proxy");
        await Decide(PeriodicChange, "授权并测速");
        if (!PeriodicStatus.Text.Contains("已开启") || PeriodicReceipt.Text.Length != 0)
            throw new InvalidDataException("Missing live probe authorization");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var connection = await endpoint.AcceptTcpClientAsync(deadline.Token);
        var greeting = new byte[3];
        await connection.GetStream().ReadExactlyAsync(greeting, deadline.Token);
        if (!greeting.SequenceEqual(new byte[] { 5, 1, 0 })) throw new InvalidDataException("Missing live probe handshake");
        await Decide(PeriodicChange, "停止测速");
        if (!PeriodicStatus.Text.Contains("未开启") || PeriodicReceipt.Text.Length != 0 || (await runtime.ReadNetwork()).Probing)
            throw new InvalidDataException("Live test was not revoked in place");
        Console.WriteLine($"network-enhancements/{theme}: Mixed, inherited Redir-Host, active sniffing, guard cancel/arm/disarm, test cancel/authorize/loopback/stop without reconnect");
    }
}
