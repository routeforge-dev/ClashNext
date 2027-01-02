using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private async Task ExerciseDnsLab(string theme, string commit, string output)
    {
        var before = dns;
        void RequireIsolated()
        {
            if (profilePath != null || runtime.Running || runtime.TunActive || guard.Active || sample != null ||
                !before.Matches(DnsFile) || DnsDirty || DnsListen.IsChecked == true)
                throw new InvalidDataException("DNS lab changed configuration or session state");
        }
        RequireIsolated();
        if (DnsQueryButton.IsEnabled || TestPage.Visibility != Visibility.Collapsed || TunCapturePage.Visibility != Visibility.Collapsed)
            throw new InvalidDataException("Offline tools embedded in DNS");
        async Task Exercise(Button entry, bool capture)
        {
            await ActivateReading(entry);
            var dialog = dnsLabDialog ?? throw new InvalidDataException("Missing DNS lab dialog");
            await WaitForLayout(dialog);
            Button Command(string label) => DialogButton(dialog, label) ?? throw new InvalidDataException("Missing DNS lab command");
            var start = Command(capture ? "抓取样例" : "开始测试");
            var export = capture ? Command("导出 PCAP…") : null;
            var close = Command("关闭");
            var clear = Command("清除结果");
            var form = (StackPanel)((ScrollViewer)dialog.Content).Content;
            var modes = form.Children.OfType<StackPanel>().Single().Children.OfType<RadioButton>();
            var fake = modes.Single(b => Equals(b.Content, "Fake-IP"));
            var redir = modes.Single(b => Equals(b.Content, "Redir-Host"));
            var consent = form.Children.OfType<CheckBox>().SingleOrDefault();
            var report = (TextBlock)form.Children.OfType<Border>().Single().Child;
            await WaitForLayout(start);
            if (capture) { await WaitForLayout(export!); await WaitForLayout(consent!); }
            if (dialog.ActualTheme != Surface.ActualTheme || dialog.DefaultButton != ContentDialogButton.Close ||
                start.IsEnabled == capture || dialog.IsSecondaryButtonEnabled || export?.IsEnabled == true || clear.IsEnabled ||
                (capture ? consent?.IsChecked != false : consent != null || dialog.SecondaryButtonText != "") || redir.IsChecked != true ||
                dnsLabReading != null || dnsLabWork != null || AutomationProperties.GetLiveSetting(report) != AutomationLiveSetting.Polite)
                throw new InvalidDataException("Unsafe DNS lab defaults");
            if (capture)
            {
                await InvokeReading(fake);
                ((IToggleProvider)new CheckBoxAutomationPeer(consent!)).Toggle();
                using var toggle = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                while (consent!.IsChecked != true || !start.IsEnabled) await Task.Delay(16, toggle.Token);
                if (export!.IsEnabled || dnsLabReading != null) throw new InvalidDataException("Consent started a test or allowed export");
            }
            await InvokeReading(start);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            while (dnsLabWork != null) await Task.Delay(16, deadline.Token);
            dialog.UpdateLayout();
            string label = capture ? "Fake-IP" : "Redir-Host";
            if (dnsLabReading is not { } result || result.Mode != label || result.Packets != (capture ? 2 : 0) ||
                start.IsEnabled == capture || dialog.IsSecondaryButtonEnabled != capture || (export?.IsEnabled == true) != capture ||
                consent?.IsChecked == true || !clear.IsEnabled ||
                !report.Text.Contains(label) || !report.Text.Contains(result.Address) || !report.Text.Contains($"{result.ElapsedUs} μs") ||
                (capture ? !report.Text.Contains($"抓取 {result.Packets} 包") : report.Text.Contains("抓取") || result.FileName != null) ||
                report.IsTextTrimmed || report.ActualHeight <= 0 ||
                report.Text.Contains("pcap_hex") || report.Text.Contains("d4c3b2a1", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Wrong DNS lab reading or capture authorization");
            RequireIsolated();
            await Capture(dialog, capture ? "dns-lab-capture" : "dns-lab-redir", theme, commit, output);
            if (capture) await InvokeReading(redir);
            else await InvokeReading(clear);
            if (dnsLabReading != null || clear.IsEnabled || export?.IsEnabled == true || dialog.IsSecondaryButtonEnabled ||
                report.Text.Contains(result.Address) || consent?.IsChecked == true)
                throw new InvalidDataException("DNS lab retained previous reading or capture");
            await InvokeReading(close);
            using var closed = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            while (dnsLabDialog != null) await Task.Delay(16, closed.Token);
            RequireIsolated();
        }
        await ActivateReading(destinations["test"]);
        if (Heading.Text != "测试" || TestPage.Visibility != Visibility.Visible || TunCapturePage.Visibility != Visibility.Collapsed ||
            DnsPanel.Visibility != Visibility.Collapsed || MeasurementBegin.IsEnabled || MeasurementRefresh.IsEnabled ||
            MeasurementExport.IsEnabled || !MeasurementProgress.Text.Contains("未连接"))
            throw new InvalidDataException("Missing or unsafe standalone test page");
        await Exercise(DnsLabEntry, false);
        await ActivateReading(TestSpeedEntry);
        if (currentPage != "speed" || !Equals(Probe.Content, "开始测速")) throw new InvalidDataException("Speed shortcut unavailable");
        await ActivateReading(destinations["test"]);
        await ActivateReading(TestTraceEntry);
        if (currentPage != "trace" || TracePanel.Visibility != Visibility.Visible || !TraceScope.Text.Contains("未获系统逐跳探测能力") ||
            TraceButton.IsEnabled) throw new InvalidDataException("Path shortcut did not explain missing probe capability");
        await ActivateReading(destinations["capture"]);
        AssertNoTunCapture();
        // Exercise the actual second decision in isolation. Never grant a session or start a driver.
        var decision = ConfirmTunCapture("UDP", "双向");
        var review = tunConsent ?? throw new InvalidDataException("Missing TUN capture review");
        await WaitForLayout(review);
        if (review.DefaultButton != ContentDialogButton.Close || review.Content is not string scope ||
            !scope.Contains("UDP") || !scope.Contains("双向") || !scope.Contains("IP") || !scope.Contains("端口") || !scope.Contains("不含正文") ||
            !scope.Contains("60 秒") || !scope.Contains("256 包")) throw new InvalidDataException("Unsafe capture confirmation");
        var cancel = DialogButton(review, "取消") ?? throw new InvalidDataException("Cannot decline capture");
        await WaitForLayout(cancel);
        await InvokeReading(cancel);
        if (await decision) throw new InvalidDataException("Dismissal granted TUN capture");
        AssertNoTunCapture();
        await Exercise(SampleCaptureEntry, true);
        AssertNoTunCapture();
        await ActivateReading(destinations["settings"]);
        await WaitForLayout(DnsStatusEntry);
        await Capture(Surface, "feature-groups", theme, commit, output, ready: (frame, pixels) =>
            PageHeadingVisible(frame, pixels) && PaintedRows(Surface, BasicTitle, BasicTitle.Foreground, 8, frame, pixels) &&
            PaintedRows(Surface, EnhancedTitle, EnhancedTitle.Foreground, 8, frame, pixels) &&
            PaintedRows(Surface, RoutingEntry, RoutingEntry.Foreground, 6, frame, pixels) &&
            PaintedRows(Surface, DnsStatusEntry, DnsStatusEntry.Foreground, 6, frame, pixels));
        await ActivateReading(DnsStatusEntry);
        if (currentPage != "dns" || DnsPanel.Visibility != Visibility.Visible) throw new InvalidDataException("Missing DNS status shortcut");
        await ActivateReading(destinations["settings"]);
        await ActivateReading(RoutingEntry);
        if (currentPage != "policies" || PolicyControls.Visibility != Visibility.Visible || Modes.ActualWidth <= 0)
            throw new InvalidDataException("Basic routing shortcut did not open the policy editor");
        Console.WriteLine($"dns-lab/{theme}: independent test and capture, speed and path shortcuts, grouped settings, Redir-Host 0 / Fake-IP 2, one-shot consent, clear and mode reset, no takeover");
    }

    private void AssertNoTunCapture()
    {
        if (currentPage != "capture" || Heading.Text != "抓包" || TunCapturePage.Visibility != Visibility.Visible ||
            TestPage.Visibility != Visibility.Collapsed || DnsPanel.Visibility != Visibility.Collapsed || runtime.TunActive ||
            tunCapture != null || tunConsent != null || TunCaptureForm.Visibility != Visibility.Collapsed ||
            TunCaptureRefresh.IsEnabled || TunCaptureStart.IsEnabled || TunCaptureStop.IsEnabled || TunCaptureClear.IsEnabled ||
            TunCaptureExport.IsEnabled || !TunCaptureStatus.Text.Contains("普通连接不能抓包") || !SampleCaptureEntry.IsEnabled)
            throw new InvalidDataException("Unexpected capture authority outside TUN");
    }
}
