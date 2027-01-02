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
        if (DnsQueryButton.IsEnabled || !DnsLabEntry.IsEnabled)
            throw new InvalidDataException("Offline DNS lab confused with a live query");
        async Task Exercise(Button entry, bool capture)
        {
            await ActivateReading(entry);
            var dialog = dnsLabDialog ?? throw new InvalidDataException("Missing DNS lab dialog");
            await WaitForLayout(dialog);
            Button Command(string label) => DialogButton(dialog, label) ?? throw new InvalidDataException("Missing DNS lab command");
            var start = Command("开始测试");
            var export = Command("导出 PCAP…");
            var close = Command("关闭");
            var clear = Command("清除结果");
            var form = (StackPanel)((ScrollViewer)dialog.Content).Content;
            var modes = form.Children.OfType<StackPanel>().Single().Children.OfType<RadioButton>();
            var fake = modes.Single(b => Equals(b.Content, "Fake-IP"));
            var redir = modes.Single(b => Equals(b.Content, "Redir-Host"));
            var consent = form.Children.OfType<CheckBox>().Single();
            var report = (TextBlock)form.Children.OfType<Border>().Single().Child;
            await WaitForLayout(start);
            await WaitForLayout(export);
            await WaitForLayout(consent);
            if (dialog.ActualTheme != Surface.ActualTheme || dialog.DefaultButton != ContentDialogButton.Close ||
                !start.IsEnabled || export.IsEnabled || clear.IsEnabled || consent.IsChecked != false || redir.IsChecked != true ||
                dnsLabReading != null || dnsLabWork != null || AutomationProperties.GetLiveSetting(report) != AutomationLiveSetting.Polite)
                throw new InvalidDataException("Unsafe DNS lab defaults");
            if (capture)
            {
                await InvokeReading(fake);
                ((IToggleProvider)new CheckBoxAutomationPeer(consent)).Toggle();
                using var toggle = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                while (consent.IsChecked != true) await Task.Delay(16, toggle.Token);
                if (export.IsEnabled || dnsLabReading != null) throw new InvalidDataException("Consent started a test or allowed export");
            }
            await InvokeReading(start);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            while (dnsLabWork != null) await Task.Delay(16, deadline.Token);
            dialog.UpdateLayout();
            string label = capture ? "Fake-IP" : "Redir-Host";
            if (dnsLabReading is not { } result || result.Mode != label || result.Packets != (capture ? 2 : 0) ||
                !start.IsEnabled || export.IsEnabled != capture || consent.IsChecked != false || !clear.IsEnabled ||
                !report.Text.Contains(label) || !report.Text.Contains(result.Address) || !report.Text.Contains($"{result.ElapsedUs} μs") ||
                !report.Text.Contains($"抓取 {result.Packets} 包") || report.IsTextTrimmed || report.ActualHeight <= 0 ||
                report.Text.Contains("pcap_hex") || report.Text.Contains("d4c3b2a1", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Wrong DNS lab reading or capture authorization");
            RequireIsolated();
            await Capture(dialog, capture ? "dns-lab-capture" : "dns-lab-redir", theme, commit, output);
            if (capture) await InvokeReading(redir);
            else await InvokeReading(clear);
            if (dnsLabReading != null || clear.IsEnabled || export.IsEnabled || report.Text.Contains(result.Address) || consent.IsChecked != false)
                throw new InvalidDataException("DNS lab retained previous reading or capture");
            await InvokeReading(close);
            using var closed = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            while (dnsLabDialog != null) await Task.Delay(16, closed.Token);
            RequireIsolated();
        }
        await Exercise(DnsLabEntry, false);
        await ActivateReading(destinations["settings"]);
        await WaitForLayout(SettingsLabEntry);
        await Capture(Surface, "feature-groups", theme, commit, output, ready: (frame, pixels) =>
            PageHeadingVisible(frame, pixels) && PaintedRows(Surface, BasicTitle, BasicTitle.Foreground, 8, frame, pixels) &&
            PaintedRows(Surface, EnhancedTitle, EnhancedTitle.Foreground, 8, frame, pixels) &&
            PaintedRows(Surface, RoutingEntry, RoutingEntry.Foreground, 6, frame, pixels) &&
            PaintedRows(Surface, SettingsLabEntry, SettingsLabEntry.Foreground, 6, frame, pixels));
        await Exercise(SettingsLabEntry, true);
        await ActivateReading(RoutingEntry);
        if (currentPage != "policies" || PolicyControls.Visibility != Visibility.Visible || Modes.ActualWidth <= 0)
            throw new InvalidDataException("Basic routing shortcut did not open the policy editor");
        Console.WriteLine($"dns-lab/{theme}: offline DNS and grouped settings, Redir-Host 0 / Fake-IP 2, one-shot consent, clear and mode reset, no takeover");
    }
}
