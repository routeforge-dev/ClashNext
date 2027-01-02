using System;
using System.Threading;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private ContentDialog? dnsLabDialog;
    private CancellationTokenSource? dnsLabWork;
    private DnsLabResult? dnsLabReading;

    private void ClearDnsLab()
    {
        var pending = dnsLabWork;
        dnsLabWork = null;
        dnsLabReading = null;
        pending?.Cancel();
    }

    private void CloseDnsLab()
    {
        ClearDnsLab();
        dnsLabDialog?.Hide();
    }

    private async void OpenDnsLab(object sender, RoutedEventArgs e)
    {
        if (dnsLabDialog != null || quitting) return;
        bool sampleOnly = sender == SampleCaptureEntry;
        if (sampleOnly ? currentPage != "capture" : currentPage != "test") return;
        var redir = new RadioButton { Content = "Redir-Host", GroupName = "DnsLabMode", IsChecked = true, MinHeight = 44 };
        var fake = new RadioButton { Content = "Fake-IP", GroupName = "DnsLabMode", MinHeight = 44 };
        var modes = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, Children = { redir, fake } };
        AutomationProperties.SetName(modes, "本次自测的 DNS 解析模式");
        const string permission = "仅抓取本次隔离样例的 DNS 请求与响应";
        var consent = new CheckBox { Content = new TextBlock { Text = permission, TextWrapping = TextWrapping.Wrap }, MinHeight = 44 };
        AutomationProperties.SetName(consent, permission);
        var clear = new Button { Content = "清除结果", Style = ConsoleStyle("CutButton") };
        var report = new TextBlock { Style = ConsoleStyle("Reading"), Text = sampleOnly ? "勾选授权后抓取样例。" : "尚未测试。" };
        AutomationProperties.SetLiveSetting(report, AutomationLiveSetting.Polite);
        var receipt = new TextBlock { Style = ConsoleStyle("Caption"), Visibility = Visibility.Collapsed };
        AutomationProperties.SetLiveSetting(receipt, AutomationLiveSetting.Polite);
        var content = new StackPanel { Spacing = 8, Children = {
            new TextBlock { Text = sampleOnly ? "// ISOLATED SAMPLE" : "// DNS SELF-TEST", Style = ConsoleStyle("Eyebrow"), Foreground = DestinationInk(currentPage) },
            new TextBlock { Text = "仅在本机独立的 TUN 引擎中运行，不联网、不接管系统，也不读取或更改当前配置。结果不代表实际出口。", Style = ConsoleStyle("Reading") },
            modes
        } };
        if (sampleOnly)
        {
            content.Children.Add(consent);
            content.Children.Add(new TextBlock { Text = "样例只保留在内存中。导出时在所选本机目录新建 PCAP，不覆盖文件。", Style = ConsoleStyle("Caption") });
        }
        content.Children.Add(new Border { Style = ConsoleStyle("Record"), Child = report });
        content.Children.Add(receipt);
        content.Children.Add(clear);
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = sampleOnly ? "抓取隔离样例" : "DNS 自测",
            Content = new ScrollViewer { Content = content, HorizontalScrollMode = ScrollMode.Disabled },
            PrimaryButtonText = sampleOnly ? "抓取样例" : "开始测试", SecondaryButtonText = sampleOnly ? "导出 PCAP…" : "", CloseButtonText = "关闭",
            DefaultButton = ContentDialogButton.Close, PrimaryButtonStyle = ConsoleStyle("PrimaryButton"),
            SecondaryButtonStyle = ConsoleStyle("CutButton"), CloseButtonStyle = ConsoleStyle("CutButton")
        };
        void Update()
        {
            bool idle = dnsLabWork == null;
            redir.IsEnabled = fake.IsEnabled = consent.IsEnabled = idle;
            dialog.IsPrimaryButtonEnabled = idle && (!sampleOnly || consent.IsChecked == true);
            dialog.IsSecondaryButtonEnabled = idle && dnsLabReading?.FileName != null;
            clear.Content = !idle && dnsLabReading == null ? (sampleOnly ? "取消抓取" : "取消测试") : "清除结果";
            clear.IsEnabled = idle ? dnsLabReading != null || consent.IsChecked == true : dnsLabReading == null;
            receipt.Visibility = Show(receipt.Text.Length != 0);
        }
        void Reset(string message)
        {
            ClearDnsLab();
            consent.IsChecked = false;
            receipt.Text = "";
            report.Text = message;
            Update();
        }
        redir.Checked += (_, _) => Reset("已选择 Redir-Host，等待测试。");
        fake.Checked += (_, _) => Reset("已选择 Fake-IP，等待测试。");
        consent.Checked += (_, _) => Update();
        consent.Unchecked += (_, _) => Update();
        clear.Click += (_, _) => Reset(dnsLabWork == null ? "已清除结果。" : "已取消。");

        async Task Run(bool export)
        {
            if (dnsLabWork != null || dnsLabDialog != dialog || quitting) return;
            if (export ? !sampleOnly || dnsLabReading?.FileName == null : sampleOnly && consent.IsChecked != true) return;
            using var work = new CancellationTokenSource();
            dnsLabWork = work;
            bool Current() => dnsLabWork == work && dnsLabDialog == dialog;
            bool capture = sampleOnly && consent.IsChecked == true;
            if (!export)
            {
                dnsLabReading = null;
                consent.IsChecked = false;
                report.Text = capture ? "正在抓取隔离 DNS 样例…" : "正在测试…";
            }
            receipt.Text = export ? "请选择本机保存目录…" : "";
            Update();
            try
            {
                if (!export)
                {
                    var reading = await DnsLabResult.TestAsync(fake.IsChecked == true, capture, work.Token);
                    if (!Current()) return;
                    dnsLabReading = reading;
                    report.Text = (sampleOnly ? "样例已抓取" : "自测成功") + $" / {reading.Mode}\n地址 {reading.Address} │ 耗时 {reading.ElapsedUs} μs";
                    if (reading.FileName != null) report.Text += $" │ 抓取 {reading.Packets} 包\n导出文件名：{reading.FileName}";
                }
                else
                {
                    var folder = PcapFolder("在本机目录新建隔离样例 PCAP，不覆盖文件");
                    if (!Current()) return;
                    if (folder == null) { receipt.Text = "已取消导出，未写入文件。"; return; }
                    var result = dnsLabReading!;
                    bool saved = await result.ExportAsync(folder, work.Token);
                    if (Current()) receipt.Text = saved ? $"已新建 {result.FileName}" : "文件已存在，未覆盖。请选择其他本机目录。";
                }
            }
            catch (Exception error) when (BackupFailure(error) || error is System.Runtime.InteropServices.COMException or FormatException or OverflowException)
            {
                if (Current())
                {
                    if (export) receipt.Text = "导出失败，请选择可写的本机目录。";
                    else report.Text = "自测未完成，请检查本机内核工具后重试。";
                }
            }
            finally
            {
                if (Current())
                {
                    dnsLabWork = null;
                    Update();
                    (export ? receipt : report).StartBringIntoView();
                }
            }
        }
        dialog.PrimaryButtonClick += async (_, args) => { args.Cancel = true; await Run(false); };
        dialog.SecondaryButtonClick += async (_, args) => { args.Cancel = true; await Run(true); };
        dialog.Closing += (_, _) => ClearDnsLab();
        dnsLabDialog = dialog;
        Update();
        try { await dialog.ShowAsync(); }
        catch (System.Runtime.InteropServices.COMException) { Notice.Text = "请先关闭其他对话框，再重试。"; }
        finally { ClearDnsLab(); dnsLabDialog = null; }
    }
}
