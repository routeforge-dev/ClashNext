using System;
using System.Threading;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using global::Windows.Storage.Pickers;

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
        var redir = new RadioButton { Content = "Redir-Host", GroupName = "DnsLabMode", IsChecked = true, MinHeight = 44 };
        var fake = new RadioButton { Content = "Fake-IP", GroupName = "DnsLabMode", MinHeight = 44 };
        var modes = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, Children = { redir, fake } };
        AutomationProperties.SetName(modes, "本次自测的 DNS 解析模式");
        const string permission = "仅抓取本次自测的 DNS 请求与响应";
        var consent = new CheckBox { Content = new TextBlock { Text = permission, TextWrapping = TextWrapping.Wrap }, MinHeight = 44 };
        AutomationProperties.SetName(consent, permission);
        var clear = new Button { Content = "清除结果", Style = ConsoleStyle("CutButton") };
        var report = new TextBlock { Style = ConsoleStyle("Reading"), Text = "尚未测试。默认不抓包。" };
        AutomationProperties.SetLiveSetting(report, AutomationLiveSetting.Polite);
        var receipt = new TextBlock { Style = ConsoleStyle("Caption"), Visibility = Visibility.Collapsed };
        AutomationProperties.SetLiveSetting(receipt, AutomationLiveSetting.Polite);
        var content = new StackPanel { Spacing = 8, Children = {
            new TextBlock { Text = "// DNS SELF-TEST", Style = ConsoleStyle("Eyebrow"), Foreground = DestinationInk("dns") },
            new TextBlock { Text = "仅在本机独立的 TUN 引擎中自测，不联网、不接管系统，也不读取或更改当前配置。结果不代表实际出口。", Style = ConsoleStyle("Reading") },
            modes, consent,
            new TextBlock { Text = "抓包只保留在内存中。导出时在所选本机目录新建 PCAP，不覆盖文件。", Style = ConsoleStyle("Caption") },
            new Border { Style = ConsoleStyle("Record"), Child = report }, receipt, clear
        } };
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "测试与抓包",
            Content = new ScrollViewer { Content = content, HorizontalScrollMode = ScrollMode.Disabled },
            PrimaryButtonText = "开始测试", SecondaryButtonText = "导出 PCAP…", CloseButtonText = "关闭",
            DefaultButton = ContentDialogButton.Close, PrimaryButtonStyle = ConsoleStyle("PrimaryButton"),
            SecondaryButtonStyle = ConsoleStyle("CutButton"), CloseButtonStyle = ConsoleStyle("CutButton")
        };
        void Update()
        {
            bool idle = dnsLabWork == null;
            redir.IsEnabled = fake.IsEnabled = consent.IsEnabled = dialog.IsPrimaryButtonEnabled = idle;
            dialog.IsSecondaryButtonEnabled = idle && dnsLabReading?.FileName != null;
            clear.Content = !idle && dnsLabReading == null ? "取消测试" : "清除结果";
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
        clear.Click += (_, _) => Reset(dnsLabWork == null ? "已清除结果与抓包。" : "已取消测试。");

        async Task Run(bool export)
        {
            if (dnsLabWork != null || dnsLabDialog != dialog || quitting) return;
            if (export && dnsLabReading?.FileName == null) return;
            using var work = new CancellationTokenSource();
            dnsLabWork = work;
            bool Current() => dnsLabWork == work && dnsLabDialog == dialog;
            bool capture = consent.IsChecked == true;
            if (!export)
            {
                dnsLabReading = null;
                consent.IsChecked = false;
                report.Text = capture ? "正在测试并抓取本次 DNS 包…" : "正在测试，不抓包…";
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
                    report.Text = $"自测成功 / {reading.Mode}\n地址 {reading.Address} │ 耗时 {reading.ElapsedUs} μs │ 抓取 {reading.Packets} 包";
                    if (reading.FileName != null) report.Text += $"\n导出文件名：{reading.FileName}";
                }
                else
                {
                    var picker = new FolderPicker();
                    WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(this));
                    picker.FileTypeFilter.Add("*");
                    var folder = await picker.PickSingleFolderAsync();
                    if (!Current()) return;
                    if (folder == null) { receipt.Text = "已取消导出，未写入文件。"; return; }
                    var result = dnsLabReading!;
                    bool saved = await result.ExportAsync(folder.Path, work.Token);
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
        catch (System.Runtime.InteropServices.COMException) { Notice.Text = "请先关闭其他对话框，再打开测试与抓包。"; }
        finally { ClearDnsLab(); dnsLabDialog = null; }
    }
}
