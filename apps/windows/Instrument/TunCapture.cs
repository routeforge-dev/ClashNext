using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Forms = System.Windows.Forms;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private TunCaptureSession? tunCapture;
    private ContentDialog? tunConsent;
    private bool captureWorking, captureClosing;

    // Windows.Storage.Pickers cannot run elevated. Wintun already requires elevation;
    // use the owner-bound desktop picker, and never let it create/replace the file.
    private sealed class PickerOwner(IntPtr handle) : Forms.IWin32Window
    {
        public IntPtr Handle { get; } = handle;
    }

    private string? PcapFolder(string description)
    {
        using var picker = new Forms.FolderBrowserDialog { Description = description, UseDescriptionForTitle = true };
        var owner = new PickerOwner(WinRT.Interop.WindowNative.GetWindowHandle(this));
        return picker.ShowDialog(owner) == Forms.DialogResult.OK ? picker.SelectedPath : null;
    }

    private void ResetCaptureFields()
    {
        TunCapturePeer.Password = TunCapturePort.Password = "";
        TunCaptureProtocol.SelectedIndex = TunCaptureDirection.SelectedIndex = 0;
    }

    private void PaintTunCapture()
    {
        if (currentPage != "capture") return;
        if (tunCapture is { Current: false }) LeaveTunCapture();
        bool available = hadRuntime && runtime.TunActive && !quitting;
        bool ready = available && !captureWorking && !captureClosing;
        var capture = tunCapture;
        TunCaptureRefresh.IsEnabled = ready;
        TunCaptureForm.Visibility = Show(available && capture?.Idle == true);
        bool editable = ready && capture?.Idle == true;
        TunCapturePeer.IsEnabled = TunCapturePort.IsEnabled = editable;
        TunCaptureProtocol.IsEnabled = TunCaptureDirection.IsEnabled = editable;
        TunCaptureStart.IsEnabled = editable;
        TunCaptureStop.Visibility = Show(capture?.Recording == true);
        TunCaptureStop.IsEnabled = ready && capture?.Recording == true;
        TunCaptureClear.Visibility = Show(capture?.Recording == true || capture?.Stopped == true);
        TunCaptureClear.IsEnabled = ready && TunCaptureClear.Visibility == Visibility.Visible;
        TunCaptureExport.Visibility = Show(capture?.CanExport == true);
        TunCaptureExport.IsEnabled = ready && capture?.CanExport == true;
        SampleCaptureEntry.IsEnabled = !captureWorking && capture?.Recording != true;
        TunCaptureStatus.Text = !available ? "当前没有可用的本机 TUN 会话。普通连接不能抓包。可改用下方隔离样例，或前往「测试」自测。" :
            captureClosing ? "正在清除上次抓包…" : capture switch
            {
                { Idle: true } => "未抓包。请填写一个有权记录的对端。",
                { Recording: true } => $"正在抓包 │ {capture.Packets} / 256 包",
                { Stopped: true } => (capture.Reason switch
                {
                    "limit" => "已达包数上限", "timeout" => "时间已到", _ => "已停止"
                }) + $" │ {capture.Packets} 包。" + (capture.Packets == 0 ? "无匹配记录，请清除后重试。" :
                    capture.CanExport ? "请选择本机私有目录另存。" : "不是本页授权的记录，只能清除。"),
                _ => "请先读取当前 TUN 抓包状态。"
            };
    }

    private static bool CaptureFailure(Exception error) => BackupFailure(error) || error is HttpRequestException
        or System.Runtime.InteropServices.COMException or System.Security.SecurityException or FormatException
        or OverflowException or NotSupportedException;

    private async void LeaveTunCapture()
    {
        if (currentPage != "capture" && tunCapture == null) return;
        var old = tunCapture;
        tunCapture = null;
        tunConsent?.Hide();
        ResetCaptureFields();
        TunCaptureReceipt.Text = "";
        if (old == null) return;
        captureClosing = true;
        var session = runtime.SessionId;
        try { await old.CloseAsync(); }
        catch (Exception error) when (CaptureFailure(error))
        {
            if (!quitting && runtime.TunActive && session == runtime.SessionId)
                Notice.Text = "无法确认已清除抓包。请在「抓包」读取状态并清除，或断开连接。";
        }
        finally { captureClosing = false; PaintTunCapture(); }
    }

    private async Task<bool> ConfirmTunCapture(string protocol, string direction)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "确认本次 TUN 抓包？",
            Content = $"{protocol} │ {direction}\n" +
                "仅记录所填对端的匹配流量。请确认你有权记录这些流量。\n\n固定包头包含双方 IP、端口，不含正文。最多 60 秒或 256 包，先到即停。另存的 PCAP 含敏感信息，请妥善保管。",
            PrimaryButtonText = "授权并开始", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close
        };
        tunConsent = dialog;
        try { return await dialog.ShowAsync() == ContentDialogResult.Primary; }
        finally { tunConsent = null; }
    }

    private async void TunCaptureClick(object sender, RoutedEventArgs e) => await RunTunCapture((string)((Button)sender).Tag);

    private async Task RunTunCapture(string op)
    {
        if (currentPage != "capture" || quitting || captureWorking || captureClosing || !hadRuntime || !runtime.TunActive) return;
        if (op == "status") tunCapture ??= runtime.OpenTunCapture();
        if (tunCapture is not { Current: true, Busy: false } capture) return;
        bool Current() => capture == tunCapture && capture.Current && currentPage == "capture" && !quitting;
        captureWorking = true;
        PaintTunCapture();
        TunCaptureReceipt.Text = "";
        try
        {
            switch (op)
            {
                case "status":
                    bool hadRecording = capture.Recording || capture.Stopped;
                    await capture.RefreshAsync();
                    if (Current() && !capture.Idle) ResetCaptureFields();
                    if (Current() && hadRecording && capture.Idle) TunCaptureReceipt.Text = "原抓包已失效。请重新确认目标。";
                    break;
                case "start" when capture.Idle:
                    if (TunCaptureProtocol.SelectedItem is not ComboBoxItem protocol || TunCaptureDirection.SelectedItem is not ComboBoxItem direction)
                    {
                        TunCaptureReceipt.Text = "请选择协议与方向。";
                        return;
                    }
                    var filter = TunCaptureFilter.Parse(TunCapturePeer.Password, TunCapturePort.Password, (string)protocol.Tag, (string)direction.Tag);
                    if (filter == null)
                    {
                        TunCaptureReceipt.Text = "请填写单个明确的 IPv4 或 IPv6 地址和 1–65535 的十进制端口，不使用域名、网段或通配符。";
                        return;
                    }
                    bool confirmed = await ConfirmTunCapture((string)protocol.Content, (string)direction.Content);
                    if (!Current()) return;
                    ResetCaptureFields();
                    if (!confirmed) { TunCaptureReceipt.Text = "已取消，未开始抓包。"; return; }
                    await capture.StartAsync(filter);
                    break;
                case "stop" when capture.Recording:
                    await capture.StopAsync();
                    break;
                case "clear" when capture.Recording || capture.Stopped:
                    await capture.ClearAsync();
                    if (Current()) { ResetCaptureFields(); TunCaptureReceipt.Text = "已清除内存中的抓包。"; }
                    break;
                case "export" when capture.CanExport:
                    var folder = PcapFolder("在本机私有目录新建 ClashNext-TUN.pcap，不覆盖文件");
                    if (!Current()) return;
                    if (folder == null) { TunCaptureReceipt.Text = "已取消另存，未写入文件。"; return; }
                    await capture.ExportAsync(folder);
                    if (Current()) TunCaptureReceipt.Text = "已新建 ClashNext-TUN.pcap。";
                    break;
            }
        }
        catch (Exception error) when (CaptureFailure(error))
        {
            if (!Current()) return;
            ResetCaptureFields();
            TunCaptureReceipt.Text = error switch
            {
                HttpRequestException { StatusCode: HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized } => "控制器拒绝授权。请检查本机 TUN 连接。",
                HttpRequestException { StatusCode: HttpStatusCode.Conflict } => "会话或抓包已变化。请重新读取状态。",
                IOException io when op == "export" && (io.HResult & 0xffff) is 80 or 183 => "文件已存在，未覆盖。请选择其他本机目录。",
                _ when op == "export" && capture.CanExport => "无法另存。请选择可写的本机 NTFS 或 ReFS 私有目录。",
                _ => "无法确认操作结果，请重新读取状态。如仍在抓包，可停止并清除，或断开连接。"
            };
        }
        finally
        {
            captureWorking = false;
            PaintTunCapture();
        }
    }
}
