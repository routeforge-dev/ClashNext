using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using global::Windows.ApplicationModel.DataTransfer;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private Runtime.MeasurementPage? measurement;
    private int measurementCount;
    private long? measurementSnapshot;
    private ulong measurementSession;
    private bool measurementPending;
    private ContentDialog? measurementPrompt;

    private bool CanMeasure => !quitting && CurrentKernelBlock(runtime.Running) is KernelBlock.Off or KernelBlock.Armed;

    private void OpenMeasurements(string? target)
    {
        SelectPage("test");
        if (currentPage != "test") return;
        MeasurementTarget.SelectedItem = MeasurementTarget.Items.OfType<Choice>().FirstOrDefault(c => c.Key == (target ?? ""));
        ScrollTo(MeasurementPanel);
        if (MeasurementCancel.IsEnabled) MeasurementCancel.Focus(FocusState.Keyboard);
        else MeasurementUrl.Focus(FocusState.Keyboard);
    }

    private void OpenTraceMeasurement(object sender, RoutedEventArgs e) => OpenMeasurements("DIRECT");

    private void ChangeMeasurementExit(object sender, RoutedEventArgs e)
    {
        bool enabled = MeasurementExit.IsChecked == true;
        MeasurementExitUrl.Visibility = Show(enabled);
        if (!enabled) MeasurementExitUrl.Password = "";
    }

    private void HideMeasurementSecrets(bool clearInputs = true)
    {
        measurementPrompt?.Hide();
        MeasurementReveal.IsChecked = false;
        if (!clearInputs) return;
        MeasurementExit.IsChecked = false;
        MeasurementUrl.Password = MeasurementExitUrl.Password = "";
    }

    private void PaintMeasurements()
    {
        bool live = !quitting && hadRuntime && runtime.Running;
        if (measurementSession != 0 && (!live || runtime.SessionId != measurementSession))
        {
            HideMeasurementSecrets();
            measurement = null;
            measurementSession = 0;
            measurementCount = 0;
            measurementSnapshot = null;
            MeasurementTarget.ItemsSource = null;
            MeasurementRows.Text = MeasurementReceipt.Text = "";
        }
        if (currentPage != "test") return;
        if (live && sampleSession == runtime.SessionId && sample?["sampled_unix_ms"] is JsonValue stamp &&
            stamp.TryGetValue<long>(out long time) && time != measurementSnapshot)
        {
            measurementSnapshot = time;
            measurementSession = runtime.SessionId;
            measurementCount = (sample["nodes"] as JsonObject)?.Count ?? 0;
            if (MeasurementTarget.Items.Count == 0 || !AllNodeKeys().SequenceEqual(MeasurementTarget.Items.OfType<Choice>().Skip(2).Select(c => c.Key)))
            {
                string selected = (MeasurementTarget.SelectedItem as Choice)?.Key ?? "DIRECT";
                var choices = new Choice[measurementCount + 2];
                choices[0] = new("DIRECT", "直连 / DIRECT");
                choices[1] = new("", $"全部代理节点 / {measurementCount}（最多 256）");
                int i = 2;
                foreach (string key in AllNodeKeys()) choices[i++] = new(key, Alias(key, "Node"));
                MeasurementTarget.ItemsSource = choices;
                MeasurementTarget.SelectedIndex = Array.FindIndex(choices, c => c.Key == selected);
            }
        }
        var page = measurement;
        bool trusted = live && CanMeasure && measurementSession == runtime.SessionId;
        bool running = page?.Phase == "running";
        bool available = live && !measurementPending && measurementSession == runtime.SessionId;
        if (!trusted)
        {
            MeasurementReveal.IsChecked = false;
            measurementPrompt?.Hide();
        }
        bool editable = trusted && !running && !measurementPending;
        MeasurementTarget.IsEnabled = MeasurementUrl.IsEnabled = editable;
        MeasurementExit.IsEnabled = MeasurementExitUrl.IsEnabled = editable;
        MeasurementBegin.IsEnabled = editable;
        MeasurementBegin.Visibility = Show(!running);
        MeasurementCancel.Visibility = Show(running);
        MeasurementCancel.IsEnabled = available && running;
        MeasurementRefresh.IsEnabled = available;
        MeasurementClear.IsEnabled = available && page is { Total: > 0 } && !running;
        MeasurementExport.IsEnabled = trusted && !measurementPending && page?.CanReport == true;
        MeasurementProgress.Text = !live ? "未连接。请先连接本地内核。" : !trusted ?
            (displayedBlock == KernelBlock.Tripped ? "内核已阻断，请先在网络增强中排查。" : "等待当前连接的有效快照。") :
            page == null ? "尚未读取结果。填写地址并确认后才会访问。" : page.Phase switch
            {
                "idle" => "未测。填写地址并确认后才会访问。",
                "running" => $"测试中　{page.Completed} / {page.Total}　│　未测完 {page.Total - page.Completed}",
                "cancelled" => $"已取消　{page.Completed} / {page.Total}　│　未测完 {page.Total - page.Completed}",
                _ => $"已完成　{page.Completed} / {page.Total}"
            };
        MeasurementMeter.Visibility = Show(trusted && page is { Total: > 0 });
        MeasurementMeter.Maximum = Math.Max(1, page?.Total ?? 0);
        MeasurementMeter.Value = page?.Completed ?? 0;
        MeasurementPager.Visibility = Show(trusted && page?.Completed > Runtime.MeasurementPageSize);
        MeasurementPrev.IsEnabled = available && page?.Offset > 0;
        MeasurementNext.IsEnabled = available && page != null && page.Offset + Runtime.MeasurementPageSize < page.Completed;
        MeasurementReveal.Visibility = Show(trusted && page != null && page.Rows.Any(r => r.Exit != null));
        MeasurementRows.Visibility = Show(trusted && page?.Completed > 0);
    }

    private void ShowMeasurementRows(object sender, RoutedEventArgs e) => RenderMeasurementRows();

    private void RenderMeasurementRows()
    {
        static string Result(string result) => result switch
        {
            "ok" => "成功", "timeout" => "超时", "tls" => "TLS 失败", "connect" => "连接失败",
            "http" => "HTTP 失败", "rejected" => "已拒绝", _ => "目标无效"
        };
        var page = measurement;
        if (page == null || page.Rows.Count == 0) { MeasurementRows.Text = ""; return; }
        bool reveal = MeasurementReveal.IsChecked == true && CanMeasure;
        string Row(Runtime.MeasurementRow row)
        {
            var s = row.Sample;
            string times = s.result == "ok" ? $"握手 {s.handshake_ms} ms　│　延迟 {s.delay_ms} ms" : "握手与延迟未取得";
            string exit = !page.ExitRequested ? "未测" : row.Exit == null ? "未观测" : reveal ? row.Exit : "已观测（隐藏）";
            return $"{s.index + 1:D3}　{row.Label}　│　{Result(s.result)}\n{times}　│　出口 {exit}";
        }
        int size = Runtime.MeasurementPageSize;
        string range = page.Completed > size ? $"第 {page.Offset / size + 1} / {(page.Completed + size - 1) / size} 页\n" : "";
        MeasurementRows.Text = range + string.Join("\n\n", page.Rows.Select(Row));
    }

    private void AdoptMeasurement(Runtime.MeasurementPage? page)
    {
        if (measurement == null || page == null || !page.SameBatch(measurement) || page.Offset != measurement.Offset)
            MeasurementReveal.IsChecked = false;
        measurement = page;
        RenderMeasurementRows();
        PaintMeasurements();
    }

    // The regular snapshot tick drives progress. A late poll must not replace a
    // cancel receipt, change pages or reintroduce data after a session switch.
    private async Task PollMeasurements()
    {
        if (currentPage != "test" || measurementPending || measurement is not { Total: > 0 } previous ||
            !runtime.Running || runtime.SessionId != measurementSession) return;
        bool Current() => !measurementPending && ReferenceEquals(previous, measurement) && runtime.Running &&
            runtime.SessionId == measurementSession && !quitting;
        try
        {
            var next = await runtime.ReadMeasurements(previous.Offset);
            if (Current() && (!next.SameBatch(previous) || next.Completed != previous.Completed || next.Phase != previous.Phase))
                AdoptMeasurement(next);
        }
        catch (Exception error) when (CaptureFailure(error))
        {
            if (!Current()) return;
            AdoptMeasurement(null);
            MeasurementReceipt.Text = "无法确认当前测试。请刷新状态，或断开连接以停止测试。";
        }
    }

    private async Task<bool> ReviewMeasurement(string title, object content, string accept)
    {
        var prompt = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = title, Content = content,
            PrimaryButtonText = accept, CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close,
            PrimaryButtonStyle = ConsoleStyle("PrimaryButton"), CloseButtonStyle = ConsoleStyle("CutButton")
        };
        measurementPrompt = prompt;
        try { return await prompt.ShowAsync() == ContentDialogResult.Primary; }
        finally { measurementPrompt = null; }
    }

    private async void MeasurementClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { IsEnabled: true, Tag: string op } || measurementPending || currentPage != "test" ||
            !hadRuntime || !runtime.Running || quitting) return;
        var session = runtime.SessionId;
        bool Current() => !quitting && runtime.Running && hadRuntime && runtime.SessionId == session;
        bool Reviewed() => Current() && currentPage == "test" && CanMeasure && session == measurementSession;
        measurementPending = true;
        MeasurementReceipt.Text = "";
        PaintMeasurements();
        try
        {
            var previous = measurement;
            Runtime.MeasurementPage next;
            if (op == "begin")
            {
                if (!Reviewed() || MeasurementTarget.SelectedItem is not Choice target)
                {
                    MeasurementReceipt.Text = "请确认当前连接并选择要测试的对象。";
                    return;
                }
                string url = MeasurementUrl.Password;
                string? exit = MeasurementExit.IsChecked == true ? MeasurementExitUrl.Password : null;
                if (!Runtime.MeasurementUrl(url) || (exit != null && !Runtime.MeasurementUrl(exit)))
                {
                    MeasurementReceipt.Text = "填写有效的 HTTP(S) 地址，不含账号、密码、空格或片段，最长 1024 字节。";
                    return;
                }
                if (target.Key == "" && measurementCount is not (>= 1 and <= 256))
                {
                    MeasurementReceipt.Text = "全部测速需要 1 至 256 个代理节点。请改选单个对象。";
                    return;
                }
                var reviewed = await runtime.ReadMeasurements();
                if (!Reviewed() || MeasurementUrl.Password != url || !ReferenceEquals(MeasurementTarget.SelectedItem, target) ||
                    (MeasurementExit.IsChecked == true ? MeasurementExitUrl.Password : null) != exit) return;
                if (reviewed.Phase == "running" || (previous != null && !reviewed.SameBatch(previous)))
                {
                    AdoptMeasurement(reviewed);
                    MeasurementReceipt.Text = "测试已变化，已显示最新状态。";
                    return;
                }
                string scope = $"{target.Label}\n将访问所填测试地址，可能连接第三方或局域网并暴露出口 IP。新测试会替换上次结果。\n" +
                    (exit == null ? "不请求出口检查。" : "另授权访问所填出口检查地址。返回的出口 IP 仅在本机私下查看。");
                if (!await ReviewMeasurement("确认本次连接测速？", scope, exit == null ? "确认测速" : "授权测速和出口检查"))
                {
                    if (Current()) MeasurementReceipt.Text = "已取消，未开始测试。";
                    return;
                }
                if (!Reviewed() || !ReferenceEquals(MeasurementTarget.SelectedItem, target) || MeasurementUrl.Password != url ||
                    (MeasurementExit.IsChecked == true ? MeasurementExitUrl.Password : null) != exit) return;
                next = await runtime.BeginMeasurements(reviewed, target.Key == "" ? null : target.Key, url, exit);
                if (Current()) HideMeasurementSecrets();
            }
            else if (op == "report" && previous != null && Reviewed())
            {
                string report = await runtime.MeasurementReport(previous);
                if (!Reviewed()) return;
                var preview = new ScrollViewer { MaxHeight = 300, Content = new TextBlock
                {
                    Text = report, TextWrapping = TextWrapping.Wrap, Style = ConsoleStyle("CodeReading")
                } };
                if (!await ReviewMeasurement("脱敏报告 / 复制到系统剪贴板？", preview, "复制报告")) return;
                // Consent applies to exactly the document previewed. Revalidate
                // with the original revision after the dialog, before copying.
                if (!Reviewed() || await runtime.MeasurementReport(previous) != report || !Reviewed())
                    throw new InvalidOperationException();
                var content = new DataPackage();
                content.SetText(report);
                bool copied = Clipboard.SetContentWithOptions(content, new ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false });
                MeasurementReceipt.Text = copied ? "脱敏报告已复制。" : "无法写入剪贴板。";
                return;
            }
            else if ((op is "clear" or "cancel") && previous != null)
            {
                next = await runtime.StopMeasurements(previous, clear: op == "clear");
                if (Current()) HideMeasurementSecrets();
            }
            else if ((op is "prev" or "next") && previous != null)
            {
                int offset = previous.Offset + (op == "prev" ? -1 : 1) * Runtime.MeasurementPageSize;
                next = await runtime.ReadMeasurements(offset);
                if (!next.SameBatch(previous)) throw new InvalidOperationException();
            }
            else if (op == "status") next = await runtime.ReadMeasurements();
            else return;
            if (Current()) AdoptMeasurement(next);
        }
        catch (Exception error) when (CaptureFailure(error))
        {
            if (!Current()) return;
            AdoptMeasurement(null);
            MeasurementReceipt.Text = error switch
            {
                HttpRequestException { StatusCode: HttpStatusCode.Conflict } => "测试状态已变化。请刷新后重新确认。",
                HttpRequestException { StatusCode: HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden } => "当前连接未授权测试。",
                _ when op == "report" => "无法确认报告有效，未复制。请刷新状态。",
                _ when op == "cancel" => "未确认停止。请刷新状态，或断开连接以停止测试。",
                _ => "未确认操作。请刷新状态并核对测试地址、对象和连接。"
            };
        }
        finally
        {
            measurementPending = false;
            PaintMeasurements();
        }
    }
}
