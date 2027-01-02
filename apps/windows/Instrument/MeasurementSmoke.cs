using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    // Run through the real WinUI handlers on the existing Mixed child. No
    // external DNS, clipboard writes, system proxy, driver or elevated token.
    private async Task ExerciseMeasurements(TcpListener endpoint, string theme, string commit, string output)
    {
        var session = runtime.SessionId;
        async Task<ContentDialog> Prompt(Button action)
        {
            await ActivateReading(action);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (measurementPending && measurementPrompt == null) await Task.Delay(16, deadline.Token);
            var dialog = measurementPrompt ?? throw new InvalidDataException("Missing measurement review");
            await WaitForLayout(dialog);
            if (dialog.DefaultButton != ContentDialogButton.Close || dialog.ActualTheme != Surface.ActualTheme)
                throw new InvalidDataException("Unsafe measurement decision");
            return dialog;
        }
        async Task Settled()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (measurementPending) await Task.Delay(16, deadline.Token);
            if (session != runtime.SessionId || !runtime.Running || runtime.TunActive || guard.Active)
                throw new InvalidDataException("Manual test changed the connection");
        }
        async Task Choose(ContentDialog dialog, string text)
        {
            var decision = DialogButton(dialog, text) ?? throw new InvalidDataException("Missing measurement decision");
            await WaitForLayout(decision);
            await InvokeReading(decision);
            await Settled();
        }
        await Refresh();
        await ActivateReading(destinations["nodes"]);
        await ActivateReading(Probe);
        if (currentPage != "test" || MeasurementTarget.SelectedItem is not Choice { Key: "" } ||
            MeasurementExit.IsChecked != false || MeasurementExport.IsEnabled || endpoint.Pending())
            throw new InvalidDataException("Batch shortcut started an unreviewed test");
        MeasurementUrl.Password = "http://127.0.0.1/private?fixture=discard";
        var first = await Prompt(MeasurementBegin);
        if (first.Content is not string summary || !summary.Contains("全部代理节点") || !summary.Contains("不请求出口检查") ||
            summary.Contains("local-node") || summary.Contains("private") || summary.Contains("127.0.0.1"))
            throw new InvalidDataException("Incorrect batch review scope");
        await Choose(first, "取消");
        if (endpoint.Pending() || (await runtime.ReadMeasurements()).Phase != "idle")
            throw new InvalidDataException("Declined batch accessed a node");
        await Refresh();
        await Choose(await Prompt(MeasurementBegin), "确认测速");
        using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4)))
        using (var socket = await endpoint.AcceptTcpClientAsync(deadline.Token))
        {
            var hello = new byte[3];
            await socket.GetStream().ReadExactlyAsync(hello, deadline.Token);
            if (!hello.SequenceEqual(new byte[] { 5, 1, 0 }) || measurement is not { Phase: "running", Total: 1 } ||
                MeasurementUrl.Password.Length != 0 || !MeasurementCancel.IsEnabled)
                throw new InvalidDataException("Batch did not reach the selected SOCKS endpoint");
            await ActivateReading(MeasurementCancel);
            await Settled();
            if (await socket.GetStream().ReadAsync(hello, deadline.Token) != 0 ||
                (await runtime.ReadMeasurements()).Phase != "cancelled" || !MeasurementProgress.Text.Contains("已取消") ||
                MeasurementExport.IsEnabled) throw new InvalidDataException("Stop did not abort the in-flight probe");
        }

        using var origin = new TcpListener(IPAddress.Loopback, 0);
        origin.Start();
        var prefix = $"http://127.0.0.1:{((IPEndPoint)origin.LocalEndpoint).Port}";
        await Refresh();
        MeasurementTarget.SelectedIndex = 0;
        MeasurementUrl.Password = prefix + "/private?fixture=discard";
        MeasurementExit.IsChecked = true;
        MeasurementExitUrl.Password = prefix + "/exit";
        var prompt = await Prompt(MeasurementBegin);
        if (prompt.Content is not string consent || !consent.Contains("另授权") || consent.Contains("127.0.0.1") || origin.Pending())
            throw new InvalidDataException("Exit check lacked separate review");
        await Choose(prompt, "授权测速和出口检查");
        const string exit = "203.0.113.10";
        using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        {
            foreach (var (path, body) in new[] { ("/private?fixture=discard", ""), ("/exit", exit) })
            {
                using var client = await origin.AcceptTcpClientAsync(deadline.Token);
                var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, leaveOpen: true);
                if (await reader.ReadLineAsync(deadline.Token) != $"GET {path} HTTP/1.1")
                    throw new InvalidDataException("Unexpected probe destination");
                while (await reader.ReadLineAsync(deadline.Token) is { Length: > 0 }) { }
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"), deadline.Token);
            }
            while (measurement is { Phase: "running" })
            {
                await Task.Delay(16, deadline.Token);
                await PollMeasurements();
            }
        }
        await Refresh();
        if (measurement is not { Phase: "complete", Completed: 1, ExitRequested: true } completed ||
            completed.Rows[0].Sample is not { result: "ok", delay_ms: not null, handshake_ms: not null, exit_observed: true } ||
            !MeasurementRows.Text.Contains("成功") || !MeasurementRows.Text.Contains("延迟") || !MeasurementRows.Text.Contains("握手") ||
            MeasurementRows.Text.Contains(exit) || !MeasurementExport.IsEnabled || MeasurementExitUrl.Password.Length > 0 ||
            MeasurementExit.IsChecked == true) throw new InvalidDataException("Missing or unsafe latency results");
        MeasurementReveal.IsChecked = true;
        if (!MeasurementRows.Text.Contains(exit)) throw new InvalidDataException("Missing private exit");
        MeasurementReveal.IsChecked = false;
        if (MeasurementRows.Text.Contains(exit)) throw new InvalidDataException("Private exit remained visible");
        ScrollTo(MeasurementPanel);
        await Capture(MeasurementPanel, "measurements", theme, commit, output);
        await Refresh();
        var review = await Prompt(MeasurementExport);
        if (review.Content is not ScrollViewer { Content: TextBlock preview } || JsonNode.Parse(preview.Text) is not JsonObject report ||
            report.Count != 7 || (string?)report["kind"] != "latency" || report["samples"]?[0] is not JsonObject { Count: 5 } row ||
            (bool?)row["exit_observed"] != true || (string?)row["result"] != "ok" ||
            new[] { "revision", "name", "url", "exit_ip", "DIRECT", "127.0.0.1", "private", "fixture", exit }.Any(preview.Text.Contains))
            throw new InvalidDataException("Report was not restricted to anonymous samples");
        var cleared = await runtime.StopMeasurements(completed, clear: true);
        await Choose(review, "复制报告");
        if (cleared.Phase != "idle" || MeasurementExport.IsEnabled || MeasurementRows.Text.Length != 0 ||
            MeasurementReceipt.Text.Length == 0 || MeasurementReceipt.Text.Contains("已复制"))
            throw new InvalidDataException("Cleared report was exported");
        await ActivateReading(MeasurementRefresh);
        await Settled();
        if (measurement?.Phase != "idle" || !MeasurementProgress.Text.Contains("未测") || MeasurementClear.IsEnabled)
            throw new InvalidDataException("Cleared test retained results");
        await ActivateReading(TestTraceEntry);
        Target.Text = "192.0.2.42";
        await ClickAndWait(TraceButton);
        var trace = await runtime.Trace(Target.Text);
        if (Route.Text != ClashNext.Windows.Presentation.Trace(trace) || !TraceScope.Text.Contains("逐跳") ||
            Route.Text.Contains("local-node") || endpoint.Pending() || origin.Pending())
            throw new InvalidDataException("Routing shortcut did not explain the live decision privately");
        Target.Text = "";
        await ActivateReading(destinations["test"]);
        Console.WriteLine($"measurements/{theme}: explicit consent, batch abort and socket EOF, timed direct GET, private exit, redacted report, stale copy denied, live rule trace");
    }
}
