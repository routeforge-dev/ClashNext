using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using global::Windows.Graphics.Imaging;
using global::Windows.Storage.Streams;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private static void RecordHostMemory(string theme, string phase)
    {
        using var host = System.Diagnostics.Process.GetCurrentProcess();
        var rss = host.WorkingSet64;
        var peak = host.PeakWorkingSet64;
        if (rss <= 0 || peak < rss) throw new InvalidDataException("Invalid WinUI working set");
        Console.WriteLine($"HOST_MEMORY winui-{theme} phase={phase} rss_bytes={rss} peak_rss_bytes={peak}");
    }

    private async Task CaptureSmoke()
    {
        var args = Environment.GetCommandLineArgs();
        try
        {
            var (theme, commit, output) = (args[3], args[4], args[5]);
            if (!Regex.IsMatch(commit, "^[0-9a-f]{40}$")) throw new ArgumentException();
            await CaptureUnconfigured(theme, commit, output);
            RecordHostMemory(theme, "empty");
            await PickProfile(args[2]);
            ExerciseReadingBoundaries();
            await ExerciseSyncReview(args[2], theme, commit, output);
            await ExerciseBackupDocuments(args[2], theme, commit, output);
            await ExercisePreferenceDocuments(args[2], theme, commit, output);
            await ExerciseSourceEdit(args[2]);
            await ExerciseProfileReview(args[2], theme, commit, output);
            await ExerciseModuleLibrary(args[2]);
            await ExerciseSubscriptionSelections(args[2], theme, commit, output);
            await ExerciseSessionHealth(args[2], theme, commit, output);
            await ExercisePolicySeries(args[2], theme, commit, output);
            await ExercisePrivateRequests(theme, commit, output);
            await ExerciseManagedCopy(args[2]);
            await ExerciseManagedReadback();
            await ExerciseManagedUndo();
            await ExerciseExternalReplacement();
            await ExerciseManagedSelections();
            await ExerciseLocalCertificate(theme, commit, output);
            var original = await ReadSource();
            await ExerciseDnsSettings();
            await ExerciseLocalSettings(theme, commit, output);
            await ExerciseTunRoutes();
            await ExerciseLanAccess();
            await ExerciseLossyConversion();
            var check = await ComposeDns(ManagedPath, dns.Encode());
            if (dns.Ipv6 != false || DnsDirty || await ReadSource() != original || check.Revision == managedBase)
                throw new InvalidDataException("DNS override changed the reviewed source or was ignored");
            await ExerciseDnsQueries(theme, commit, output);
            if (DnsSave.IsEnabled || DnsUpstream.IsEnabled || DnsClear.IsEnabled || DnsExcludeSimple.IsEnabled ||
                !DnsStatus.Text.Contains("已生效") || DnsSummary != check.Summary)
                throw new InvalidDataException("Live DNS editing allowed or revision mismatch");
            await SwitchMode("direct");
            if (HeroMode.Text != "DIRECT" || !QuickSaveMode.IsEnabled || dns.Mode != null ||
                Modes.SelectedItem is not Choice { Key: "direct", Label: "直连" } || !ModeMessage.Contains("已临时切换 / 直连"))
                throw new InvalidDataException("Temporary shortcut state mismatch");
            await SwitchMode("direct", persist: true);
            if (ModeMessage != "已保存并应用 / 直连") throw new InvalidDataException("Saved mode feedback mismatch");
            await SwitchMode("rule");
            if (HeroMode.Text != "RULE" || dns.Mode != "direct" || dns.Ipv6 != false || DnsDirty ||
                ModeReading.Text != "运行 / 规则 │ 已保存 / 直连" || QuickState.Text != ModeReading.Text)
                throw new InvalidDataException("Saved and live modes must remain distinct");
            var versions = await Tool("profile", "revisions", "--state-dir", ManagedDirectory);
            if (managedBase == null || (string?)versions["last_applied"] != managedBase ||
                ManagedStatus.Text != $"托管版本 {managedBase[..12]} 已生效。")
                throw new InvalidDataException("Missing managed startup checkpoint");
            try { await ReadSource(); throw new InvalidDataException("Live editing allowed"); }
            catch (InvalidOperationException) { }
            if (!WinRT.Interop.WindowNative.GetWindowHandle(this).Equals(IntPtr.Zero) && sample != null)
            {
                Target.Text = "localhost";
                Route.Text = ClashNext.Windows.Presentation.Trace(await runtime.Trace(Target.Text));
                if (!Route.Text.EndsWith("直连", StringComparison.Ordinal) || !Status.Text.Contains("监听中")) throw new InvalidDataException();
                await SampleLoopbackTraffic();
                RecordHostMemory(theme, "loopback");
                Surface.UpdateLayout();
                if (UpRate.FontFamily.Source != BrandName.FontFamily.Source || DownRate.FontFamily.Source != BrandName.FontFamily.Source)
                    throw new InvalidDataException("Live rates kept the unsampled status typeface");
                if (Home.Visibility != Visibility.Visible || ExitDial.ActualWidth < 1 || Run.ActualWidth < 1 ||
                    West.Children.Count != 4 || East.Children.Count != 4 ||
                    West.Children.Concat(East.Children).OfType<Button>().Any(b => b.ActualWidth <= 0 || !b.IsEnabled))
                    throw new InvalidDataException("Overview missing its dial, connection control or data wings");
                AssertOverviewLayout();
                await Capture(Surface, "console", theme, commit, output);
                await ExerciseTrayReopen(theme, commit, output);
                AssertTrayPresentation("已连接 │ 仅本地端口");
                await ExerciseTrayRefresh(theme);
                await ExerciseTrayRouting(theme);
                tray.OpenConsole();
                await ExerciseDailyDashboard(theme, commit, output);
                await CaptureOverviewWidths(theme, commit, output);
                // ExitCard can already be stacked before the HWND has processed the resize.
                // Wait for the actual client area AND its arranged XAML toolbar, in the same units.
                double oldWidth = Surface.ActualWidth;
                AppWindow.Resize(new global::Windows.Graphics.SizeInt32(500, 720));
                bool CompactReady()
                {
                    Surface.UpdateLayout();
                    double client = AppWindow.ClientSize.Width / Surface.XamlRoot.RasterizationScale;
                    return client > 0 && client < 720 && Surface.ActualWidth < oldWidth &&
                        Math.Abs(Surface.ActualWidth - client) <= 1 && RailTrack.ActualWidth == 0 &&
                        Grid.GetRow(ExitCard) == 3 && Grid.GetRow(QuickReadings) == 1 &&
                        QuickReadings.TransformToVisual(ActionViewport).TransformPoint(default).Y >= ActionViewport.ActualHeight - 0.5;
                }
                for (int i = 0; i < 30 && !CompactReady(); i++) await Task.Delay(100);
                if (!CompactReady()) throw new InvalidDataException($"Compact dashboard did not reflow: {oldWidth} → {Surface.ActualWidth} DIP, toolbar row {Grid.GetRow(QuickReadings)}");
                var appearance = QuickAppearance.TransformToVisual(Surface).TransformPoint(default);
                var status = QuickState.TransformToVisual(Surface).TransformPoint(default);
                if (Grid.GetRow(QuickReadings) != 1 || QuickState.ActualWidth <= 0 || QuickAppearance.ActualWidth <= 0 ||
                    status.X < 0 || status.X + QuickState.ActualWidth > appearance.X ||
                    appearance.X + QuickAppearance.ActualWidth > Surface.ActualWidth + 0.5 ||
                    status.Y < 0 || status.Y + QuickState.ActualHeight > Surface.ActualHeight + 0.5 ||
                    appearance.Y < 0 || appearance.Y + QuickAppearance.ActualHeight > Surface.ActualHeight + 0.5 ||
                    QuickAppearance.Children.OfType<RadioButton>().Any(b => b.ActualWidth <= 0))
                    throw new InvalidDataException("Compact toolbar clipped the active state or theme control");
                AssertOverviewLayout();
                await Capture(Surface, "compact", theme, commit, output, AppWindow.Size.Width, AppWindow.Size.Height);
                var listener = Status.TransformToVisual(Scroller).TransformPoint(default);
                if (listener.Y < 0 || listener.Y + Status.ActualHeight > Scroller.ActualHeight + 0.5 ||
                    Status.IsTextTrimmed || QuickState.IsTextTrimmed || QuickState.Text != ModeReading.Text ||
                    QuickState.ActualHeight > QuickState.FontSize * 2 || QuickScope.Text != CoreState.Text ||
                    QuickUp.Text != "↑ " + UpRate.Text || QuickDown.Text != "↓ " + DownRate.Text ||
                    QuickTraffic.ActualHeight > QuickTraffic.FontSize * 2 || ActionViewport.ScrollableWidth > 0.5)
                    throw new InvalidDataException($"Clipped compact listener or dock: bottom={listener.Y + Status.ActualHeight}/{Scroller.ActualHeight}, modes={QuickState.ActualHeight}, rates={QuickTraffic.ActualHeight}");
                Console.WriteLine($"compact-dock/{theme}: listener and tools visible; rates and saved vs live modes fit on two lines");
                Scroller.ChangeView(null, Scroller.ScrollableHeight, null, true);
                for (int i = 0; i < 30 && Scroller.VerticalOffset + 1 < Scroller.ScrollableHeight; i++) await Task.Delay(30);
                Surface.UpdateLayout();
                if (Scroller.VerticalOffset < 1 || Scroller.VerticalOffset + 1 < Scroller.ScrollableHeight)
                    throw new InvalidDataException("Compact dashboard cannot reach the final panel above the dock");
                await CaptureKernelBlock(theme, commit, output);
                // Keep the DNS, rule and traffic captures on their original session.
                await ResizeCaptureWindow(1160, 820);
                await ExerciseTraySession(theme, commit, output);
                RecordHostMemory(theme, "after-tray");
            }
            else throw new InvalidOperationException();
        }
        catch (Exception error) { Console.Error.WriteLine(error); Environment.ExitCode = 1; }
        finally { runtime.Dispose(); CloseSubscriptions(); DisposeTrayIcon(); quitting = true; Application.Current.Exit(); }
    }

    private async Task StartSelectionFixture()
    {
        await StartVerified(true);
        // GLOBAL precedes profile groups. MATCH in this fixture targets Local.
        Groups.SelectedItem = Groups.Items.OfType<Choice>().Single(group => group.Key == "Local");
    }

    private async Task ExpectMember(string key)
    {
        if (!SaveMemberButton.IsEnabled || ClearMembersButton.IsEnabled)
            throw new InvalidDataException("Unexpected online selection controls");
        if (Groups.SelectedItem is not Choice { Key: "Local" } || Members.SelectedItem is not Choice member || member.Key != key)
            throw new InvalidDataException($"Local group did not display {key}");
        if ((string?)(await runtime.Trace("localhost"))["final_action"] != key.ToLowerInvariant())
            throw new InvalidDataException($"Live rule did not route to {key}");
    }

    private async Task PinMember(string key)
    {
        Members.SelectedItem = Members.Items.OfType<Choice>().Single(member => member.Key == key);
        await SaveSelectedMember();
        if (!SelectionNote.Text.Contains("已保存")) throw new InvalidDataException("Selection not confirmed");
        await ExpectMember(key);
    }

    private async Task ExerciseSubscriptionSelections(string fixture, string theme, string commit, string output)
    {
        OpenPage(3);
        string source = await ReadSource();
        var now = DateTimeOffset.UtcNow;
        static Task<bool> Approve(string summary) => Task.FromResult(summary.Contains("订阅") && summary.Contains("来源：") &&
            summary.Contains("原文对照：") && (summary.Contains("首处差异：") || summary.Contains("原文一致")) &&
            !summary.Contains("private-account") && !summary.Contains("# refresh"));
        HttpResponseMessage Response(string body)
        {
            var response = new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent(StrictUtf8.GetBytes(body)) };
            response.Headers.TryAddWithoutValidation("Subscription-Userinfo", "total=1024;upload=256;download=512;note=private-account");
            return response;
        }
        void Add(string address)
        {
            SourceUrl.Password = address;
            AddSourceClick(AddSource, null!);
            if (SourceUrl.Password != "" || SubscriptionNotice.Text.Contains("private-account")) throw new InvalidDataException("Unsafe address input");
        }
        foreach (var address in new[] { "http://subscription.invalid/", "https://private-account@subscription.invalid/",
            "https://@subscription.invalid/", "https://subscription.invalid/#private-account", "https://subscription.invalid/#" }) Add(address);
        Add("https://subscription.invalid/" + new string('x', 8193));
        if (subscriptions.Count != 0) throw new InvalidDataException("Unsafe subscription URL accepted");
        const string prefix = "https://subscription.invalid/profile?private-account=";
        Add(prefix + "first");
        Add(prefix + "second");
        Add(prefix + "first");
        if (subscriptions.Count != 2 || SubscriptionList.SelectedIndex != 0 || AutomaticSource.IsChecked != false ||
            subscriptions.Any(s => s.SessionOnly || s.Current.Automatic) || SubscriptionList.Items.Cast<string>().Any(s => s.Contains("private-account")))
            throw new InvalidDataException("Subscription isolation or default consent missing");
        var first = subscriptions[0];
        var second = subscriptions[1];
        var pending = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        int started = 0;
        Task<HttpResponseMessage> Delayed(System.Threading.CancellationToken _) { started++; return pending.Task; }
        Task<HttpResponseMessage> Count(System.Threading.CancellationToken _) { started++; return Task.FromResult(Response(source)); }
        SetForeground(true);
        await CheckDueSubscriptions(now, Count);
        AutomaticSource.IsChecked = true;
        AutomaticSourceClick(AutomaticSource, null!);
        SetForeground(false);
        await CheckDueSubscriptions(now, Count);
        if (started != 0 || first.Current.Attempt != null) throw new InvalidDataException("Refresh without foreground consent");
        SetForeground(true);
        var fetch = CheckDueSubscriptions(now, Delayed);
        await CheckDueSubscriptions(now.AddHours(1), Count);
        SubscriptionList.SelectedIndex = 1;
        pending.SetResult(Response(source));
        await fetch;
        if (started != 1 || first.Current.Candidate == null || first.Current.Confirmed != null || second.Current.Candidate != null ||
            SelectedSource != second || profilePath != fixture || runtime.Running || ReviewCandidate.IsEnabled || Usage.Visibility != Visibility.Collapsed)
            throw new InvalidDataException("Late fetch changed selected profile or crossed sources");
        SubscriptionList.SelectedIndex = 0;
        if (!ReviewCandidate.IsEnabled || Usage.Value != 75 || SubscriptionInfo.Text.Contains("private-account") ||
            await ReviewSubscription("candidate", _ => Task.FromResult(false)) ||
            await ReviewSubscription("candidate", _ => { SubscriptionList.SelectedIndex = 1; return Task.FromResult(true); }) ||
            first.Current.Confirmed != null || profilePath != fixture) throw new InvalidDataException("Stale or cancelled review adopted");
        SubscriptionList.SelectedIndex = 0;
        if (!await ReviewSubscription("candidate", Approve) || first.Current.Applied != null || first.Current.Candidate != null ||
            first.Current.Confirmed?.Hash != reviewedHash || await ReadSource() != source) throw new InvalidDataException("Subscription review not adopted");
        await CheckDueSubscriptions(now.AddMinutes(59), Count);
        if (started != 1) throw new InvalidDataException("Subscription schedule not throttled");
        await CheckDueSubscriptions(now.AddHours(1), Count);
        if (started != 2 || first.Current.Candidate != null || first.Current.Confirmed?.Hash != reviewedHash)
            throw new InvalidDataException("Unchanged hourly refresh replaced the review");
        now = now.AddHours(1);
        OpenPage(1);
        await StartSelectionFixture();
        await PinMember("REJECT");
        var applied = first.Current.Applied ?? throw new InvalidDataException("Missing startup checkpoint");
        var session = runtime.SessionId;
        await RefreshSubscription(first, now, _ => Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.Redirect)));
        if (first.Current.Health != SubscriptionSource.Result.Network || first.Current.Applied != applied || !runtime.Running ||
            !Fetch.IsEnabled || ReviewConfirmed.IsEnabled) throw new InvalidDataException("Redirect changed live subscription");
        var tooLarge = Response(source);
        tooLarge.Content.Headers.ContentLength = 8388609;
        await RefreshSubscription(first, now, _ => Task.FromResult(tooLarge));
        if (first.Current.Health != SubscriptionSource.Result.Invalid || first.Current.Candidate != null)
            throw new InvalidDataException("Oversized subscription accepted");
        await RefreshSubscription(first, now, _ => Task.FromResult(Response("invalid: [")));
        if (first.Current.Health != SubscriptionSource.Result.Invalid || first.Current.Candidate != null || first.Current.Applied != applied ||
            first.Current.Confirmed != applied || !runtime.Running || runtime.SessionId != session || (string)Fetch.Content != "重试刷新")
            throw new InvalidDataException("Invalid response damaged checkpoint or live proxy");
        await ExpectMember("REJECT");
        async Task Import(int index, string body)
        {
            SubscriptionList.SelectedIndex = index;
            await RefreshSubscription(subscriptions[index], now, _ => Task.FromResult(Response(body)));
            if (!await ReviewSubscription("candidate", Approve) || await ReadSource() != body)
                throw new InvalidDataException("Subscription not adopted");
        }
        var file = Directory.EnumerateFiles(smokeDirectory, "selection-*.json").Single();
        var saved = await File.ReadAllBytesAsync(file);
        await File.WriteAllTextAsync(file, "{");
        Members.SelectedItem = Members.Items.OfType<Choice>().Single(member => member.Key == "DIRECT");
        await SaveSelectedMember();
        if (!SelectionNote.Text.Contains("未能确认") || SelectionNote.Text.Contains("已保存") ||
            await File.ReadAllTextAsync(file) != "{") throw new InvalidDataException("Failed save reported success or replaced broken data");
        await File.WriteAllBytesAsync(file, saved);
        await ExpectMember("REJECT");
        await TrayMember("Local", "DIRECT");
        await ExpectMember("DIRECT");
        await StopConnection();

        if (!await PreviewEdit(source, source + "\n# edit\n", _ => Task.FromResult(true)))
            throw new InvalidDataException("Subscription edit not adopted");
        await StartSelectionFixture();
        await ExpectMember("DIRECT");
        await PinMember("DIRECT");
        await StopConnection();
        var refreshed = source + "\n# refresh\n";
        if (!File.Exists(first.FileFor(applied))) throw new InvalidDataException("Editing released last usable subscription");
        await Import(0, refreshed);
        await StartSelectionFixture();
        await ExpectMember("REJECT");
        await ChangeCapture(() => Task.FromResult(true));
        if (CaptureReading != true) throw new InvalidDataException("Subscription capture did not start");
        await StopConnection();
        await Import(1, refreshed);
        await StartSelectionFixture();
        if (CaptureReading != false || requestGrant != null) throw new InvalidDataException("Subscription inherited capture");
        await ExpectMember("DIRECT");
        await StopConnection();
        applied = first.Current.Applied ?? throw new InvalidDataException("Missing refreshed checkpoint");
        var unavailable = refreshed.Replace("DIRECT, REJECT", "DIRECT");
        await Import(0, unavailable);
        try { await StartVerified(true); throw new InvalidDataException("Unavailable saved member silently ignored"); }
        catch (EndOfStreamException) { }
        OpenPage(3);
        if (!first.Current.StartFailed || first.Current.Applied != applied || first.Current.Confirmed == applied ||
            !ReviewApplied.IsEnabled || runtime.Running || second.Current.StartFailed || !SubscriptionVersions.Text.Contains("应用失败"))
            throw new InvalidDataException("Failed start rotated the recovery copy");
        await RefreshSubscription(first, now, _ => Task.FromResult(Response(source)));
        var preserved = first.Current.Candidate ?? throw new InvalidDataException("Missing candidate");
        var pendingFile = first.FileFor(preserved);
        await File.WriteAllTextAsync(pendingFile, refreshed, StrictUtf8);
        if (await ReviewSubscription("candidate", Approve) || first.Current.Applied != applied || await ReadSource() != unavailable)
            throw new InvalidDataException("Replaced candidate adopted");
        await File.WriteAllTextAsync(pendingFile, source, StrictUtf8);
        await CheckDueSubscriptions(now.AddHours(1), Count);
        if (started != 2) throw new InvalidDataException("Automatic refresh replaced an unreviewed candidate");
        await RefreshSubscription(first, now, _ => Task.FromException<HttpResponseMessage>(new HttpRequestException("private-account")));
        if (first.Current.Candidate != preserved || SubscriptionHealth.Text.Contains("private-account") ||
            first.Current.Applied != applied || first.Current.Health != SubscriptionSource.Result.Network)
            throw new InvalidDataException("Failed retry discarded candidate or leaked diagnostics");
        Surface.UpdateLayout();
        SubscriptionPanel.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false, VerticalAlignmentRatio = 0 });
        await Capture(SubscriptionPanel, "subscriptions", theme, commit, output);
        if (!await ReviewSubscription("applied", Approve) || await ReadSource() != refreshed || runtime.Running || first.Current.Candidate != preserved)
            throw new InvalidDataException("Offline recovery did not restore the verified bytes");
        OpenPage(1);
        await StartSelectionFixture();
        await ExpectMember("REJECT");
        await StopConnection();
        await Import(0, unavailable);
        await ClearSelectedMembers(() => Task.FromResult(true));
        if (!SelectionNote.Text.Contains("已清除")) throw new InvalidDataException("Could not clear unavailable member offline");
        await StartSelectionFixture();
        await ExpectMember("DIRECT");
        await StopConnection();
        if (!await Preview(fixture, confirm: _ => Task.FromResult(true))) throw new InvalidDataException("Fixture not restored");
        var checkpoint = first.Current.Applied;
        subscriptions.Clear();
        LoadSubscriptions();
        if (subscriptions.Count != 2 || !subscriptions[0].Current.Automatic || subscriptions[1].Current.Automatic ||
            subscriptions[0].Current.Applied != checkpoint || subscriptions[1].Current.Applied != second.Current.Applied ||
            !await ReviewSubscription("confirmed", Approve) || await ReadSource() != unavailable)
            throw new InvalidDataException("Private subscription index did not round trip");
        foreach (string fileName in Directory.EnumerateFiles(SubscriptionRoot, "*", SearchOption.AllDirectories))
            if (System.Text.Encoding.UTF8.GetString(await File.ReadAllBytesAsync(fileName)).Contains("private-account"))
                throw new InvalidDataException("Unprotected subscription address");
        pending = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var removed = subscriptions[0];
        var late = RefreshSubscription(removed, now, Delayed);
        RemoveSubscription(removed);
        pending.SetResult(Response(source));
        await late;
        if (subscriptions.Count != 1 || SelectedSource?.Current.Applied != second.Current.Applied ||
            adoptedSubscription != null || await ReadSource() != unavailable || removed.Current.Candidate != null)
            throw new InvalidDataException("Removal disturbed the session copy or accepted late bytes");
        RemoveSubscription(subscriptions[0]);
        if (Directory.EnumerateFiles(SubscriptionRoot, "*", SearchOption.AllDirectories).Any() ||
            !await Preview(fixture, confirm: _ => Task.FromResult(true))) throw new InvalidDataException("Subscription cleanup failed");
        Console.WriteLine($"subscription-recovery/{theme}: private sources, foreground throttle, stale review, live retry, selection failure, rollback, reload and removal passed");
    }

    private async Task ExerciseSessionHealth(string fixture, string theme, string commit, string output)
    {
        OpenPage(5);
        await ActivateReading(PeriodicEntry);
        if (currentPage != "test" || TestPage.Visibility != Visibility.Visible || BlockChange.IsEnabled ||
            PeriodicChange.Visibility != Visibility.Collapsed) throw new InvalidDataException("Offline test shortcut");
        static Task<bool> Yes(string _) => Task.FromResult(true);
        if (ClashNext.Windows.Runtime.HealthProbes(new System.Text.Json.Nodes.JsonObject()) != null || !PeriodicStart.IsEnabled)
            throw new InvalidDataException("Legacy health capability or initial controls");
        await Action(() => StartPeriodic(Yes));
        if (runtime.Running || !PeriodicStatus.Text.Contains("不可用")) throw new InvalidDataException("Select-only probe grant accepted");

        using var endpoint = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        endpoint.Start();
        var port = ((System.Net.IPEndPoint)endpoint.LocalEndpoint).Port;
        string profile = "mode: rule\nsniffer: {enable: true, protocols: [tls, http]}\n" +
            $"dns: {{enable: true, listen: '127.0.0.1:0', enhanced-mode: redir-host, nameserver: ['127.0.0.1:{port}']}}\n" +
            $"proxies:\n  - {{name: local-node, type: socks5, server: 127.0.0.1, port: {port}}}\n" +
            $"proxy-groups:\n  - {{name: auto, type: url-test, proxies: [local-node], url: 'http://127.0.0.1:{port}/health', interval: 60}}\n" +
            "rules:\n  - MATCH,auto\n";
        if (!await PreviewEdit(await ReadSource(), profile, Yes)) throw new InvalidDataException("Health profile not reviewed");
        bool reviewed = false;
        await Action(() => StartPeriodic(summary =>
        {
            reviewed = summary.Contains("300 秒") && summary.Contains("第三方") && summary.Contains("局域网") &&
                summary.Contains("本次") && summary.Contains("Smart") && !summary.Contains("127.0.0.1");
            return Task.FromResult(false);
        }));
        if (!reviewed || runtime.Running || endpoint.Pending()) throw new InvalidDataException("Cancelled grant contacted endpoint");
        await Action(() => StartPeriodic(async _ => { await Preview(fixture, confirm: Yes); return true; }));
        if (runtime.Running || endpoint.Pending() || profilePath != fixture || !PeriodicStatus.Text.Contains("已变化"))
            throw new InvalidDataException("Stale probe consent used");
        if (!await PreviewEdit(await ReadSource(), profile, Yes)) throw new InvalidDataException("Health profile not restored");
        await Action(() => StartPeriodic(Yes));
        if (!runtime.Running || runtime.TunActive || guard.Active || ClashNext.Windows.Runtime.HealthProbes(sample) != true ||
            !PeriodicStatus.Text.Contains("已开启") || !PeriodicStop.IsEnabled || PeriodicStop.Visibility != Visibility.Visible)
            throw new InvalidDataException("Missing live session health receipt");
        using var child = System.Diagnostics.Process.GetProcessById(runtime.Pid);
        using var timeout = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var probe = await endpoint.AcceptTcpClientAsync(timeout.Token);
        var hello = new byte[3];
        await probe.GetStream().ReadExactlyAsync(hello, timeout.Token);
        if (!hello.SequenceEqual(new byte[] { 5, 1, 0 })) throw new InvalidDataException("No immediate group probe");
        PeriodicPanel.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false, VerticalAlignmentRatio = 0 });
        await Capture(PeriodicPanel, "session-health", theme, commit, output);
        await Action(StopConnection);
        if (runtime.Running || !child.HasExited || PeriodicStop.Visibility != Visibility.Collapsed)
            throw new InvalidDataException("Revocation left the probe process alive");
        DnsListen.IsChecked = true;
        await StartVerified(true);
        if (ClashNext.Windows.Runtime.HealthProbes(sample) != false || endpoint.Pending() || !PeriodicStatus.Text.Contains("未开启"))
            throw new InvalidDataException("Ordinary reconnect inherited probe consent");
        await ActivateReading(destinations["nodes"]);
        await ActivateReading(MapViewTab);
        if (NodeCards.Children.Count != 1) throw new InvalidDataException("Loopback node missing from exit map");
        await ActivateReading((Button)NodeCards.Children[0]);
        if (!InventoryReading.Text.Contains("成功率 EWMA 未采样") || !InventoryReading.Text.Contains("掉线 未采样") ||
            InventoryName.Text.Contains("local-node") || !InventoryReading.Text.Contains("未核验"))
            throw new InvalidDataException("Unprobed loopback node or alias displayed as measured");
        await Capture(Surface, "nodes", theme, commit, output);
        await ActivateReading(GridViewTab);
        await ExerciseNetworkControls(endpoint, theme, commit, output);
        await ExerciseMeasurements(endpoint, theme, commit, output);
        await StopConnection();
        if (measurement != null || MeasurementTarget.Items.Count != 0 || MeasurementRows.Text.Length != 0 || MeasurementExport.IsEnabled)
            throw new InvalidDataException("Disconnected session retained measurement data");
        if (!await Preview(fixture, confirm: Yes)) throw new InvalidDataException("Health fixture not restored");
        Console.WriteLine($"session-health/{theme}: missing capability, empty group, cancel, stale grant, loopback probe, revoke and reconnect passed");
    }

    private async Task ExercisePrivateRequests(string theme, string commit, string output)
    {
        static Task<bool> Yes() => Task.FromResult(true);
        static Task<bool> Unexpected() => throw new InvalidDataException("Stopping capture required confirmation");
        void RequireCleared()
        {
            if (requestGrant != null || recentRequests.Length != 0 || RequestRows.Items.Count != 0 ||
                RequestDetail.Text != "" || RequestCount.Text != "" || RequestResults.Visibility != Visibility.Collapsed ||
                StatusFilter.SelectedIndex != 0 || ProtocolFilter.SelectedIndex != 0 || sample?["requests"] != null)
                throw new InvalidDataException("Request history or filters survived stop");
        }
        OpenPage(2);
        RequestTab.IsChecked = true;
        if (CaptureButton.IsEnabled || RequestPane.Visibility != Visibility.Visible || SessionPane.Visibility != Visibility.Collapsed)
            throw new InvalidDataException("Disconnected request controls");
        await StartVerified(true);
        if (CaptureReading != false || !CaptureButton.IsEnabled || runtime.TunActive || guard.Active)
            throw new InvalidDataException("Capture not opt-in or fixture not isolated");
        await ChangeCapture(() => Task.FromResult(false));
        if (CaptureReading != false || requestGrant != null) throw new InvalidDataException("Cancelled capture started");

        using var origin = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        origin.Start();
        var proxy = System.Net.IPEndPoint.Parse(runtime.Listener!);
        async Task Exchange(int? status, bool inspectPending = false)
        {
            using var deadline = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(6));
            var token = deadline.Token;
            using var client = new System.Net.Sockets.TcpClient();
            await client.ConnectAsync(proxy.Address, proxy.Port, token);
            using var stream = client.GetStream();
            var target = origin.LocalEndpoint;
            if (status == null)
            {
                await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"), token);
                // One TLS ClientHello carrying an SNI marker. No certificate, DNS or remote server.
                byte[] hello = [0x16, 3, 1, 0, 70, 1, 0, 0, 66, 3, 3, ..new byte[32], 0, 0, 2, 0x13, 1, 1, 0,
                    0, 23, 0, 0, 0, 19, 0, 17, 0, 0, 14, ..System.Text.Encoding.ASCII.GetBytes("secret.invalid")];
                await stream.WriteAsync(hello, token);
                using var tunnel = await origin.AcceptTcpClientAsync(token);
                await tunnel.GetStream().ReadExactlyAsync(new byte[hello.Length], token);
                return;
            }
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(
                $"GET http://{target}/secret-path?secret-query HTTP/1.1\r\nHost: {target}\r\nUser-Agent: secret-agent\r\nX-Test: secret-header\r\nConnection: close\r\n\r\n"), token);
            using (var peer = await origin.AcceptTcpClientAsync(token))
            {
                using var upstream = peer.GetStream();
                using var reader = new StreamReader(upstream, leaveOpen: true);
                while (await reader.ReadLineAsync(token) is { Length: > 0 }) { }
                if (inspectPending)
                {
                    await Refresh();
                    StatusFilter.SelectedIndex = 2;
                    if (RequestRows.Items.Count != 1 || !RequestDetail.Text.Contains("未观测") || !CaptureScope.Text.Contains("不代表失败"))
                        throw new InvalidDataException("Pending request not distinguished");
                    StatusFilter.SelectedIndex = 1;
                    if (RequestRows.Items.Count != 0 || RequestDetail.Text != "") throw new InvalidDataException("Pending marked as error");
                }
                await upstream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 {status} Test\r\nContent-Length: 11\r\nConnection: close\r\n\r\nsecret-body"), token);
            }
            await stream.CopyToAsync(Stream.Null, token);
        }

        await Exchange(200);
        var off = await runtime.Snapshot();
        if ((bool?)off["capabilities"]?["requests"] != false || off["requests"] != null)
            throw new InvalidDataException("Captured traffic before confirmation");
        var priorSettings = await File.ReadAllBytesAsync(DnsFile);
        var session = runtime.SessionId;
        await ChangeCapture(Yes);
        if (CaptureReading != true || RequestResults.Visibility != Visibility.Visible || RequestRows.Items.Count != 0 ||
            (string)CaptureButton.Content != "停止并清空") throw new InvalidDataException("Empty capture readback");
        await Exchange(399);
        await Exchange(400, inspectPending: true);
        await Exchange(null);
        await Refresh();
        if (RequestRows.Items.Count != 1 || RequestRows.SelectedItem is not RequestSummary { Status: 400, Method: "GET", Upload: > 0, Download: > 0 } ||
            !RequestDetail.Text.Contains("HTTP 错误 400 · 请求无效") || !RequestDetail.Text.Contains("连接 #") ||
            !RequestDetail.Text.Contains("MATCH[0]") || !RequestDetail.Text.Contains("DIRECT → GROUP-"))
            throw new InvalidDataException("Request detail did not show observed route and status");
        ProtocolFilter.SelectedIndex = 2;
        if (RequestRows.Items.Count != 0 || RequestDetail.Text != "") throw new InvalidDataException("Combined filter leaked HTTP");
        StatusFilter.SelectedIndex = 2;
        if (RequestRows.Items.Count != 1 || RequestRows.SelectedItem is not RequestSummary { Protocol: "HTTPS", Status: null })
            throw new InvalidDataException("Missing HTTPS without status");
        ProtocolFilter.SelectedIndex = 1;
        if (RequestRows.Items.Count != 0) throw new InvalidDataException("Pending status was not refreshed");
        StatusFilter.SelectedIndex = 3;
        if (RequestRows.Items.Count != 1 || !RequestDetail.Text.Contains("已观测 399")) throw new InvalidDataException("Normal status filter");
        ProtocolFilter.SelectedIndex = StatusFilter.SelectedIndex = 0;
        var raw = (await runtime.Snapshot())["requests"]!.AsArray();
        var serialized = raw.ToJsonString();
        if (raw.Count != 3 || RequestRows.Items.Count != 3 || sample?["requests"] != null ||
            RequestRows.Items[0] is not RequestSummary { Protocol: "HTTPS" } ||
            serialized.Contains("secret") || serialized.Contains("127.0.0.1") || serialized.Contains("Local") ||
            recentRequests.Any(r => (r.Label + r.Details).Contains("secret")))
            throw new InvalidDataException("Unsafe request display or snapshot");
        var unsafeRow = raw[0]!.AsObject();
        unsafeRow["rule"] = "secret.invalid[1]";
        unsafeRow["method"] = "secret";
        unsafeRow["chains"] = new System.Text.Json.Nodes.JsonArray("NODE-secret", "secret.invalid");
        void CheckReason(ulong? status, string? failure, string? expected)
        {
            unsafeRow["status"] = status;
            unsafeRow["failure"] = failure;
            var safe = RequestSummary.Read(unsafeRow) ?? throw new InvalidDataException();
            if (safe.Reason != expected || (safe.Label + safe.Details).Contains("secret") || safe.Details.Contains("upstream_") ||
                (expected != null && !safe.Details.Contains(expected)) || safe.Matches(0, 1) != (status >= 400) ||
                safe.Matches(0, 2) != (status == null)) throw new InvalidDataException("Unsafe or ambiguous request reason");
        }
        CheckReason(null, null, null);
        CheckReason(null, "upstream_reset secret.invalid", null);
        CheckReason(null, "upstream_reset", "上游连接重置");
        CheckReason(null, "upstream_timeout", "上游连接超时");
        CheckReason(null, "upstream_io", "上游传输错误");
        CheckReason(200, "upstream_io", null);
        CheckReason(404, "upstream_timeout", "未找到");
        CheckReason(418, "secret", "客户端请求错误");
        CheckReason(599, null, "服务端错误");
        Console.WriteLine($"request-reasons/{theme}: HTTP 400/404, transport allowlist, redaction and unobserved filters passed");
        await ExerciseRuleDrill(true);
        RequestRows.SelectedIndex = 1;
        await Capture(Surface, "requests", theme, commit, output);
        Console.WriteLine($"request-layout/{theme}: selected HTTP error captured");
        ProtocolFilter.SelectedIndex = StatusFilter.SelectedIndex = 1;
        await ChangeCapture(Unexpected);
        RequireCleared();
        if (CaptureReading != false || runtime.SessionId != session || (await runtime.Snapshot())["requests"] != null ||
            !priorSettings.SequenceEqual(await File.ReadAllBytesAsync(DnsFile))) throw new InvalidDataException("Capture stop changed the session");
        await ChangeCapture(Yes);
        if (CaptureReading != true || RequestRows.Items.Count != 0) throw new InvalidDataException("Reauthorization revived history");
        await Exchange(200);
        await Refresh();
        if (RequestRows.Items.Count != 1) throw new InvalidDataException("Missing fresh traffic");
        // No UI toggle: a newer snapshot must revoke a previously confirmed grant on its own.
        await runtime.SetRequestCapture(session, false);
        await Refresh();
        RequireCleared();
        if (CaptureReading != false || (string)CaptureButton.Content != "本次开启") throw new InvalidDataException("Ignored runtime stop");
        await ChangeCapture(Yes);
        await Exchange(200);
        await Refresh();
        await ExerciseRequestLayout(theme);
        OpenPage(0);
        var dailyBefore = (await runtime.Snapshot())["traffic"]?["daily"] ?? throw new InvalidDataException("Missing daily traffic");
        if ((bool?)dailyBefore["persisted"] != true || (ulong?)dailyBefore["downloaded"] is not > 0 ||
            !dailyBefore["routes"]!.AsArray().Any(row => (ulong?)row?["downloaded"] > 0))
            throw new InvalidDataException("No persisted distribution for real HTTP traffic");
        using var child = System.Diagnostics.Process.GetProcessById(runtime.Pid);
        _ = child.SafeHandle; // Retain the exit code across the host's Dispose.
        await StopConnection();
        RequireCleared();
        if (!child.HasExited || child.ExitCode != 0) throw new InvalidDataException("History writer did not exit cleanly");
        await StartVerified(true);
        if (CaptureReading != false) throw new InvalidDataException("Restart inherited consent");
        var restored = (await runtime.Snapshot())["traffic"]!;
        var saved = restored["daily"]!["days"]!.AsArray().Single(day => (string?)day?["date"] == (string?)dailyBefore["date"]);
        if ((ulong?)restored["bytes_downloaded"] != 0 || (ulong)saved!["downloaded"]! < (ulong)dailyBefore["downloaded"]!)
            throw new InvalidDataException("Daily traffic reset or leaked into the new session counters");
        await ChangeCapture(async () =>
        {
            await StopConnection();
            await StartVerified(true);
            return true;
        });
        if (requestGrant != null || (bool?)(await runtime.Snapshot())["capabilities"]?["requests"] != false)
            throw new InvalidDataException("Late confirmation applied to another child");
        await StopConnection();
        Console.WriteLine($"private-requests/{theme}: consent, 399/400, HTTPS, unanswered, anonymized details, stop and stale confirmation passed");
    }

    private async Task ExerciseRequestLayout(string theme)
    {
        // The hosted desktop caps the physical window at its display bounds. Exercise
        // the real XAML layout in DIPs, independently of display size and DPI scaling.
        var original = Surface.Width;
        async Task Resize(double width)
        {
            Surface.Width = width;
            Surface.UpdateLayout();
            for (int i = 0; i < 30 && Math.Abs(Surface.ActualWidth - width) > 0.5; i++) await Task.Delay(50);
            if (Math.Abs(Surface.ActualWidth - width) > 0.5)
                throw new InvalidDataException($"Requested {width} DIP but laid out {Surface.ActualWidth} DIP");
        }

        // Cross the 900 DIP content boundary in both directions with a real HTTP summary.
        // Keep the initial capture and the immediate stop/re-authorize sequence above intact.
        foreach (int width in new[] { 1440, 1280, 1180, 1084, 1083, 1024, 1016, 1015, 900, 500, 1084 })
        {
            await Resize(width);
            ProtocolFilter.SelectedIndex = 2;
            Surface.UpdateLayout();
            if (RequestRows.Items.Count != 0 || RequestDetail.Text != "" || RequestGrid.Visibility != Visibility.Collapsed ||
                RequestCount.Text != "没有符合筛选条件的请求。")
                throw new InvalidDataException($"Empty HTTPS filter retained an HTTP detail at {width} DIP");
            ProtocolFilter.SelectedIndex = 0;
            Surface.UpdateLayout();
            var detail = RequestDetail.TransformToVisual(RequestRows).TransformPoint(default);
            bool split = width >= 1016; // 116 DIP rail plus 900 DIP content
            if (RequestGrid.Visibility != Visibility.Visible ||
                RequestRows.SelectedItem is not RequestSummary { Protocol: "HTTP" } row || RequestDetail.Text != row.Details ||
                RequestRows.ActualWidth <= 0 || RequestRows.ActualHeight <= 0 || RequestDetail.ActualWidth <= 0 ||
                (split ? detail.X < RequestRows.ActualWidth : detail.Y < RequestRows.ActualHeight))
                throw new InvalidDataException($"Request selection or layout lost at {width} DIP");
        }
        Surface.Width = original;
        Surface.UpdateLayout();
        Console.WriteLine($"request-layout/{theme}: live filter, selection and list/detail bounds across 900 DIP passed");
    }

    private async Task ExerciseTrayRefresh(string theme)
    {
        var expander = (Expander)tray.Root.FindName("MemberExpander");
        expander.IsExpanded = true;
        var choices = (StackPanel)expander.Content;
        if (choices.Children.FirstOrDefault() is not Button member) throw new InvalidDataException("No tray member for live group");
        for (int i = 0; i < 30 && (!member.IsLoaded || member.ActualWidth <= 0); i++) await Task.Delay(50);
        if (!member.Focus(FocusState.Keyboard)) throw new InvalidDataException("Tray member not keyboard accessible");
        var previous = sample;
        await Action(Refresh, false);
        var scroll = (ScrollViewer)tray.Root.FindName("QuickScroll");
        bool InView()
        {
            tray.Root.UpdateLayout();
            double y = member.TransformToVisual(scroll).TransformPoint(default).Y;
            return y >= -.5 && y + member.ActualHeight <= scroll.ViewportHeight + .5;
        }
        using var deadline = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(3));
        while (!InView()) await Task.Delay(16, deadline.Token);
        if (sample == null || ReferenceEquals(previous, sample) || !member.IsLoaded || member.FocusState == FocusState.Unfocused || !member.IsEnabled)
            throw new InvalidDataException("Live refresh lost focused tray member");
        expander.IsExpanded = false;
        Console.WriteLine($"tray-layout/{theme}: expanded member retained keyboard focus across live refresh");
    }

    private async Task ExerciseManagedSelections()
    {
        var original = await ReadSource();
        await StartSelectionFixture();
        await PinMember("REJECT");
        await StopConnection();
        if (!ClearMembersButton.IsEnabled || SaveMemberButton.IsEnabled) throw new InvalidDataException("Offline selection controls");

        // Change the profile between the offline review and the destructive action.
        await ClearSelectedMembers(async () =>
        {
            await File.WriteAllTextAsync(ManagedPath, original + "\n# different source\n", StrictUtf8);
            return true;
        });
        if (!SelectionNote.Text.Contains("未确认")) throw new InvalidDataException("Cleared across profile replacement");
        bool prompted = false;
        await ClearSelectedMembers(() => Task.FromResult(prompted = true));
        if (prompted || !SelectionNote.Text.Contains("配置已变化")) throw new InvalidDataException("Unreviewed source reached confirmation");
        if (!await Preview(ManagedPath, confirm: _ => Task.FromResult(true))) throw new InvalidDataException();
        await StartSelectionFixture();
        await ExpectMember("DIRECT");
        await StopConnection();
        await File.WriteAllTextAsync(ManagedPath, original, StrictUtf8);
        if (!await Preview(ManagedPath, confirm: _ => Task.FromResult(true))) throw new InvalidDataException();

        // Seed a committed updater slot in the isolated store and exercise --rule-state-dir.
        var rules = Directory.CreateDirectory(Path.Combine(smokeDirectory, "Rules")).FullName;
        await Tool("rules", "compile", "--profile", ManagedPath, "--output", Path.Combine(rules, "slot-a.cnrb"));
        await File.WriteAllTextAsync(Path.Combine(rules, "active-slot"), "A", StrictUtf8);
        File.Create(Path.Combine(rules, "update.lock")).Dispose();
        ruleStore = rules;
        await StartSelectionFixture();
        await ExpectMember("REJECT");
        await PinMember("DIRECT");
        await StopConnection();
        await ClearSelectedMembers(async () =>
        {
            using var writer = new ClashNext.Windows.Runtime();
            await writer.Start(ManagedPath, sandbox: true, port: 0, settingsFile: DnsFile, selections: selections);
            await writer.Select("Local", "REJECT", persist: true);
            return true;
        });
        if (!SelectionNote.Text.Contains("未确认")) throw new InvalidDataException("Concurrent selection lost");
        await ClearSelectedMembers(() => Task.FromResult(false));
        await StartSelectionFixture();
        await ExpectMember("REJECT");
        await StopConnection();
        await ClearSelectedMembers(() => Task.FromResult(true));
        if (!SelectionNote.Text.Contains("已清除") || !await Preview(ManagedPath, confirm: _ => Task.FromResult(true)))
            throw new InvalidDataException("Explicit clear not confirmed");
        await StartSelectionFixture();
        await ExpectMember("DIRECT");
        await StopConnection();
    }
    private async Task ExerciseLocalCertificate(string theme, string commit, string output)
    {
        if (!smoke) throw new InvalidOperationException();
        var directory = await Task.Run(CertificateDirectory);
        if (Directory.Exists(directory)) throw new InvalidDataException("Certificate fixture is not isolated");
        OpenPage(5);
        Surface.UpdateLayout();
        ScrollTo(CertificatePanel);
        try
        {
            if (CertificateChange.Visibility != Visibility.Collapsed || CertificateFingerprint.Text.Length != 0)
                throw new InvalidDataException("Certificate action offered before review");
            await ClickAndWait(CertificateRefresh);
            if (certificateReview?.State != "uninitialized" || CertificateChange.Visibility != Visibility.Visible)
                throw new InvalidDataException("Empty certificate review unavailable");

            async Task RequireFreshApproval(CertificateSnapshot before)
            {
                int page = certificatePage;
                long start = Environment.TickCount64;
                var change = new CertificateApproval(before, page, start);
                if (!change.Valid(page, start + 59_999) || change.Valid(page, start + 60_000) ||
                    change.Valid(page, start - 1) || change.Valid(page + 1, start))
                    throw new InvalidDataException("Certificate approval boundary");
                // Resolve just as the dialog expires. A real worker would see a fresh start
                // timestamp, so this also verifies the UI-side check independently.
                long now = start;
                await ChangeCertificate(dialog =>
                {
                    now += 60_000;
                    return Task.FromResult(((TextBlock)dialog.Content).Text.Contains("60 秒"));
                }, () => now);
                if (certificateReview != null || CertificateNote.Text != CertificateExpired ||
                    CertificateChange.Visibility != Visibility.Collapsed || await ManageCertificate() != before)
                    throw new InvalidDataException("Expired certificate dialog changed the identity");
                var delayed = await ManageCertificate(change with { Opened = start - 60_000 });
                if (delayed.State != "expired" || await ManageCertificate() != before)
                    throw new InvalidDataException("Queued certificate change survived its deadline");
                await ClickAndWait(CertificateRefresh);
                await ChangeCertificate(_ =>
                {
                    SetForeground(false);
                    SetForeground(true);
                    return Task.FromResult(true);
                });
                var abandoned = await ManageCertificate(change);
                if (certificateReview != null || abandoned.State != "expired" || await ManageCertificate() != before)
                    throw new InvalidDataException("Certificate approval survived deactivation");
                await ClickAndWait(CertificateRefresh);
                if (certificateReview != before) throw new InvalidDataException("Refresh lost the original certificate");
            }
            await RequireFreshApproval(certificateReview);
            bool cancelled = false;
            await ChangeCertificate(async dialog =>
            {
                dialog.Opened += (_, _) => DispatcherQueue.TryEnqueue(() => dialog.Hide());
                cancelled = await dialog.ShowAsync() == ContentDialogResult.None && dialog.DefaultButton == ContentDialogButton.Close;
                return !cancelled;
            });
            if (!cancelled || (await ManageCertificate()).State != "uninitialized")
                throw new InvalidDataException("Closing certificate creation did not cancel");
            await ChangeCertificate(dialog => Task.FromResult(dialog.PrimaryButtonText == "确认创建"));
            Surface.UpdateLayout();
            if (certificateReview is not { State: "ready", Fingerprint: string original } created ||
                CertificateFingerprint.Text != "SHA-256\n" + original || CertificateFingerprint.ActualWidth <= 0 ||
                CertificateFingerprint.ActualTheme != Surface.RequestedTheme || CertificateChange.ActualWidth <= 0 ||
                !CertificateStatus.Text.Contains("私钥保护") || !CertificateStatus.Text.Contains("身份校验"))
                throw new InvalidDataException("Created identity not displayed in the requested theme");
            await Capture(CertificatePanel, "certificate", theme, commit, output);
            await RequireFreshApproval(created);

            string prompt = "";
            await ChangeCertificate(dialog =>
            {
                prompt = ((TextBlock)dialog.Content).Text;
                return Task.FromResult(false);
            });
            if (!prompt.Contains(original) || !prompt.Contains("不会移除") || prompt.Contains(smokeDirectory) ||
                await ManageCertificate() != created) throw new InvalidDataException("Revoke review or cancellation failed");

            // A second process replaces the identity while the user is reading the first fingerprint.
            CertificateSnapshot? replacement = null;
            await ChangeCertificate(async dialog =>
            {
                if (!((TextBlock)dialog.Content).Text.Contains(original)) return false;
                var revoked = await ManageCertificate(new CertificateApproval(created, certificatePage, Environment.TickCount64));
                if (revoked.State != "revoked" || revoked.Fingerprint != original) return false;
                replacement = await ManageCertificate(new CertificateApproval(revoked, certificatePage, Environment.TickCount64));
                return true;
            });
            if (replacement is not { State: "ready", Fingerprint: string next } || next == original ||
                await ManageCertificate() != replacement || !CertificateNote.Text.Contains("已变化") ||
                CertificateFingerprint.Text != "SHA-256\n" + next || CertificateChange.Visibility != Visibility.Collapsed)
                throw new InvalidDataException("Stale confirmation did not protect the replacement identity");
            await ClickAndWait(CertificateRefresh);
            await ChangeCertificate(_ =>
            {
                OpenPage(0);
                OpenPage(5);
                return Task.FromResult(true);
            });
            if (certificateReview != null || CertificateFingerprint.Text.Length != 0 || await ManageCertificate() != replacement)
                throw new InvalidDataException("Expired certificate review survived navigation");
            await ClickAndWait(CertificateRefresh);
            await ChangeCertificate(dialog => Task.FromResult(dialog.PrimaryButtonText == "确认撤销" &&
                ((TextBlock)dialog.Content).Text.Contains(next)));
            if (certificateReview is not { State: "revoked" } || certificateReview.Fingerprint != next ||
                CertificateFingerprint.Text != "SHA-256\n" + next || !CertificateStatus.Text.Contains("已撤销"))
                throw new InvalidDataException("Revoked fingerprint not read back");
            await RequireFreshApproval(certificateReview);
            Console.WriteLine($"local-certificate/{theme}: 59999/60000 ms, queue and deactivation rejected stale create, revoke and rotation");
            await ChangeCertificate(dialog => Task.FromResult(((TextBlock)dialog.Content).Text.Contains(next)));
            if (certificateReview is not { State: "ready", Fingerprint: string renewed } || renewed == next)
                throw new InvalidDataException("Reviewed certificate recreation failed");

            var readings = new[] { (false, false), (false, true), (true, false), (true, true) }
                .Select(flags => new CertificateSnapshot("ready", renewed, flags.Item1, flags.Item2)).ToArray();
            foreach (var before in new[] { new CertificateSnapshot("uninitialized"), new CertificateSnapshot("revoked", next) })
            foreach (var written in readings)
            foreach (var current in readings)
            {
                RenderCertificateChange(before, written, current);
                bool confirmed = written == readings[^1] && current == readings[^1];
                if (CertificateStatus.Text != current.Description || CertificateFingerprint.Text != "SHA-256\n" + renewed ||
                    certificateReview != current || (string)CertificateChange.Content != "撤销证书" ||
                    CertificateChange.Visibility != Visibility.Visible ||
                    CertificateNote.Visibility != (confirmed ? Visibility.Collapsed : Visibility.Visible) ||
                    (!confirmed && !CertificateNote.Text.Contains("创建未确认")))
                    throw new InvalidDataException("Certificate creation requires two protected, valid observations");
            }
            RenderCertificateChange(new CertificateSnapshot("revoked", renewed), readings[^1], readings[^1]);
            if (certificateReview != null || !CertificateNote.Text.Contains("未能确认"))
                throw new InvalidDataException("Reused certificate fingerprint accepted after revocation");
            Console.WriteLine($"local-certificate/{theme}: create and rotate checked 32 protection pairs, rejected reused fingerprint");

            var response = new System.Text.Json.Nodes.JsonObject
            {
                ["status"] = "ready", ["fingerprint_sha256"] = renewed, ["key_protected"] = false,
                ["identity_valid"] = true, ["error"] = smokeDirectory, ["key"] = "private-marker"
            };
            foreach (var protectedKey in new[] { false, true })
            {
                response["key_protected"] = protectedKey;
                response["identity_valid"] = !protectedKey;
                RenderCertificate(CertificateSnapshot.Parse(response));
                if (!CertificateStatus.Text.Contains("请勿信任") || (string)CertificateChange.Content != "撤销证书" ||
                    CertificateFingerprint.Text != "SHA-256\n" + renewed || CertificateStatus.Text.Contains(smokeDirectory) ||
                    CertificateStatus.Text.Contains("private-marker")) throw new InvalidDataException("Unsafe identity display");
            }
            response["fingerprint_sha256"] = "private-marker";
            RenderCertificate(CertificateSnapshot.Parse(response));
            if (CertificateChange.Visibility != Visibility.Collapsed || CertificateFingerprint.Text.Length != 0 ||
                CertificateStatus.Text.Contains("private-marker")) throw new InvalidDataException("Non-fingerprint data exposed");
            response["status"] = "revoked";
            response["revoked_sha256"] = null;
            RenderCertificate(CertificateSnapshot.Parse(response));
            if (CertificateChange.Visibility != Visibility.Collapsed || !CertificateStatus.Text.Contains("无法重新创建"))
                throw new InvalidDataException("Could recreate without the previous fingerprint");
            Console.WriteLine($"local-certificate/{theme}: cancel, create, replacement conflict, revoke, recreate and privacy passed");
        }
        finally
        {
            OpenPage(0);
            await Task.Run(() => { if (Directory.Exists(directory)) Directory.Delete(directory, true); });
        }
    }

    private async Task ExerciseLocalSettings(string theme, string commit, string output)
    {
        OpenPage(5);
        TakeoverChoice.SelectedIndex = 1;
        if (!TakeoverSave.IsEnabled || SystemProxyTakeover) throw new InvalidDataException("Takeover draft applied");
        SaveTakeover(TakeoverSave, null!);
        takeover = 0;
        LoadTakeover();
        if (!SystemProxyTakeover || TakeoverChoice.SelectedIndex != 1 || runtime.Running || guard.Active)
            throw new InvalidDataException("Saved takeover did not survive reload independently of authorization");
        TakeoverChoice.SelectedIndex = 0;
        SaveTakeover(TakeoverSave, null!);
        takeover = 1;
        LoadTakeover();
        if (SystemProxyTakeover || TakeoverChoice.SelectedIndex != 0 || File.ReadAllText(TakeoverFile) != "0")
            throw new InvalidDataException("Local-only preference not restored");
        await File.WriteAllTextAsync(TakeoverFile, "2");
        LoadTakeover();
        if (SystemProxyTakeover) throw new InvalidDataException("Corrupt preference selected system proxy");

        var before = dns;
        void Select(string key) => DnsField.SelectedItem = DnsField.Items.OfType<ComboBoxItem>().Single(item => (string)item.Tag == key);
        var edits = new[] { ("mixed-port", "12345"), ("log-level", "warning"), ("sniffer.enable", "true"),
            ("sniffer.protocols", "tls, http"), ("sniffer.skip-domain", "[]"), ("tun.mtu", "1420"),
            ("tun.auto-route", "false"), ("tun.auto-detect-interface", "true"), ("tun.strict-route", "false") };
        foreach (var (key, value) in edits)
        {
            Select(key);
            if (LocalChoice.Visibility == Visibility.Visible) LocalChoice.SelectedItem = LocalChoice.Items.OfType<Choice>().Single(item => item.Key == value);
            else DnsUpstream.Text = value;
            if (!LocalPreview.IsEnabled || !DnsSave.IsEnabled || Run.IsEnabled) throw new InvalidDataException($"Draft controls: {key}");
            await PreviewLocalDraft();
            if (!DnsNote.Text.Contains("合成候选") || !dns.Matches(DnsFile) || !DnsDirty || runtime.Running || guard.Active)
                throw new InvalidDataException($"Preview failed or applied: {key}");
            if (key == "tun.auto-route" && (!DnsNote.Text.Contains("无法启用增强模式（TUN）") ||
                !DnsNote.Text.Contains("选择“开启”") || !DnsNote.Text.Contains("true")))
                throw new InvalidDataException("Disabled auto-route preview did not explain repair");
            if (key == "sniffer.protocols")
            {
                if (!DnsNote.Text.Contains("嗅探协议：TLS + HTTP") || !DnsOrigin.Text.StartsWith("嗅探协议 │") ||
                    DnsUpstream.Text != value) throw new InvalidDataException("Protocol preview lost the labels or changed the source");
                Surface.UpdateLayout();
                OverridePanel.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false, VerticalAlignmentRatio = 0 });
                await Capture(OverridePanel, "override-protocols", theme, commit, output, ready: OverrideButtonsPainted);
                Console.WriteLine($"cut-buttons/{theme}: primary and secondary lower edges and diagonal verified");
            }
            await CommitDns(DnsKey, DnsUpstream.Text);
            LoadDns();
            PaintControls();
            if (DnsDirty || !DnsClear.IsEnabled || DnsUpstream.Text != value || dns.Ipv6 != false ||
                (LocalChoice.Visibility == Visibility.Visible && (LocalChoice.SelectedItem as Choice)?.Key != value))
                throw new InvalidDataException($"Local setting not restored: {key}");
            if (key == "tun.strict-route" && (!TunAvailability.Text.Contains("tun.auto-route") || !Run.IsEnabled))
                throw new InvalidDataException("Reload lost the first disabled route or blocked Mixed");
        }
        Select("tun.mtu");
        DnsUpstream.Text = "9001";
        await PreviewLocalDraft();
        if (DnsNote.Text.Contains("合成候选") || !DnsDirty || !dns.Matches(DnsFile)) throw new InvalidDataException("Invalid preview passed");
        DnsUpstream.Text = "1400";
        var replaced = dns.Edit("mixed-port", "12346");
        await File.WriteAllBytesAsync(DnsFile, replaced.Encode());
        await CommitDns(DnsKey, DnsUpstream.Text);
        if (!DnsNote.Text.Contains("冲突") || !DnsDirty || !replaced.Matches(DnsFile)) throw new InvalidDataException("Lost external port");
        LoadDns();
        PaintControls();
        foreach (var (key, _) in edits)
        {
            Select(key);
            await CommitDns(DnsKey, null);
            if (DnsClear.IsEnabled || DnsUpstream.Text != "" || !DnsOrigin.Text.Contains("跟随订阅"))
                throw new InvalidDataException($"Inheritance not restored: {key}");
        }
        if (!before.Matches(DnsFile) || guard.Active || runtime.Running) throw new InvalidDataException("Local edits changed unrelated settings");
        Console.WriteLine("local-overrides: nine previews, saves, reloads and resets; conflict refused; takeover restored without authorization");
    }

    private async Task ExerciseTunRoutes()
    {
        var before = dns;
        var path = Path.Combine(smokeDirectory, "routes.yaml");
        const string key = "tun.strict-route";
        var source = await ReadSource() + "\ntun:\n  strict-route: false\n";
        await File.WriteAllTextAsync(path, source, StrictUtf8);
        if (!await Preview(path, confirm: summary => Task.FromResult(summary.Contains(key) && summary.Contains("已关闭"))))
            throw new InvalidDataException("Profile review missed inherited strict-route");
        await Action(StartConnection);
        if (!runtime.Running || runtime.TunActive || !Integration.Text.Contains(key) || !TunAvailability.Text.Contains(key))
            throw new InvalidDataException("TUN restriction blocked Mixed or disappeared from takeover status");
        int pid = runtime.Pid;
        await Action(() => RestartForTun(true));
        if (!Notice.Text.Contains(key) || !Notice.Text.Contains("true") || !runtime.Running || runtime.Pid != pid ||
            runtime.TunActive || guard.Active || !before.Matches(DnsFile))
            throw new InvalidDataException("TUN refusal disrupted the live Mixed session");
        await StopConnection();
        OpenPage(5);
        DnsField.SelectedItem = DnsField.Items.OfType<ComboBoxItem>().Single(item => (string)item.Tag == key);
        LocalChoice.SelectedItem = SwitchValues.Single(item => item.Label == "开启");
        await PreviewLocalDraft();
        if (!DnsNote.Text.Contains("开启") || DnsNote.Text.Contains("无法启用增强模式（TUN）") || !before.Matches(DnsFile))
            throw new InvalidDataException("Local true preview did not clear the inherited restriction");
        await SaveLocalDraft();
        if (dns.Read(key) != "true" || !DnsNote.Text.Contains("单独确认") || TunAvailability.Text.Contains(key) ||
            runtime.Running || guard.Active) throw new InvalidDataException("Saving route eligibility authorized takeover");
        await CommitDns(key, null);
        if (!DnsNote.Text.Contains("跟随订阅") || !TunAvailability.Text.Contains(key) || !before.Matches(DnsFile) ||
            await File.ReadAllTextAsync(path) != source) throw new InvalidDataException("Reset lost inherited TUN refusal");
        if (!await Preview(ManagedPath, confirm: _ => Task.FromResult(true)) || reviewedDns?.TunBlock != null)
            throw new InvalidDataException("Route refusal persisted after selecting a compatible profile");
        Console.WriteLine("tun-route-ui: inherited refusal, Mixed preserved, local preview, explicit repair and reset without takeover");
    }

    private async Task ExerciseLanAccess()
    {
        var before = dns;
        var path = Path.Combine(smokeDirectory, "lan.yaml");
        const string source = "allow-lan: true\nrules: ['MATCH,DIRECT']\n";
        await File.WriteAllTextAsync(path, source, StrictUtf8);
        if (!await Preview(path, confirm: summary => Task.FromResult(summary.Contains("无法启动"))))
            throw new InvalidDataException("Inherited LAN requirement missing in profile review");
        OpenPage(5);
        void Select(string key) => DnsField.SelectedItem = DnsField.Items.OfType<ComboBoxItem>().Single(item => (string)item.Tag == key);
        Select("allow-lan");
        if (LocalChoice.Visibility != Visibility.Visible || LocalChoice.Items.Count != 2 ||
            LocalChoice.SelectedItem is not Choice { Label: "跟随订阅" } || DnsClear.IsEnabled || !DnsStatus.Text.Contains("无法启动"))
            throw new InvalidDataException("Missing inherited LAN option or warning");
        await Action(StartConnection);
        if (!Status.Text.Contains("无法启动") || runtime.Running || guard.Active || hadRuntime)
            throw new InvalidDataException("Inherited LAN request did not block startup");
        LocalChoice.SelectedItem = LanChoices.Single(item => item.Label == "仅本机");
        if (!DnsSave.IsEnabled || !LocalPreview.IsEnabled || Run.IsEnabled) throw new InvalidDataException("LAN draft not isolated");
        await PreviewLocalDraft();
        if (!DnsNote.Text.Contains("局域网访问：仅本机") || DnsNote.Text.Contains("无法启动") || !before.Matches(DnsFile))
            throw new InvalidDataException("Loopback preview wrong or already applied");
        await SaveLocalDraft();
        OpenPage(0);
        LoadDns();
        OpenPage(5);
        if (LocalChoice.SelectedItem is not Choice { Label: "仅本机" } || dns.Read("allow-lan") != "false" ||
            !DnsClear.IsEnabled || DnsDirty || connectionFailure != null)
            throw new InvalidDataException("LAN restriction lost on reopen");
        Select("log-level");
        LocalChoice.SelectedItem = LogLevels.Single(item => item.Label == "警告");
        await PreviewLocalDraft();
        if (!DnsNote.Text.Contains("日志级别：警告") || DnsUpstream.Text != "warning") throw new InvalidDataException("Log level label leaked into the profile");
        await SaveLocalDraft();
        var restricted = before.Edit("allow-lan", "false").Edit("log-level", "warning");
        if (!restricted.Matches(DnsFile)) throw new InvalidDataException("Log edit lost LAN restriction");
        Select("allow-lan");
        LocalChoice.SelectedItem = LanChoices.Single(item => item.Label == "跟随订阅");
        if (!LocalPreview.IsEnabled || !DnsSave.IsEnabled || Run.IsEnabled) throw new InvalidDataException("Missing LAN reset draft");
        await PreviewLocalDraft();
        if (!DnsNote.Text.Contains("无法启动") || !restricted.Matches(DnsFile)) throw new InvalidDataException("Unsafe LAN reset preview");
        await SaveLocalDraft();
        if (!DnsStatus.Text.Contains("无法启动") || !DnsNote.Text.Contains("跟随订阅") || DnsClear.IsEnabled ||
            !before.Edit("log-level", "warning").Matches(DnsFile)) throw new InvalidDataException("LAN inheritance not restored");
        Select("log-level");
        await CommitDns(DnsKey, null);
        if (!before.Matches(DnsFile) || await File.ReadAllTextAsync(path) != source || runtime.Running || guard.Active)
            throw new InvalidDataException("LAN preferences changed source, listener or unrelated settings");
        await PickProfile(ManagedPath);
        Console.WriteLine("lan-overrides: inherited true blocked, local-only preview, save, reload, log edit and inheritance restored");
    }

    private async Task ExerciseDnsSettings()
    {
        OpenPage(5);
        PaintControls();
        if (SettingsPage.Visibility != Visibility.Visible || !DnsField.IsEnabled || DnsListen.IsChecked == true)
            throw new InvalidDataException("DNS settings not ready");
        await CommitDns("dns.ipv6", "false");
        await CommitDns("dns.x-clashnext-exclude-simple-hostnames", "false");
        await CommitDns("dns.enhanced-mode", "fake-ip");
        LoadDns();
        PaintControls();
        if (DnsIpv6.SelectedIndex != 2 || NodeIpv6.SelectedIndex != 0 || DnsExcludeSimple.SelectedIndex != 2 ||
            DnsEnhanced.SelectedIndex != 1 || DnsEnable.SelectedIndex != 0 ||
            (string)DnsEnhanced.Header != FieldTitle("dns.enhanced-mode") || DnsEnhanced.SelectedItem is not ComboBoxItem { Content: "Fake-IP" })
            throw new InvalidDataException("DNS choices lost provenance");

        void Select(string key) => DnsField.SelectedItem = DnsField.Items.OfType<ComboBoxItem>().Single(item => (string)item.Tag == key);
        foreach (var (key, value) in new[]
        {
            ("dns.nameserver", "127.0.0.1:5353"), ("dns.direct-nameserver", "127.0.0.1:5354"),
            ("dns.default-nameserver", "127.0.0.1:5355"), ("dns.nameserver-policy", "{\"policy.test\":\"127.0.0.1:5356\"}"),
            ("hosts", "{\"override.test\":\"192.0.2.45\"}"), ("dns.fake-ip-range", "198.18.0.0/16"),
            ("dns.fake-ip-range6", "fd00::/64"), ("dns.fake-ip-filter", "*.example.org"), ("dns.listen", "[::1]:1053")
        })
        {
            Select(key);
            if (!DnsOrigin.Text.Contains("跟随订阅") || DnsClear.IsEnabled || DnsUpstream.Text.Length != 0)
                throw new InvalidDataException("Inherited DNS field prefilled");
            DnsUpstream.Text = value;
            if (!DnsSave.IsEnabled || DnsEnable.IsEnabled || DnsField.IsEnabled || Run.IsEnabled)
                throw new InvalidDataException("DNS draft not isolated");
            await CommitDns(DnsKey, DnsUpstream.Text);
            if (DnsDirty || !DnsClear.IsEnabled || DnsUpstream.Text != value || !DnsNote.Text.Contains("待重连") ||
                DnsListen.IsChecked == true || runtime.Running || !dns.Matches(DnsFile))
                throw new InvalidDataException($"DNS setting not confirmed: {key}");
        }
        await CommitDns(DnsKey, null);
        if (DnsClear.IsEnabled || DnsUpstream.Text != "" || !DnsOrigin.Text.Contains("跟随订阅") ||
            dns.Contains("dns.listen") || dns.Ipv6 != false || dns.Read("dns.direct-nameserver") != "127.0.0.1:5354")
            throw new InvalidDataException("Inheriting listener changed unrelated keys");
        var preserved = await File.ReadAllBytesAsync(DnsFile);
        foreach (var (key, invalid) in new[]
        {
            ("dns.listen", "0.0.0.0:1053"), ("dns.fake-ip-range6", "198.18.0.0/16"),
            ("hosts", "{\"a.test\":\"192.0.2.1\",\"a.test\":\"192.0.2.2\"}"), ("dns.direct-nameserver", "bad://127.0.0.1")
        })
        {
            Select(key);
            DnsUpstream.Text = invalid;
            await CommitDns(DnsKey, DnsUpstream.Text);
            if (!DnsDirty || Run.IsEnabled || !preserved.SequenceEqual(await File.ReadAllBytesAsync(DnsFile)))
                throw new InvalidDataException("Invalid DNS draft committed");
            LoadDns();
            PaintControls();
        }
        Select("dns.fake-ip-filter");
        DnsUpstream.Text = "*.changed.test";
        var external = dns.Edit("dns.x-clashnext-exclude-simple-hostnames", null);
        await File.WriteAllBytesAsync(DnsFile, external.Encode());
        await CommitDns(DnsKey, DnsUpstream.Text);
        if (!DnsNote.Text.Contains("冲突") || !DnsNote.Text.Contains("草稿未保存") || !DnsNote.Text.Contains("放弃修改") ||
            !DnsDirty || !external.Matches(DnsFile))
            throw new InvalidDataException("Stale DNS edit replaced external settings");
        LoadDns();
        PaintControls();
        if (DnsExcludeSimple.SelectedIndex != 0 || DnsUpstream.Text != "*.example.org" || !Run.IsEnabled)
            throw new InvalidDataException("External DNS changes not reread");

        // Preferences replaced while the page was closed are read when it opens again.
        OpenPage(0);
        var replaced = dns.Edit("dns.fake-ip-filter", "*.reopened.test");
        await File.WriteAllBytesAsync(DnsFile, replaced.Encode());
        OpenPage(5);
        if (DnsUpstream.Text != "*.reopened.test" || DnsDirty || !DnsNote.Text.Contains("已重新读取") || !replaced.Matches(DnsFile))
            throw new InvalidDataException("Reopened settings showed stale preferences");
        DnsUpstream.Text = "*.example.org";
        await CommitDns(DnsKey, DnsUpstream.Text);
        if (!DnsNote.Text.Contains("待重连") || !external.Matches(DnsFile))
            throw new InvalidDataException("Reread preferences could not be saved");
        await File.WriteAllBytesAsync(DnsFile, external.WithMode("global").Encode());
        OpenPage(1);
        if (dns.Mode != "global" || Modes.SelectedItem is not Choice { Key: "global", Label: "全局" } || !ModeReading.Text.Contains("已审阅 / 全局"))
            throw new InvalidDataException("Reopened policy showed a stale saved mode");
        await File.WriteAllBytesAsync(DnsFile, external.Encode());
        OpenPage(5);
        if (dns.Mode != null || !external.Matches(DnsFile)) throw new InvalidDataException("Saved mode not reread");
        Console.WriteLine("draft-conflict: stale DNS draft refused, preferences reread when settings reopen");
    }

    // A sing-box profile with a multi-valued transport header reads alone but cannot carry local settings.
    private async Task ExerciseLossyConversion()
    {
        var preserved = await File.ReadAllBytesAsync(DnsFile);
        var kept = dns;
        async Task Refused(string name, string text, string dnsNote, string modeNote)
        {
            var path = Path.Combine(smokeDirectory, name);
            await File.WriteAllTextAsync(path, text, StrictUtf8);
            await PickProfile(path);
            await CommitDns("dns.ipv6", "true");
            if (DnsNote.Text != dnsNote || dns != kept || DnsIpv6.SelectedIndex != 2 ||
                !preserved.SequenceEqual(await File.ReadAllBytesAsync(DnsFile)))
                throw new InvalidDataException($"DNS save refusal not explained: {name}");
            await SaveOfflineMode("direct");
            if (ModeMessage != modeNote || Notice.Text != modeNote || dns != kept ||
                !preserved.SequenceEqual(await File.ReadAllBytesAsync(DnsFile)))
                throw new InvalidDataException($"Mode save refusal not explained: {name}");
        }
        async Task RefusedStart(Func<Task> start, string expected)
        {
            await Action(start);
            if (Status.Text != "连接失败：" + expected || Status.Text.Contains("未保存") || (string)Run.Content != "重试连接" ||
                runtime.Running || hadRuntime || dns != kept || !preserved.SequenceEqual(await File.ReadAllBytesAsync(DnsFile)))
                throw new InvalidDataException("Incompatible saved overrides misreported on startup or changed preferences");
        }
        const string lossy = "{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"edge\",\"server\":\"127.0.0.1\",\"server_port\":443," +
            "\"uuid\":\"a2597bca-ffff-4aab-ae86-2a0b93d50caf\",\"tls\":{\"enabled\":true},\"transport\":{\"type\":\"http\"," +
            "\"method\":\"POST\",\"headers\":{\"x-one\":\"one\",\"x-many\":[\"one\",\"two\"]}}}],\"route\":{\"final\":\"edge\"}}";
        await Refused("lossy.json", lossy, LossyNotice, LossyNotice);
        var alone = await Tool("profile", "inspect", "--profile", profilePath!, "--format", "singbox");
        if ((string?)alone["status"] != "ok" || kept.Empty) throw new InvalidDataException("Lossy fixture did not isolate the override");
        await RefusedStart(StartConnection, LossyStartNotice);
        // Exercise the switch back to the local listener, without opening a TUN device.
        await RefusedStart(() => RestartForTun(false), LossyStartNotice);
        await Refused("broken.json", "{", "未确认保存。请检查格式、重复域名或配置版本，必要时重新读取偏好。",
            "保存未确认，请检查配置版本、应用偏好及写入权限。");
        await RefusedStart(StartConnection, "本地内核未能启动。");
        await PickProfile(ManagedPath);
        PaintControls();
        if ((string)Run.Content != "连接") throw new InvalidDataException("Stale startup error after selecting a compatible profile");
        Console.WriteLine("lossy-start: connect and restart to local listener distinguished incompatible saved overrides from syntax errors, preferences unchanged");
        Console.WriteLine("lossy-conversion: sing-box override refused with the lossless notice, syntax error kept the general notice, preferences unchanged");
    }

    private async Task ExerciseDnsQueries(string theme, string commit, string output)
    {
        OpenPage(4);
        DnsName.Text = "cached.example";
        if (Advanced.Visibility != Visibility.Visible || DnsQueryButton.IsEnabled || ClearUpstreamCache.IsEnabled || !DnsAnswer.Text.Contains("未启动"))
            throw new InvalidDataException("Offline DNS state missing");
        await StartVerified(true);
        if (DnsQueryButton.IsEnabled || ClearUpstreamCache.IsEnabled || !DnsAnswer.Text.Contains("DNS 不可用") || !DnsStatus.Text.Contains("未启用 DNS"))
            throw new InvalidDataException("Missing resolver confused with stopped runtime");
        if (NetworkDnsReading.Text != "当前 DNS │ 未启用" || !NetworkDnsSaved.Text.Contains("已保存 / Fake-IP") ||
            !NetworkDnsSaved.Text.Contains("待重启")) throw new InvalidDataException("Saved mode passed off as a resolver");
        var mixedSession = runtime.SessionId;
        await ActivateReading(destinations["capture"]);
        AssertNoTunCapture();
        await RunTunCapture("status");
        AssertNoTunCapture();
        if (!runtime.Running || runtime.SessionId != mixedSession) throw new InvalidDataException("Capture changed Mixed session");
        await ActivateReading(destinations["advanced"]);
        Console.WriteLine($"tun-capture/{theme}: Mixed refused, isolated sample separate, no session change");
        await StopConnection();
        if (!DnsListen.IsEnabled) throw new InvalidDataException("Cannot opt into DNS while disconnected");
        DnsListen.IsChecked = true;
        await StartVerified(true);
        if (!DnsQueryButton.IsEnabled || DnsListen.IsEnabled) throw new InvalidDataException("Live DNS controls unavailable");
        if (NetworkDnsReading.Text != "当前 DNS │ Fake-IP" || NetworkDnsSaved.Text.Contains("待重启") ||
            NetworkSniffReading.Text != "当前嗅探 │ 关闭") throw new InvalidDataException("Live DNS or sniffing mismatch");
        Console.WriteLine($"network-dns/{theme}: saved Fake-IP distinct from disabled, active resolver and sniffing confirmed");
        DnsName.Text = "override.test";
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("192.0.2.45") || !DnsAnswer.Text.Contains("本地记录"))
            throw new InvalidDataException("Saved host override not applied on connection");
        DnsName.Text = "cached.example";
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("192.0.2.44") || !DnsAnswer.Text.Contains("本地记录") || !DnsAnswer.Text.Contains("TTL —"))
            throw new InvalidDataException("Local DNS result missing");
        DnsKind.SelectedIndex = 1;
        if (DnsAnswer.Text.Contains("192.0.2.44")) throw new InvalidDataException("Stale DNS family result");
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("禁用 AAAA")) throw new InvalidDataException("DNS IPv6 preference ignored");
        DnsKind.SelectedIndex = 2;
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("查询无效")) throw new InvalidDataException("Invalid Fake-IP accepted");
        DnsName.Text = "198.18.0.42";
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("没有此映射")) throw new InvalidDataException("Reverse miss not reported");
        var session = runtime.SessionId;
        foreach (var cancel in new[] { true, false })
        {
            await ActivateReading(ClearUpstreamCache);
            var prompt = cachePrompt ?? throw new InvalidDataException("Missing DNS cache review");
            await WaitForLayout(prompt);
            if (prompt.DefaultButton != ContentDialogButton.Close || prompt.ActualTheme != Surface.ActualTheme ||
                ClearUpstreamCache.IsEnabled || prompt.Content is not string text || !text.Contains("保留 Fake-IP"))
                throw new InvalidDataException("Unsafe DNS clear review");
            var choice = DialogButton(prompt, cancel ? "取消" : "清空上游缓存") ?? throw new InvalidDataException("Missing DNS decision");
            await WaitForLayout(choice);
            if (cancel) await Capture(prompt, "dns-cache-review", theme, commit, output);
            await InvokeReading(choice);
            using var deadline = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (busy) await Task.Delay(16, deadline.Token);
            if (!runtime.Running || runtime.SessionId != session || !ClearUpstreamCache.IsEnabled ||
                !CacheReceipt.Text.Contains(cancel ? "已取消" : "已清空上游 DNS 缓存。Fake-IP"))
                throw new InvalidDataException("DNS clear did not preserve the session or receipt");
        }
        Console.WriteLine($"dns-cache/{theme}: unavailable disabled, cancel, clear, session and Fake-IP receipt passed");
        OpenPage(0);
    }

    private async Task ExerciseManagedCopy(string fixture)
    {
        var source = await ReadSource();
        if (await SaveManagedCopy(_ => Task.FromResult(false)) || File.Exists(ManagedPath))
            throw new InvalidDataException("Cancelled save created a profile");
        if (!await SaveManagedCopy(_ => Task.FromResult(true)) || profilePath != ManagedPath || await ReadSource() != source)
            throw new InvalidDataException("Missing managed copy");
        if (!await PreviewEdit(source, source + "\n# local\n", _ => Task.FromResult(true)))
            throw new InvalidDataException("Missing managed edit");
        var staged = profilePath;
        var external = source + "\n# external\n";
        await File.WriteAllTextAsync(ManagedPath, external, StrictUtf8);
        if (await SaveManagedCopy(_ => Task.FromResult(true)) || !ManagedStatus.Text.Contains("草稿未保存") ||
            !ManagedStatus.Text.Contains("重新打开托管副本"))
            throw new InvalidDataException("Stale update accepted or conflict not explained");
        if (profilePath != staged || await File.ReadAllTextAsync(ManagedPath) != external ||
            await File.ReadAllTextAsync(fixture) != source || !await Preview(ManagedPath, confirm: _ => Task.FromResult(true)))
            throw new InvalidDataException("Managed conflict damaged source or selection");
        if (!await PreviewEdit(external, source, _ => Task.FromResult(true)) || !await SaveManagedCopy(_ => Task.FromResult(true)))
            throw new InvalidDataException("Managed retry failed");
        Console.WriteLine("draft-conflict: stale managed save refused with notice, external copy kept");
    }

    private async Task<bool> Stored(string saved, string? applied)
    {
        var report = await Tool("profile", "revisions", "--state-dir", ManagedDirectory);
        return (string?)report["saved"] == saved && (string?)report["last_applied"] == applied;
    }

    // The listener cannot bind, so no session adopts the pending version.
    private async Task StartOnOccupiedPort()
    {
        using var occupied = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        occupied.ExclusiveAddressUse = true;
        occupied.Start();
        OverridePort.IsChecked = true;
        Port.Value = ((System.Net.IPEndPoint)occupied.LocalEndpoint).Port;
        try { await StartVerified(true); throw new InvalidDataException("Occupied port accepted"); }
        catch (EndOfStreamException) { }
        finally { OverridePort.IsChecked = false; Port.Value = 0; }
    }

    // A saved version is pending until a session and the store both report it.
    private async Task ExerciseManagedReadback()
    {
        var first = managedBase!;
        if (ManagedStatus.Text != $"托管版本 {first[..12]} 已保存，待重连生效。" || !await Stored(first, null) ||
            UndoManaged.Visibility == Visibility.Visible)
            throw new InvalidDataException("Saved version shown as applied");
        await StartVerified(true);
        if (ManagedStatus.Text != $"托管版本 {first[..12]} 已生效。" || runtime.AppliedRevision != first || !await Stored(first, first))
            throw new InvalidDataException("Applied version not read back");
        await StopConnection();
        if (!ManagedStatus.Text.Contains("待重连生效") || ManagedStatus.Text.Contains("已生效"))
            throw new InvalidDataException("Stopped session still shown as applied");

        var source = await ReadSource();
        if (!await PreviewEdit(source, source + "\n# second\n", _ => Task.FromResult(true)) || !await SaveManagedCopy(_ => Task.FromResult(true)))
            throw new InvalidDataException("Second managed version not saved");
        var second = managedBase!;
        if (second == first || !ManagedStatus.Text.Contains($"{second[..12]} 已保存，待重连生效") ||
            !ManagedStatus.Text.Contains(first[..12]) || ManagedStatus.Text.Contains("已生效") || !await Stored(second, first))
            throw new InvalidDataException("Pending version shown as applied");

        await StartOnOccupiedPort();
        if (runtime.Running || hadRuntime || !ManagedStatus.Text.Contains($"{second[..12]} 应用失败，未生效") ||
            !ManagedStatus.Text.Contains($"{first[..12]} 仍保留") || ManagedStatus.Text.Contains("已生效") || !await Stored(second, first))
            throw new InvalidDataException("Failed start hid the failure or replaced the applied version");

        await StartVerified(true);
        if (ManagedStatus.Text != $"托管版本 {second[..12]} 已生效。" || runtime.AppliedRevision != second || !await Stored(second, second))
            throw new InvalidDataException("Pending version did not become applied after reconnecting");
        await StopConnection();
        Console.WriteLine("applied-readback: pending, applied, failed start keeps previous version, applied after reconnect");
    }

    // A save that did not take effect can be discarded for the version that last did, never across a changed revision.
    private async Task ExerciseManagedUndo()
    {
        static Task<bool> Yes(string _) => Task.FromResult(true);
        bool Offered() => UndoManaged.Visibility == Visibility.Visible;
        var applied = managedBase!;
        var kept = await File.ReadAllBytesAsync(ManagedPath);
        var source = await ReadSource();
        if (Offered() || !await Stored(applied, applied)) throw new InvalidDataException("Undo offered for the applied version");
        if (!await PreviewEdit(source, source + "\n# undo\n", Yes) || !await SaveManagedCopy(Yes))
            throw new InvalidDataException("Pending managed version not saved");
        var pending = managedBase!;
        var draft = await File.ReadAllBytesAsync(ManagedPath);
        PaintControls();
        if (pending == applied || !Offered() || !UndoManaged.IsEnabled || !await Stored(pending, applied))
            throw new InvalidDataException("Undo not offered for a pending save");
        await StartOnOccupiedPort();
        if (!ManagedStatus.Text.Contains($"{pending[..12]} 应用失败，未生效") || !ManagedStatus.Text.Contains($"{applied[..12]} 仍保留") ||
            !Offered() || !await Stored(pending, applied))
            throw new InvalidDataException("Undo not offered after a failed start");
        bool explained = false;
        if (await UndoManagedSave(message =>
            {
                explained = message.Contains(pending[..12]) && message.Contains(applied[..12]) && message.Contains("放弃") &&
                    message.Contains("上次生效") && message.Contains("原文对照：") && message.Contains("首处差异：") &&
                    message.Contains("仅原文不同") && !message.Contains("# undo");
                return Task.FromResult(false);
            }) || !explained || !Offered() || !draft.SequenceEqual(await File.ReadAllBytesAsync(ManagedPath)))
            throw new InvalidDataException("Cancelled undo changed the managed copy or was not explained");

        // Deny rename without blocking reads. A failed write must leave the same action available for retry.
        var previousStatus = ManagedStatus.Text;
        using (File.OpenRead(ManagedPath))
        {
            if (await UndoManagedSave(Yes) || !Offered() || !Notice.Text.Contains("未能撤销") ||
                ManagedStatus.Text != previousStatus || !await Stored(pending, applied) || managedBase != pending ||
                !draft.SequenceEqual(await File.ReadAllBytesAsync(ManagedPath)))
                throw new InvalidDataException("Failed rollback lost the pending version, checkpoint or retry");
        }

        // Replace the copy between the review and the undo. The store compares both reviewed revisions.
        var external = source + "\n# replaced before undo\n";
        if (await UndoManagedSave(async _ => { await File.WriteAllTextAsync(ManagedPath, external, StrictUtf8); return true; }) ||
            !ManagedStatus.Text.Contains("托管版本已变化，未撤销") || Offered() ||
            await File.ReadAllTextAsync(ManagedPath) != external ||
            (string?)(await Tool("profile", "revisions", "--state-dir", ManagedDirectory))["last_applied"] != applied)
            throw new InvalidDataException("Undo crossed a changed revision or the refusal was not explained");
        try { await UndoManagedSave(Yes); throw new InvalidDataException("Undo ran without reviewed revisions"); }
        catch (InvalidOperationException) { }
        await File.WriteAllBytesAsync(ManagedPath, draft);
        if (!await Preview(ManagedPath, confirm: Yes) || managedBase != pending || !Offered())
            throw new InvalidDataException("Undo not offered again for the reopened pending save");

        if (!await UndoManagedSave(Yes) || !kept.SequenceEqual(await File.ReadAllBytesAsync(ManagedPath)) ||
            !ManagedStatus.Text.Contains($"已恢复到上次生效的版本 {applied[..12]}") || !ManagedStatus.Text.Contains("待重连生效") ||
            ManagedStatus.Text.Contains("已生效") || ConfigSummary.Text.Contains("→") ||
            managedBase != applied || Offered() || runtime.Running || hadRuntime || !await Stored(applied, applied) ||
            await OpenSource(_ => throw new InvalidOperationException("Restored profile reviewed again")) != source)
            throw new InvalidDataException("Undo did not restore the last applied version");
        await StartVerified(true);
        if (ManagedStatus.Text != $"托管版本 {applied[..12]} 已生效。" || runtime.AppliedRevision != applied || Offered())
            throw new InvalidDataException("Restored version did not take effect on reconnect");
        await StopConnection();

        if (!await PreviewEdit(source, source + "\n# after undo\n", Yes) || !await SaveManagedCopy(Yes))
            throw new InvalidDataException("Could not save again after an undo");
        var next = managedBase!;
        if (next == applied || next == pending || !Offered() || !await Stored(next, applied))
            throw new InvalidDataException("Save after an undo not pending");

        // Another client applies a third revision, then saves the exact same pending document again.
        var nextBytes = await File.ReadAllBytesAsync(ManagedPath);
        if (await UndoManagedSave(async _ =>
            {
                await File.WriteAllBytesAsync(ManagedPath, draft);
                using (var writer = new ClashNext.Windows.Runtime())
                    await writer.Start(ManagedPath, sandbox: true, port: 0, managedRevision: pending);
                await File.WriteAllBytesAsync(ManagedPath, nextBytes);
                return true;
            }) || !ManagedStatus.Text.Contains("托管版本已变化，未撤销") || Offered() || !await Stored(next, pending) ||
            !nextBytes.SequenceEqual(await File.ReadAllBytesAsync(ManagedPath)))
            throw new InvalidDataException("Undo crossed a changed checkpoint with an unchanged saved revision");
        if (!await Preview(ManagedPath, confirm: Yes) || !Offered() || !ManagedStatus.Text.Contains(pending[..12]))
            throw new InvalidDataException("Reopening did not review the changed checkpoint");
        await StartVerified(true);
        if (ManagedStatus.Text != $"托管版本 {next[..12]} 已生效。" || runtime.AppliedRevision != next || Offered() ||
            !await Stored(next, next))
            throw new InvalidDataException("Save after an undo did not take effect");
        await StopConnection();
        Console.WriteLine("managed-undo: cancel and write failure preserved both revisions; changed save and checkpoint refused separately; restored bytes applied only on reconnect");
    }

    // The source editor opens on the file on disk and never publishes a draft over a replaced file.
    private async Task ExerciseExternalReplacement()
    {
        if (await OpenSource(_ => throw new InvalidOperationException("Unchanged profile reviewed again")) is not string opened)
            throw new InvalidDataException("Editor did not open the saved profile");
        var external = opened + "\n# replaced outside\n";
        await File.WriteAllTextAsync(ManagedPath, external, StrictUtf8);
        try
        {
            await PreviewEdit(opened, opened + "\n# stale draft\n", _ => throw new InvalidOperationException("Stale draft reached confirmation"));
            throw new InvalidOperationException("Stale draft accepted");
        }
        catch (SourceReplaced refused) when (refused.Message.Contains("草稿未保存") && refused.Message.Contains("放弃编辑")) { }
        if (profilePath != ManagedPath || await File.ReadAllTextAsync(ManagedPath) != external)
            throw new InvalidDataException("Stale draft replaced or mixed with the external profile");

        bool asked = false;
        if (await OpenSource(summary => { asked = summary.Contains("应用外更改"); return Task.FromResult(false); }) != null ||
            !asked || !Notice.Text.Contains("未载入旧内容"))
            throw new InvalidDataException("Replaced profile reached the editor without review");
        if (await OpenSource(_ => Task.FromResult(true)) != external || await ReadSource() != external ||
            !ManagedStatus.Text.Contains("待重连生效"))
            throw new InvalidDataException("Editor did not reread the replaced profile");
        Console.WriteLine("draft-conflict: stale source draft refused with notice, editor reread the replaced profile");
    }

    private async Task ExerciseModuleLibrary(string fixture)
    {
        var original = await ReadSource();
        OpenPage(3);
        PaintControls();
        if (!LocalModules.IsEnabled) throw new InvalidDataException("Module library unavailable");
        const string source = "#!arguments=policy:REJECT\n[Rule]\nDOMAIN,private.example,{{{policy}}}\n[Script]\nx=ignored" +
            "\n[Map Local]\n^https://a.test/local data=\"private\" status-code=201";
        static Task<bool> Approve(string summary)
        {
            if (summary.Contains("private.example") || summary.Contains("ignored") || summary.Contains("policy="))
                throw new Exception("Module data in summary");
            return Task.FromResult(true);
        }
        async Task Save(string op, int index = 0, string text = "", string args = "")
        {
            var list = await ModuleRequest(ListModules);
            if (!await ReviewModules(ModuleRevision(list), ModuleInput(op, index, 0, text, args), false, Approve))
                throw new Exception("Module operation cancelled");
        }
        var add = ModuleInput("add", 0, 0, source, "policy=DIRECT");
        var stale = ModuleRevision(await ModuleRequest(add));
        await Save("add", text: source, args: "policy=DIRECT");
        var first = (await ModuleRequest(ListModules))["entries"]![0]!;
        if ((bool?)first["enabled"] != false || (int?)first["deferred"]?["Script"] != 1 || (int?)first["arguments"] != 1)
            throw new InvalidDataException("Module import not inert");
        try { await ModuleRequest(add, stale); throw new Exception("Stale module token accepted"); }
        catch (InvalidDataException) { }
        await Save("enable");
        await ExerciseRemoteModules(fixture);
        await Save("update", text: source + "\n", args: "policy=REJECT");
        await Save("add", text: "[Rule]\nDOMAIN,other.example,DIRECT");
        await Save("move", 1);
        var moved = (await ModuleRequest(ListModules))["entries"]!.AsArray();
        if ((bool?)moved[1]?["enabled"] != true || (bool?)moved[0]?["enabled"] != false || (string?)moved[1]?["digest"] == (string?)first["digest"])
            throw new InvalidDataException("Module priority or switch lost");
        await Save("remove", 1);
        await Save("rollback");
        if ((await ModuleRequest(ListModules))["entries"]!.AsArray().Count != 2) throw new InvalidDataException("Rollback lost entry");
        var render = ModuleInput("render", 0, 0, "", "");
        var revision = ModuleRevision(await ModuleRequest(ListModules));
        var rewrite = await ExerciseRewritePanel(revision);
        if (revision != ModuleRevision(await ModuleRequest(ListModules)) || await ReadSource() != original)
            throw new InvalidDataException("Rewrite preview changed saved modules or profile");
        bool compared = false;
        if (await ReviewModules(revision, render, true, Approve, summary =>
            { compared = summary.Contains("规则") && !summary.Contains("private.example"); return Task.FromResult(false); }) ||
            !compared || profilePath != fixture || await ReadSource() != original) throw new InvalidDataException("Module comparison switched source");
        if (!await ReviewModules(revision, render, true, Approve, _ => Task.FromResult(true)) ||
            subscriptionCache == null || !(await ReadSource()).Contains("private.example,REJECT") || runtime.Running)
            throw new InvalidDataException("Confirmed offline module copy missing");
        var copy = subscriptionCache;
        if (!await Preview(fixture, confirm: _ => Task.FromResult(true)) || File.Exists(copy) || await ReadSource() != original)
            throw new InvalidDataException("Rendered copy not released");
        await Save("disable", 1);
        if ((bool?)(await ModuleRequest(ListModules))["entries"]?[1]?["enabled"] != false) throw new InvalidDataException("Switch not persisted");
        Console.WriteLine("module-library: disabled import, stale review, arguments, move, rollback, compare, private copy cleanup and disable passed");
        await rewrite.Run(false);
        if (!rewrite.Result.Text.Contains("模块库已更改")) throw new InvalidDataException("Stale module list accepted");
        rewrite.Revision = ModuleRevision(await ModuleRequest(ListModules));
        await rewrite.Run(false);
        if (!rewrite.Result.Text.Contains("已启用模块 0") || !rewrite.Result.Text.Contains("本地映射 0"))
            throw new InvalidDataException("Disabled module still inspected");
        Console.WriteLine("module-rewrite: themed controls, offline counts, map local, forward, rejection, redaction and stale results passed");

        await Save("update", 1, "[Map Local]\n^http://127[.]0[.]0[.]1:[0-9]+/local data=private status-code=201");
        await Save("enable", 1);
        bool reviewed = false;
        await ReviewRewriteStart(summary =>
        {
            reviewed = summary.Contains("本地映射 1") && summary.Contains("HTTP/1.x") &&
                !summary.Contains("private") && !summary.Contains("127[") && !summary.Contains(ModuleDirectory);
            return Task.FromResult(false);
        });
        if (!reviewed || runtime.Running || runtime.CanControlRewrites) throw new InvalidDataException("Cancelled rewrite start");
        var reviewedSource = selections;
        try
        {
            await ReviewRewriteStart(async _ => { await PickProfile(fixture); return true; });
            throw new Exception("Rewrite approval survived source reselection");
        }
        catch (InvalidOperationException) when (!ReferenceEquals(reviewedSource, selections)) { }
        if (runtime.Running) throw new InvalidDataException("Replaced source launched");
        // Change only a non-rewrite module: matching rule counts alone cannot authorize a different library.
        try
        {
            await ReviewRewriteStart(async _ => { await Save("enable", 0); return true; });
            throw new Exception("Stale library launched");
        }
        catch (EndOfStreamException) { }
        if (runtime.Running || runtime.CanControlRewrites) throw new InvalidDataException("Stale grant retained");
        await ExerciseRewriteSession();
    }

    private async Task ExerciseRemoteModules(string fixture)
    {
        var original = await ReadSource();
        var report = await ModuleRequest(ListModules);
        var revision = ModuleRevision(report);
        var entries = report["entries"]!.AsArray();
        var form = new RemoteModulePanel();
        form.Arguments.Text = "policy=private-value";
        foreach (var invalid in new[] { "http://modules.example/private", "https://private@modules.example/path",
            "https://modules.example:8443/path", "https://modules.example/path?private", "https://modules.example/path#private",
            "https://127.0.0.1/path", "https://modules.example/" + new string('界', 2800) })
        {
            form.Address.Text = invalid;
            try { form.Read("remote_add", -1, entries); throw new Exception("Invalid remote module address accepted"); }
            catch (InvalidDataException) { }
        }
        form.Address.Text = "https://modules.example/private-path";
        try { form.Read("remote_update", -1, entries); throw new Exception("Remote update without a selection"); }
        catch (InvalidDataException) { }
        var update = form.Read("remote_update", 0, entries);
        var add = form.Read("remote_add", -1, new System.Text.Json.Nodes.JsonArray());
        // Exercise the review boundary with a local report. No HTTPS fixture is sent to the CLI.
        var row = entries[0]!;
        row["remote_host"] = "modules.example";
        var summary = ModuleSummary(report, update.Target);
        if (!summary.Contains("modules.example") || !summary.Contains((string)row["digest"]!) ||
            !summary.Contains("已开启") || !summary.Contains("重复") || !summary.Contains("覆盖") ||
            !summary.Contains("再次下载") || summary.Contains("private") || summary.Contains("policy") || summary.Contains("https://"))
            throw new InvalidDataException("Incomplete or unredacted remote review");
        try { ModuleSummary(report, add.Target); throw new Exception("Remote add accepted an enabled entry"); }
        catch (InvalidDataException) { }
        row["enabled"] = false;
        if (!ModuleSummary(report, add.Target).Contains("已关闭")) throw new InvalidDataException("Remote add state missing");
        try { ModuleSummary(report, update.Target); throw new Exception("Remote update changed the switch"); }
        catch (InvalidDataException) { }
        row["remote_host"] = "other.example";
        try { ModuleSummary(report, add.Target); throw new Exception("Unreviewed host accepted"); }
        catch (InvalidDataException) { }
        row["remote_host"] = form.Address.Text;
        try { ModuleLabels(report); throw new Exception("URL exposed as a domain"); }
        catch (InvalidDataException) { }

        var refused = """{"op":"remote_update","index":0,"url":"http://127.0.0.1/private","arguments":[["policy","private-value"]]}"""u8.ToArray();
        foreach (var expected in new string?[] { null, revision })
        {
            try { await ModuleRequest(refused, expected, allowRemote: true); throw new Exception("HTTP module accepted"); }
            catch (InvalidDataException error) when (!error.Message.Contains("private")) { }
        }
        var before = selections;
        try
        {
            await ReviewModules(revision, ModuleInput("disable", 0, 0, "", ""), false,
                async _ => { await PickProfile(fixture); return true; });
            throw new Exception("Module confirmation survived source reselection");
        }
        catch (InvalidOperationException) when (!ReferenceEquals(before, selections)) { }
        if (ModuleRevision(await ModuleRequest(ListModules)) != revision || await ReadSource() != original || runtime.Running)
            throw new InvalidDataException("Rejected module operation changed the library or profile");
        Console.WriteLine("module-remote: URL rejection, host and digest review, switch protection, redaction, HTTP refusal, reselection and unchanged library passed");
    }

    private async Task ExerciseRewriteSession()
    {
        using var origin = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        origin.Start();
        async Task Request(bool mapped)
        {
            using var deadline = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(5));
            var token = deadline.Token;
            var proxy = System.Net.IPEndPoint.Parse(runtime.Listener!);
            using var client = new System.Net.Sockets.TcpClient();
            await client.ConnectAsync(proxy.Address, proxy.Port, token);
            using var stream = client.GetStream();
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(
                $"GET http://{origin.LocalEndpoint}/local HTTP/1.1\r\nHost: {origin.LocalEndpoint}\r\nConnection: close\r\n\r\n"), token);
            if (!mapped)
            {
                using var incoming = await origin.AcceptTcpClientAsync(token);
                using var upstream = incoming.GetStream();
                using var reader = new StreamReader(upstream, leaveOpen: true);
                while (await reader.ReadLineAsync(token) is { Length: > 0 }) { }
                await upstream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin"u8.ToArray(), token);
            }
            using var response = new StreamReader(stream);
            var text = await response.ReadToEndAsync(token);
            if (!text.StartsWith(mapped ? "HTTP/1.1 201 " : "HTTP/1.1 200 ") ||
                !text.EndsWith(mapped ? "\r\n\r\nprivate" : "\r\n\r\norigin") || origin.Pending())
                throw new InvalidDataException("Unexpected rewrite response or origin contact");
        }

        await ReviewRewriteStart(_ => Task.FromResult(true));
        Surface.UpdateLayout();
        if (runtime.Rewrites is not { Enabled: true, MapLocal: 0 } initial || LocalModules.IsEnabled ||
            !RewriteState.Text.Contains("实际命中 / 本地映射 0") || !StopRewrite.IsEnabled)
            throw new InvalidDataException("Unconfirmed rewrite startup");
        await Request(true);
        await ClickAndWait(RefreshRewrite);
        if (!RewriteState.Text.Contains("实际命中 / 本地映射 1") || RewriteState.Text.Contains("private"))
            throw new InvalidDataException("Incorrect live hit count");
        await ClickAndWait(ToggleRewrite);
        if (runtime.Rewrites is not { Enabled: false } || !RewriteState.Text.Contains("已暂停"))
            throw new InvalidDataException("Pause not confirmed");
        try { await runtime.SetRewrites(true, initial.Generation); throw new Exception("Stale resume accepted"); }
        catch (System.Net.Http.HttpRequestException error) when (error.StatusCode == System.Net.HttpStatusCode.Conflict) { }
        PaintControls();
        if (ToggleRewrite.IsEnabled) throw new InvalidDataException("Conflicting rewrite change silently rebased");
        await Request(false);
        await ClickAndWait(RefreshRewrite);
        if (runtime.Rewrites is not { Enabled: false, MapLocal: 1 }) throw new InvalidDataException("Paused hit counted");
        await ClickAndWait(ToggleRewrite);
        await Request(true);
        await ClickAndWait(RefreshRewrite);
        if (runtime.Rewrites is not { Enabled: true, MapLocal: 2 }) throw new InvalidDataException("Resume lost snapshot");
        await StopConnection();
        if (runtime.CanControlRewrites || runtime.Rewrites != null || RewriteState.Text.Contains("实际命中"))
            throw new InvalidDataException("Rewrite grant survived stop");
        await StartVerified(true);
        if (runtime.CanControlRewrites || RewriteActions.Visibility != Visibility.Collapsed)
            throw new InvalidDataException("Ordinary start inherited rewrite grant");
        await Request(false);
        await StopConnection();
        Console.WriteLine("rewrite-session: review, cancellation, source change, stale library, loopback map, pause, stale generation, resume, hits and ordinary restart passed");
    }

    private async Task ClickAndWait(Button button)
    {
        await WaitForLayout(button);
        if (button.ActualTheme != Surface.RequestedTheme || !button.IsEnabled)
            throw new InvalidDataException($"Unavailable {button.Name} control: theme={button.ActualTheme}/{Surface.RequestedTheme}, enabled={button.IsEnabled}");
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var token = button.RegisterPropertyChangedCallback(Control.IsEnabledProperty, (_, _) =>
        {
            if (button.IsEnabled) done.TrySetResult();
        });
        try
        {
            var peer = new Microsoft.UI.Xaml.Automation.Peers.ButtonAutomationPeer(button);
            ((Microsoft.UI.Xaml.Automation.Provider.IInvokeProvider)peer).Invoke();
            await done.Task.WaitAsync(TimeSpan.FromSeconds(35));
        }
        finally { button.UnregisterPropertyChangedCallback(Control.IsEnabledProperty, token); }
    }

    private async Task<RewritePanel> ExerciseRewritePanel(string revision)
    {
        var rewrite = new RewritePanel(this) { Revision = revision };
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = "本机模块库", Content = rewrite.View, CloseButtonText = "关闭" };
        var opened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        dialog.Opened += (_, _) => opened.TrySetResult();
        var showing = dialog.ShowAsync();
        try
        {
            await opened.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await ClickAndWait(rewrite.Inspect);
            if (!rewrite.Result.Text.Contains("离线检查 · 未生效 · 已启用模块 1") ||
                !rewrite.Result.Text.Contains("本地映射 1 · 网址 0 · 头部 0 · 正文 0"))
                throw new InvalidDataException("Incorrect offline rule counts");
            rewrite.Input.Text = "https://a.test/local?secret=redacted";
            await ClickAndWait(rewrite.Test);
            var hit = rewrite.Result.Text;
            if (!hit.Contains("本地映射 · 索引 0 · 状态码 201") || hit.Contains("private") || hit.Contains("a.test") || hit.Contains("secret"))
                throw new InvalidDataException("Incorrect or unredacted local match");
            rewrite.Input.Text = "https://a.test/other";
            if (rewrite.Result.Text != "") throw new InvalidDataException("Old match retained after editing");
            await ClickAndWait(rewrite.Test);
            if (!rewrite.Result.Text.Contains("原样转发") || !rewrite.Result.Text.Contains("请求头 0 · 响应头 0 · 响应正文 0"))
                throw new InvalidDataException("Incorrect forward result");
            var pending = rewrite.Run(true);
            rewrite.Input.Text = "https://a.test/local";
            await pending;
            if (rewrite.Result.Text != "") throw new InvalidDataException("Late result restored");
            foreach (var invalid in new[] { "https://private@a.test/local", "https://a.test/" + new string('界', 2800) })
            {
                rewrite.Input.Text = invalid;
                await ClickAndWait(rewrite.Test);
                if (!rewrite.Result.Text.StartsWith("试匹配失败") || rewrite.Result.Text.Contains("private") || rewrite.Result.Text.Contains("a.test"))
                    throw new InvalidDataException("Invalid URL accepted or disclosed");
            }
            rewrite.Input.Text = "";
            return rewrite;
        }
        finally { dialog.Hide(); await showing; }
    }

    private async Task ExerciseSourceEdit(string fixture)
    {
        var bytes = await File.ReadAllBytesAsync(fixture);
        var original = await ReadSource();
        var annotated = "# 示例\r\n" + original;
        const string ruleDraft = "# 示例\r\nrules:\r\n  - MATCH,DIRECT # keep";
        var listing = await WithDraft(ruleDraft, (path, _) => Tool("profile", "fields", "--profile", path));
        if ((string?)listing["fields"]?[0]?["path"] != "rule.0" || FieldTitle("rule.0") != "规则 1")
            throw new InvalidDataException("Missing rule selector");
        const string dnsSource = "dns:\r\n  enhanced-mode: fake-ip # keep\r\nrules: []\r\n";
        var dnsMode = DnsModes.Single(item => item.Label == "Redir-Host");
        if (await PatchDraft(dnsSource, "dns.enhanced-mode", dnsMode.Key) != dnsSource.Replace("fake-ip", "redir-host"))
            throw new InvalidDataException("DNS display value changed the source spelling or layout");
        var rule = await PatchDraft(ruleDraft, "rule.0", "MATCH,REJECT");
        if (rule != ruleDraft.Replace("MATCH,DIRECT", "MATCH,REJECT") || await ReadSource() != original)
            throw new InvalidDataException("Unexpected rule edit");
        var many = "# 示例\r\nrules:\r\n" + string.Concat(Enumerable.Range(0, 32).Select(i => $"  - DOMAIN,n{i}.test,DIRECT # {i}\r\n")) + "  - MATCH,REJECT";
        var first = await ReadRules(many, 0);
        var last = await ReadRules(many, 32);
        if (first.Rows.Count != 32 || last.Rows is not ["MATCH,REJECT"] || first.Total != 33) throw new InvalidDataException("Rule pagination");
        var moved = await ChangeRule(first, many, "move", 0, "32");
        if (!moved.EndsWith("  - DOMAIN,n0.test,DIRECT # 0") || await ChangeRule(await ReadRules(moved, 32), moved, "move", 32, "0") != many)
            throw new InvalidDataException("Cross-page move changed comments");
        try { await ChangeRule(first, moved, "delete", 0, "delete"); throw new Exception("Stale rule accepted"); }
        catch (InvalidDataException) { }
        const string empty = "# 示例\r\nrules: [] # keep\r\nmode: rule\r\n";
        var added = await ChangeRule(await ReadRules(empty, 0), empty, "insert", 0, "MATCH,DIRECT");
        var replaced = await ChangeRule(await ReadRules(added, 0), added, "replace", 0, "MATCH,REJECT");
        if (replaced != "# 示例\r\nrules: # keep\r\n  - 'MATCH,REJECT'\r\nmode: rule\r\n" ||
            await ChangeRule(await ReadRules(replaced, 0), replaced, "delete", 0, "delete") != empty || await ReadSource() != original)
            throw new InvalidDataException("Rule list round trip");
        Console.WriteLine("rule-list: pagination, move, stale rejection, first insert, replace and last deletion passed");
        var structured = await PatchDraft(annotated, "mode", "global");
        if (structured != annotated.Replace("mode: rule", "mode: global"))
            throw new InvalidDataException("Unexpected structured edit");
        bool reviewed = false;
        if (await PreviewEdit(original, structured, summary => {
            reviewed = summary.Contains("路由模式 规则 → 全局");
            return Task.FromResult(false);
        }) || !reviewed || await ReadSource() != original) throw new InvalidDataException("Structured review changed profile");
        var changed = original + "\n# reviewed copy\n";
        foreach (var invalid in new[] { original, "", "rules: [", new string('界', EditLimit / 3 + 1) })
        {
            try
            {
                await PreviewEdit(original, invalid, _ => throw new InvalidOperationException("Invalid draft reached confirmation"));
                throw new InvalidOperationException("Accepted invalid draft");
            }
            catch (InvalidDataException) { }
        }
        if (await PreviewEdit(original, changed, _ => Task.FromResult(false)) || profilePath != fixture || subscriptionCache != null)
            throw new InvalidDataException("Cancelled draft replaced profile");
        if (!await PreviewEdit(original, changed, summary => Task.FromResult(summary.Contains("规则"))) ||
            subscriptionCache == null || profilePath != subscriptionCache || await ReadSource() != changed)
            throw new InvalidDataException("Confirmed copy missing");

        var prior = subscriptionCache;
        var hash = reviewedHash;
        ruleStore = "smoke-only";
        try
        {
            await PreviewEdit(changed, original, _ => { hadRuntime = true; return Task.FromResult(true); });
            throw new InvalidDataException("Published after connection state changed");
        }
        catch (InvalidOperationException) when (hadRuntime) { }
        finally { hadRuntime = false; }
        if (profilePath != prior || subscriptionCache != prior || reviewedHash != hash || ruleStore != "smoke-only" || await ReadSource() != changed)
            throw new InvalidDataException("Failed switch damaged previous profile");
        if (!await Preview(fixture, confirm: _ => Task.FromResult(true)) || File.Exists(prior) ||
            ruleStore != null || subscriptionCache != null || profilePath != fixture || !bytes.SequenceEqual(await File.ReadAllBytesAsync(fixture)))
            throw new InvalidDataException("Profile ownership mismatch");
    }
    // Exercise the actual proxy so the captured chart contains measured transfer rates.
    private async Task SampleLoopbackTraffic()
    {
        using var origin = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        origin.Start();
        using var deadline = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(25));
        var token = deadline.Token;
        var proxy = System.Net.IPEndPoint.Parse(runtime.Listener!);
        var block = new byte[8192];
        foreach (int blocks in new[] { 2, 12, 8, 20, 5, 16 })
        {
            async Task Serve()
            {
                using var client = await origin.AcceptTcpClientAsync(token);
                using var stream = client.GetStream();
                using var reader = new StreamReader(stream, leaveOpen: true);
                while (await reader.ReadLineAsync(token) is { Length: > 0 }) { }
                await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {block.Length * blocks}\r\nConnection: close\r\n\r\n"), token);
                for (int i = 0; i < blocks; i++) await stream.WriteAsync(block, token);
            }
            var serve = Serve();
            using var client = new System.Net.Sockets.TcpClient();
            await client.ConnectAsync(proxy.Address, proxy.Port, token);
            using var stream = client.GetStream();
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"GET http://{origin.LocalEndpoint}/ HTTP/1.1\r\nHost: {origin.LocalEndpoint}\r\nConnection: close\r\n\r\n"), token);
            await stream.CopyToAsync(Stream.Null, token);
            await serve;
            await Task.Delay(1100, token);
            await Refresh();
        }
    }

    private bool OverrideButtonsPainted(RenderTargetBitmap frame, byte[] pixels)
    {
        double scale = OverridePanel.XamlRoot.RasterizationScale;
        bool Painted(Button button)
        {
            var origin = button.TransformToVisual(OverridePanel).TransformPoint(default);
            var fill = ((Microsoft.UI.Xaml.Media.SolidColorBrush)button.Background).Color;
            bool Filled(double x, double y)
            {
                int col = (int)Math.Floor((origin.X + x) * scale);
                int row = (int)Math.Floor((origin.Y + y) * scale);
                if (col < 0 || row < 0 || col >= frame.PixelWidth || row >= frame.PixelHeight) return false;
                int i = 4 * (row * frame.PixelWidth + col);
                return pixels[i] == fill.B && pixels[i + 1] == fill.G && pixels[i + 2] == fill.R && pixels[i + 3] == 255;
            }
            // Both sides of the seam, the bottom edge, and both sides of the diagonal.
            double w = button.ActualWidth, h = button.ActualHeight;
            return Filled(8, h - 7.5) && Filled(8, h - 5.5) && Filled(8, h - 1.5) &&
                Filled(w - 2.5, h - 5.5) && !Filled(w - 1.5, h - 1.5);
        }
        return Painted(DnsSave) && Painted(LocalPreview);
    }

    private static async Task Capture(FrameworkElement element, string view, string theme, string commit, string directory,
        int? outerWidth = null, int? outerHeight = null, Func<RenderTargetBitmap, byte[], bool>? ready = null)
    {
        for (int i = 0; i < 40 && (!element.IsLoaded || element.ActualWidth < 1); i++) await Task.Delay(100);
        // A hosted session need not continuously fire CompositionTarget.Rendering.
        // Wait for the actual target pixels, and save the final frame even on failure.
        var bitmap = new RenderTargetBitmap();
        byte[] pixels;
        bool visible;
        long start = Environment.TickCount64;
        do
        {
            element.UpdateLayout();
            await bitmap.RenderAsync(element);
            pixels = (await bitmap.GetPixelsAsync()).ToArray();
            visible = ready == null || ready(bitmap, pixels);
            if (visible || Environment.TickCount64 - start >= 2000) break;
            await Task.Delay(50);
        } while (true);
        if (bitmap.PixelWidth < 200 || bitmap.PixelHeight < 100 || pixels.Distinct().Take(16).Count() < 16)
            throw new InvalidDataException("Empty capture");
        string name = $"{view}-{theme}-{bitmap.PixelWidth}x{bitmap.PixelHeight}-{commit}";
        Directory.CreateDirectory(directory);
        using var memory = new InMemoryRandomAccessStream();
        var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, memory);
        encoder.SetPixelData(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied, (uint)bitmap.PixelWidth,
            (uint)bitmap.PixelHeight, 96, 96, pixels);
        await encoder.FlushAsync(); memory.Seek(0);
        using var file = File.Create(Path.Combine(directory, name + ".png"));
        using var read = memory.AsStreamForRead(); await read.CopyToAsync(file);
        await File.WriteAllTextAsync(Path.Combine(directory, name + ".json"), JsonSerializer.Serialize(new
        { view, theme, commit, width = bitmap.PixelWidth, height = bitmap.PixelHeight, outerWidth, outerHeight,
            scale = element.XamlRoot.RasterizationScale, source = "WinUI RenderTargetBitmap",
            origin = view switch { "certificate" => "isolated_local_certificate", "subscriptions" => "isolated_subscription_recovery",
                "sync-destination" or "preference-remote" => "isolated_profile_sync",
                "source-review" => "isolated_profile_review",
                "backup-document" or "preference-document" or "preference-reselect" => "isolated_profile_file",
                "override-protocols" => "offline_settings_preview",
                "template-review" or "profile-conversion-review" => "isolated_local_document_review",
                "feature-groups" => "unconfigured",
                "dns-lab-redir" or "dns-lab-capture" => "isolated_dns_self_test",
                "overview-empty" or "navigation-empty" or "flyout-empty" or "node-conversion-entry" or "node-conversion-empty" => "unconfigured",
                _ => "live_runtime" } }));
        if (!visible) throw new InvalidDataException($"Clipped or missing content in {name}");
    }
}
