using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using System.Runtime.InteropServices.WindowsRuntime;

namespace ClashNext.Instrument;

public sealed partial class TrayWindow
{
    internal ContentDialog? DisconnectPrompt => confirmation;
}

public sealed partial class MainWindow
{
    private async Task WaitForLayout(Control control)
    {
        // Dynamic inventory cells and ContentDialog children can receive Loaded
        // on a later dispatcher pass than their parent or its Opened event.
        using var ready = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        while (!control.IsLoaded || control.ActualWidth <= 0 || control.ActualHeight <= 0)
        {
            Surface.UpdateLayout();
            if (ready.IsCancellationRequested)
                throw new InvalidDataException($"Unarranged {currentPage} control {control.Name}: loaded={control.IsLoaded}, {control.ActualWidth}×{control.ActualHeight}");
            await Task.Delay(16);
        }
    }

    // Exercise the real WinUI command paths, including their Checked / Click handlers.
    private async Task ActivateReading(Control control)
    {
        await WaitForLayout(control);
        ScrollTo(control);
        await Task.Yield();
        Surface.UpdateLayout();
        await InvokeReading(control);
    }

    private async Task InvokeReading(Control control)
    {
        if (!control.IsLoaded || !control.IsEnabled || control.ActualWidth <= 0 || control.ActualHeight <= 0)
            throw new InvalidDataException($"Unavailable {currentPage} control {control.Name}: loaded={control.IsLoaded}, enabled={control.IsEnabled}, {control.ActualWidth}×{control.ActualHeight}");
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Done(object sender, RoutedEventArgs e) => completed.TrySetResult();
        if (control is RadioButton radio)
        {
            if (radio.IsChecked == true) throw new InvalidDataException($"Already selected: {control.Name}");
            radio.Checked += Done;
            try
            {
                ((ISelectionItemProvider)new RadioButtonAutomationPeer(radio)).Select();
                await completed.Task.WaitAsync(TimeSpan.FromSeconds(3));
            }
            finally { radio.Checked -= Done; }
        }
        else
        {
            var button = (Button)control;
            button.Click += Done;
            try
            {
                ((IInvokeProvider)new ButtonAutomationPeer(button)).Invoke();
                await completed.Task.WaitAsync(TimeSpan.FromSeconds(3));
            }
            finally { button.Click -= Done; }
        }
        Surface.UpdateLayout();
    }

    private static readonly string[] GridRegions = ["JP", "HK", "TW", "US", "SG", "KR", "CN"];

    private async Task ExercisePolicySeries(string fixture, string theme, string commit, string output)
    {
        // Separate loopback ports force different actual rule matches. No exit or latency data
        // is injected: all seven policies select DIRECT, and the named proxy nodes are not probed.
        string[] policies = ["流媒体", "节点选择", "AI 服务", "Apple", "自动选择", "漏网之鱼", "直连"];
        var origins = policies.Select(_ => new TcpListener(IPAddress.Loopback, 0)).ToArray();
        static Task<bool> Approve(string _) => Task.FromResult(true);
        try
        {
            foreach (var listener in origins) listener.Start();
            var draft = new StringBuilder("mode: rule\nproxies:\n");
            for (int i = 0; i < GridRegions.Length; i++)
            {
                string options = (i % 3) switch
                {
                    0 => "type: ss, cipher: aes-128-gcm, password: local-test",
                    1 => "type: trojan, password: local-test",
                    _ => "type: vless, uuid: a2597bca-ffff-4aab-ae86-2a0b93d50caf"
                };
                draft.AppendLine($"  - {{name: '{RegionName(GridRegions[i])} {i + 1}', {options}, server: 127.0.0.1, port: {((IPEndPoint)origins[i].LocalEndpoint).Port}}}");
            }
            draft.AppendLine("proxy-groups:");
            // Rule mode compiles only reachable nodes. Keep the transfers on DIRECT.
            for (int i = 0; i < policies.Length; i++)
                draft.AppendLine($"  - {{name: '{policies[i]}', type: select, proxies: [DIRECT, REJECT, '{RegionName(GridRegions[i])} {i + 1}']}}");
            draft.AppendLine("rules:");
            for (int i = 0; i < origins.Length; i++)
                draft.AppendLine($"  - 'DST-PORT,{((IPEndPoint)origins[i].LocalEndpoint).Port},{policies[i]}'");
            draft.AppendLine("  - MATCH,REJECT");
            if (!await PreviewEdit(await ReadSource(), draft.ToString(), Approve)) throw new InvalidDataException("Traffic profile not reviewed");
            await StartVerified(true);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            var token = timeout.Token;
            var proxy = IPEndPoint.Parse(runtime.Listener!);
            var payload = new byte[7168];
            for (int i = 0; i < origins.Length; i++)
            {
                using var client = new TcpClient();
                await client.ConnectAsync(proxy.Address, proxy.Port, token);
                using var stream = client.GetStream();
                string address = origins[i].LocalEndpoint.ToString()!;
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"), token);
                using var incoming = await origins[i].AcceptTcpClientAsync(token);
                using var server = incoming.GetStream();
                using var reader = new StreamReader(server, leaveOpen: true);
                while (await reader.ReadLineAsync(token) is { Length: > 0 }) { }
                int size = (i + 1) * 1024;
                await server.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"), token);
                await server.WriteAsync(payload.AsMemory(0, size), token);
                incoming.Close();
                await stream.CopyToAsync(Stream.Null, token);
            }
            await Refresh();
            await ActivateReading(destinations["overview"]);
            // Earlier smoke sessions can contribute other policies to the same persisted calendar day.
            if (daily == null || daily.Policies.Sum(s => s.Value) != daily.Total.Bytes || PolicyRing.Tag is not DistributionRing ring ||
                ring.Arcs.Children.Count != daily.Policies.Length || daily.Exits.Keys.Any(key => key != ""))
                throw new InvalidDataException("Measured policy shares merged or fabricated an exit");
            var colors = new System.Collections.Generic.HashSet<global::Windows.UI.Color>();
            foreach (string name in policies)
            {
                int i = Array.FindIndex(daily.Policies, p => p.Label == ClashNext.Windows.Presentation.Alias(name, "Group"));
                if (i < 0 || daily.Policies[i].Value < 1024 || ring.Arcs.Children[i] is not Microsoft.UI.Xaml.Shapes.Path arc ||
                    arc.Stroke is not SolidColorBrush brush || (!HighContrast && !colors.Add(brush.Color)))
                    throw new InvalidDataException("Independent policy transfers must have distinct rendered series");
                AssertInk(brush, SeriesBrush(PolicyColor(name)), $"daily policy {name}");
            }
            ScrollTo(RateCard);
            await Task.Yield();
            await Capture(Surface, "policy-series", theme, commit, output);
            await ActivateReading(destinations["rules"]);
            if (RuleHits.Children.Count != policies.Length) throw new InvalidDataException("Port-specific policy counts disagree");
            await Capture(Surface, "rule-series", theme, commit, output, ready: PageHeadingVisible);
            await ActivateReading(destinations["nodes"]);
            if (NodeCards.Children.Count != GridRegions.Length || wingValues["nodes"].Value.Text != Unsampled ||
                NodeHealthSummary.Text != $"共 {GridRegions.Length} 个节点 │ 可用性未采样" ||
                NodeCards.Children.OfType<Button>().Any(cell => !AutomationProperties.GetName(cell).Contains("状态 未采样")))
                throw new InvalidDataException("Unprobed nodes must be counted without reporting availability");
            await Capture(Surface, "node-series", theme, commit, output, ready: PageHeadingVisible);
            await ExerciseInventoryViews(theme, commit, output);
            await StopConnection();
        }
        finally { foreach (var listener in origins) listener.Dispose(); }
        if (!await Preview(fixture, confirm: Approve)) throw new InvalidDataException("Traffic profile not restored");
    }

    private async Task ExerciseInventoryViews(string theme, string commit, string output)
    {
        // Use the live, unprobed policy profile for both captures. A claim is visible on
        // its grid tile but must never turn into a measured exit on the map.
        if (wingValues["trace"].Value.Text != Unsampled || !HealthReadings.Text.Contains("出口不符 未采样") ||
            !((string)((ComboBoxItem)NodeFilter.Items[2]).Content).Contains(Unsampled))
            throw new InvalidDataException("No comparable exits were reported as zero mismatches");
        NodeFilter.SelectedIndex = 2;
        if (NodeCards.Children.Count != 0) throw new InvalidDataException("Unmeasured exit passed the mismatch filter");
        NodeFilter.SelectedIndex = 3;
        if (NodeCards.Children.Count != GridRegions.Length) throw new InvalidDataException("Unconfirmed exits missing from filter");
        NodeFilter.SelectedIndex = 0;
        // TextChanged is queued. Wait for the actual event, not one dispatcher
        // turn, before inspecting the cards rebuilt by the production handler.
        async Task Query(string text)
        {
            var changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            void Changed(object sender, TextChangedEventArgs args) => changed.TrySetResult();
            Search.TextChanged += Changed;
            try
            {
                Search.Text = text;
                await changed.Task.WaitAsync(TimeSpan.FromSeconds(3));
            }
            finally { Search.TextChanged -= Changed; }
            Surface.UpdateLayout();
        }
        await Query("  jP  ");
        if (NodeCards.Children.Count != 1 || (string)((Button)NodeCards.Children[0]).Tag != "日本 1" ||
            !InventoryReading.Text.Contains("标称日本") || !InventoryReading.Text.Contains("未核验"))
            throw new InvalidDataException($"Expected one unverified JP claim, found {NodeCards.Children.Count} cards");
        await Capture(Surface, "node-filtered", theme, commit, output, ready: PageHeadingVisible);
        await Query("");
        if (NodeCards.Children.Count != GridRegions.Length)
            throw new InvalidDataException("Clearing the region query did not restore the inventory");
        Console.WriteLine($"inventory-search/{theme}: padded JP query and clear restored all readings");
        var tabs = new[] { ListViewTab, GridViewTab, MapViewTab };
        Surface.UpdateLayout();
        var positions = tabs.Select(t => t.TransformToVisual(InventoryTabs).TransformPoint(default).X).ToArray();
        async Task SelectView(RadioButton tab, string label)
        {
            if (!tab.Focus(FocusState.Keyboard)) throw new InvalidDataException("Node view did not accept keyboard focus");
            await InvokeReading(tab);
            var body = (StackPanel)tab.Content;
            var caption = (TextBlock)body.Children[1];
            var glyph = (Viewbox)body.Children[0];
            if (tab.IsChecked != true || tab.FocusState == FocusState.Unfocused || AutomationProperties.GetName(tab) != label || caption.Text != label ||
                tab.ActualWidth < 44 || tab.ActualHeight < 44 || caption.IsTextTrimmed || glyph.ActualWidth < 20 ||
                glyph.TransformToVisual(tab).TransformPoint(default).Y + glyph.ActualHeight > caption.TransformToVisual(tab).TransformPoint(default).Y)
                throw new InvalidDataException($"Missing node view glyph, full label or hit area for {label}");
            AssertGlyph(glyph, caption, (Brush)Palette["OnAccentBrush"]);
            for (int i = 0; i < tabs.Length; i++)
                if (Math.Abs(positions[i] - tabs[i].TransformToVisual(InventoryTabs).TransformPoint(default).X) > .5)
                    throw new InvalidDataException("Selecting a node view moved the next target");
        }
        await SelectView(ListViewTab, "列表");
        await Capture(Surface, "node-list", theme, commit, output, ready: PageHeadingVisible);
        if (InspectorViewport.Visibility != Visibility.Collapsed ||
            NodeCards.Children.OfType<Button>().Any(b => !AutomationProperties.GetName(b).Contains("握手 RTT 未采样")))
            throw new InvalidDataException("List lost handshake status or retained the grid inspector");
        foreach (bool map in new[] { true, false })
        {
            await SelectView(map ? MapViewTab : GridViewTab, map ? "出口地图" : "方格");
            var next = NodeCards.Children.OfType<Button>().First(b => (string)b.Tag != inventoryKey);
            await ActivateReading(next);
            if (inventoryKey != (string)next.Tag || !InventoryName.Text.Contains(ClashNext.Windows.Presentation.Alias(inventoryKey, "Node")) ||
                !InventoryReading.Text.Contains("未核验") || InventoryRtt.Text != Unsampled || InspectorViewport.Visibility != Visibility.Visible)
                throw new InvalidDataException("Selected node did not update its unmeasured readout");
            for (int i = 0; i < GridRegions.Length; i++)
            {
                string region = RegionName(GridRegions[i]);
                string key = $"{region} {i + 1}";
                var card = NodeCards.Children.OfType<Button>().Single(b => (string)b.Tag == key);
                var face = (Grid)card.Content;
                var content = (StackPanel)face.Children[2];
                var protocol = (Border)content.Children[1];
                var reading = (TextBlock)content.Children[2];
                if (reading.IsTextTrimmed || reading.ActualHeight <= 0 || reading.ActualHeight > (map ? 2 : 3) * reading.LineHeight + 1 ||
                    (!map && !reading.Text.Contains("测速 未采样")))
                    throw new InvalidDataException($"Node reading wrapped a status or omitted a measurement: {reading.Text}, {reading.ActualHeight}");
                string slot = (i % 3) switch { 0 => "teal", 1 => "steel", _ => "violet" };
                AssertInk(protocol.BorderBrush, SeriesBrush(slot), $"node protocol {slot}");
                AssertInk(card.BorderBrush, SeriesBrush(map ? "slate" : GridRegions[i]), $"node region {region}");
                string text = AutomationProperties.GetName(card);
                string expected = (i % 3) switch { 0 => "SS", 1 => "Trojan", _ => "VLESS" };
                if (!text.Contains($"，{expected} │ 标称{region}") || ((TextBlock)protocol.Child).Text != $"{expected}\n标称{region}")
                    throw new InvalidDataException($"Protocol differs between card and accessibility label: {expected}");
                if (card.BorderThickness.Top <= 1 || face.Children[1].Visibility != Visibility.Visible ||
                    !text.Contains($"标称{region}") || !text.Contains("未核验") || text.Contains("出口不符") || text.Contains(key) ||
                    content.Children[3].Visibility != Visibility.Collapsed)
                    throw new InvalidDataException("Claim, alias, hatch or exit warning disagrees with the unprobed profile");
            }
            tray.ShowAtTray();
            var stats = (Grid)tray.Root.FindName("QuickStats");
            await ActivateReading(stats.Children.OfType<Button>().Single(b => (string)b.Tag == "nodes"));
            await Capture(Surface, map ? "node-map" : "node-grid", theme, commit, output, ready: PageHeadingVisible);
            var top = PageHeading.TransformToVisual(PageRegion).TransformPoint(default).Y;
            var bodyTop = Scroller.TransformToVisual(PageRegion).TransformPoint(default).Y;
            var searchTop = Search.TransformToVisual(Scroller).TransformPoint(default).Y;
            if (tray.AppWindow.IsVisible || currentPage != "nodes" || Scroller.VerticalOffset > 0.5 ||
                top < 0 || top + PageHeading.ActualHeight > bodyTop + 0.5 || Scroller.ActualHeight < 1 ||
                searchTop < 0 || Search.ActualHeight <= 0 || searchTop + Search.ActualHeight > Scroller.ActualHeight ||
                (map ? MapViewTab : GridViewTab).IsChecked != true || inventoryKey != (string)next.Tag)
                throw new InvalidDataException($"Tray navigation clipped the node controls or lost selection: heading={top}, search={searchTop}, scroll={Scroller.VerticalOffset}");
            Console.WriteLine($"tray-heading/{theme}: both node heading labels visible after tray navigation, search={searchTop}, scroll={Scroller.VerticalOffset}");
        }
        Console.WriteLine($"inventory-tabs/{theme}: list, map and grid icons, labels, keyboard focus and unmeasured readings passed");
        await ExerciseInventoryWidths(theme, commit, output);
    }

    private async Task ExerciseInventoryWidths(string theme, string commit, string output)
    {
        var original = AppWindow.Size;
        int chrome = original.Width - AppWindow.ClientSize.Width;
        double scale = Surface.XamlRoot.RasterizationScale;
        foreach (int content in new[] { 899, 900, 1000, 1001, 1280 })
        {
            int width = chrome + (int)Math.Round((content + RailWidth) * scale);
            await ResizeCaptureWindow(width, 900);
            bool paired = content >= 900;
            double minimum = content <= 1000 ? 102 : 116;
            var first = (Button)NodeCards.Children[0];
            var second = (Button)NodeCards.Children[1];
            double gap = second.TransformToVisual(first).TransformPoint(default).X - first.ActualWidth;
            if (Math.Abs(Scroller.ActualWidth - content) > 1 || Grid.GetColumn(InspectorViewport) != (paired ? 1 : 0) ||
                Grid.GetRow(InspectorViewport) != (paired ? 0 : 1) || Math.Abs(gap - 12) > 1 ||
                first.ActualWidth < minimum - 1 || first.ActualHeight < 108 ||
                NodeViewport.ActualWidth >= (NodeCards.ColumnDefinitions.Count + 1) * (minimum + 12) - 12 ||
                (paired && (Math.Abs(InspectorViewport.ActualWidth - Math.Max(280, InventoryBody.ActualWidth * .26)) > 1 ||
                    Math.Abs(InspectorViewport.TransformToVisual(NodeViewport).TransformPoint(default).X - NodeViewport.ActualWidth - 20) > 1)))
                throw new InvalidDataException($"Node layout at {content}: grid={NodeViewport.ActualWidth}, cell={first.ActualWidth}, gap={gap}, reader={InspectorViewport.ActualWidth}");
            foreach (Button card in NodeCards.Children)
            {
                var body = (StackPanel)((Grid)card.Content).Children[2];
                var metadata = (TextBlock)((Border)body.Children[1]).Child;
                if (metadata.IsTextTrimmed || metadata.ActualHeight <= metadata.LineHeight ||
                    metadata.ActualHeight > 2 * metadata.LineHeight + 1)
                    throw new InvalidDataException($"Protocol or claimed region split at {content} DIP: {metadata.ActualHeight}");
            }
            await Capture(Surface, $"node-width-{content}", theme, commit, output, width, 900, PageHeadingVisible);
            Console.WriteLine($"inventory-width/{theme}: {content} DIP, {NodeCards.ColumnDefinitions.Count} columns, cell={first.ActualWidth}, reader={InspectorViewport.ActualWidth}, paired={paired}");
        }
        await ResizeCaptureWindow(original.Width, original.Height);
        if (InspectorViewport.ScrollableHeight < 1) throw new InvalidDataException("No scrollable node readout");
        InspectorViewport.ChangeView(null, InspectorViewport.ScrollableHeight, null, true);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        while (InspectorViewport.VerticalOffset < 1 || InspectorViewport.VerticalOffset + 1 < InspectorViewport.ScrollableHeight)
            await Task.Delay(16, deadline.Token);
        double before = InspectorViewport.VerticalOffset;
        await Refresh();
        Surface.UpdateLayout();
        if (Math.Abs(InspectorViewport.VerticalOffset - before) > 1)
            throw new InvalidDataException("Refreshing the selected node interrupted the readout");
        var next = NodeCards.Children.OfType<Button>().First(b => (string)b.Tag != inventoryKey);
        if (!next.Focus(FocusState.Keyboard)) throw new InvalidDataException("Cannot focus the next node");
        await InvokeReading(next);
        bool ReadoutVisible(RenderTargetBitmap frame, byte[] pixels)
        {
            double y = InventoryName.TransformToVisual(InspectorViewport).TransformPoint(default).Y;
            return PageHeadingVisible(frame, pixels) && InspectorViewport.VerticalOffset <= .5 && y >= -.5 &&
                y + InventoryName.ActualHeight <= InspectorViewport.ViewportHeight + .5 && !InventoryName.IsTextTrimmed &&
                PaintedRows(Surface, InventoryName, InventoryName.Foreground, 8, frame, pixels);
        }
        await Capture(Surface, "node-readout-return", theme, commit, output, ready: ReadoutVisible);
        if (next.FocusState == FocusState.Unfocused || inventoryKey != (string)next.Tag ||
            !InventoryName.Text.Contains(ClashNext.Windows.Presentation.Alias(inventoryKey, "Node")) ||
            AutomationProperties.GetItemStatus(next) != "已选中，查看读数" ||
            NodeCards.Children.OfType<Button>().Count(b => ((Grid)b.Content).Children.Count > 3 &&
                ((Grid)b.Content).Children[3].Visibility == Visibility.Visible) != 1)
            throw new InvalidDataException("Keyboard target, selection corners and readout disagree");
        Console.WriteLine($"inventory-readout/{theme}: refresh retained {before}, keyboard selection returned to {InspectorViewport.VerticalOffset}");
    }

    private bool PageHeadingVisible(RenderTargetBitmap frame, byte[] pixels)
    {
        // Check both labels in the exact saved BGRA frame. Rendering the text
        // blocks separately would miss clipping caused by the parent viewport.
        if (Scroller.VerticalOffset > 0.5 || pixels[3] == 0) return false;
        var ink = (SolidColorBrush)DestinationInk(currentPage);
        if (Heading.IsTextTrimmed || !PaintedRows(Surface, Heading, ink, Heading.FontSize * .45, frame, pixels)) return false;
        var page = Pages.Single(p => p.Id == currentPage);
        if (page.Title == page.English) return PageLabel.Visibility == Visibility.Collapsed;
        var title = Heading.TransformToVisual(PageHeading).TransformPoint(default);
        var english = PageLabel.TransformToVisual(PageHeading).TransformPoint(default);
        return !PageLabel.IsTextTrimmed && PageLabel.Text == page.English && english.X >= title.X + Heading.ActualWidth &&
               english.Y >= title.Y && english.Y + PageLabel.ActualHeight <= title.Y + Heading.ActualHeight + .5 &&
               PaintedRows(Surface, PageLabel, ink, PageLabel.FontSize * .45, frame, pixels);
    }

    private static bool PaintedRows(FrameworkElement root, FrameworkElement item, Brush brush, double minHeight,
        RenderTargetBitmap frame, byte[] pixels)
    {
        double scale = root.XamlRoot.RasterizationScale;
        // RenderTargetBitmap may include transparent stroke bounds above the client.
        int origin = 0;
        while (origin < frame.PixelHeight && pixels[4 * origin * frame.PixelWidth + 3] == 0) origin++;
        if (origin + Math.Round(root.ActualHeight * scale) > frame.PixelHeight) return false;
        var ink = ((SolidColorBrush)brush).Color;
        var p = item.TransformToVisual(root).TransformPoint(default);
        int left = (int)Math.Round(p.X * scale), right = (int)Math.Round((p.X + item.ActualWidth) * scale);
        int first = origin + (int)Math.Round(p.Y * scale), last = origin + (int)Math.Round((p.Y + item.ActualHeight) * scale);
        if (first < origin || left < 0 || last > frame.PixelHeight || right > frame.PixelWidth) return false;
        int rows = 0;
        for (int y = first; y < last; y++)
        {
            for (int x = left; x < right; x++)
            {
                int i = 4 * (frame.PixelWidth * y + x);
                if (Math.Abs(pixels[i] - ink.B) > 36 || Math.Abs(pixels[i + 1] - ink.G) > 36 ||
                    Math.Abs(pixels[i + 2] - ink.R) > 36) continue;
                if (++rows >= minHeight * scale) return true;
                break;
            }
        }
        return false;
    }

    private async Task ExerciseRuleDrill(bool privateGrant)
    {
        await ActivateReading(destinations["rules"]);
        if (RuleHits.Children.Count == 0 || RuleRankings.Visibility != Visibility.Visible || RulePolicyBars.Children.Count == 0)
            throw new InvalidDataException("Completed loopback requests missing from rule rankings");
        var first = (Button)((Border)RuleHits.Children[0]).Child;
        if (((TextBlock)first.Content).Text.Contains("Local", StringComparison.Ordinal))
            throw new InvalidDataException("Rule target bypassed its display alias");
        await ActivateReading(first);
        if (currentPage != "requests" || sessionRule != 0 || ClearRule.Visibility != Visibility.Visible ||
            privateGrant != (requestGrant != null) || privateGrant != (RequestTab.IsChecked == true) ||
            (privateGrant && (RequestRows.Items.Count == 0 || RequestRows.Items.OfType<RequestSummary>().Any(r => r.RuleIndex != 0))) ||
            (!privateGrant && (RequestRows.Items.Count != 0 || SessionPane.Visibility != Visibility.Visible)))
            throw new InvalidDataException("Rule drill-down lost the recorded index or crossed an observation grant");
        await ActivateReading(ClearRule);
        if (sessionRule != null || ClearRule.Visibility != Visibility.Collapsed) throw new InvalidDataException("Rule filter not removable");
    }

    private async Task ExerciseDailyDashboard(string theme, string commit, string output)
    {
        if (daily == null || daily.Total.Down == 0 || measuredBytes != daily.Total.Bytes ||
            distribution.Count != 1 || !distribution.TryGetValue("", out var unknown) || unknown != measuredBytes ||
            DialArcs.Children.Count != 1 || TotalBytes.Text != HumanBytes(unknown))
            throw new InvalidDataException("Closed DIRECT traffic must survive with an unconfirmed exit");
        // Do not use the automation helper's ScrollTo until keyboard focus
        // alone has brought the entire shortcut and its live value on screen.
        if (!HubTotal.Focus(FocusState.Keyboard)) throw new InvalidDataException("Cannot focus the traffic shortcut");
        bool FocusVisible()
        {
            double y = HubTotal.TransformToVisual(Scroller).TransformPoint(default).Y;
            return HubTotal.FocusState == FocusState.Keyboard && HubTotal.ActualHeight > 0 &&
                y >= -0.5 && y + HubTotal.ActualHeight <= Scroller.ViewportHeight + 0.5;
        }
        using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3)))
        {
            while (!FocusVisible())
            {
                if (deadline.IsCancellationRequested)
                {
                    double y = HubTotal.TransformToVisual(Scroller).TransformPoint(default).Y;
                    await Capture(Surface, "traffic-focus-failed", theme, commit, output);
                    throw new InvalidDataException($"Traffic shortcut not visible: focus={HubTotal.FocusState}, top={y}, height={HubTotal.ActualHeight}, viewport={Scroller.ViewportHeight}, scroll={Scroller.VerticalOffset}");
                }
                await Task.Delay(16);
            }
        }
        await Capture(Surface, "traffic-focus", theme, commit, output, ready: (frame, pixels) =>
            FocusVisible() && PaintedRows(Surface, TotalBytes, TotalBytes.Foreground, TotalBytes.FontSize * .45, frame, pixels));
        Console.WriteLine($"traffic-shortcut/{theme}: keyboard focus has brought today's total into view at scroll={Scroller.VerticalOffset}");
        await ActivateReading(HubTotal);
        if (currentPage != "traffic" || PeriodBars.Children.Count != 24 || !NodeBytes.Text.Contains("DIRECT") ||
            NodeBytes.Text.Contains("Local") || PolicyBytes.Text.Contains("Local") || DateStrip.Children.Count == 0 ||
            PolicyMix.Children.Count != daily.Policies.Length || NodeMix.Children.Count != daily.Nodes.Length)
            throw new InvalidDataException("Daily chart or anonymized ledger did not include the loopback traffic");
        bool AtTop(RenderTargetBitmap frame, byte[] pixels)
        {
            double start = DailyBasis.TransformToVisual(Scroller).TransformPoint(default).Y;
            double bottom = PeriodDetail.TransformToVisual(Scroller).TransformPoint(default).Y + PeriodDetail.ActualHeight;
            return Scroller.VerticalOffset <= 0.5 && start >= 0 && DailyBasis.ActualHeight > 0 &&
                DateStrip.ActualHeight > 0 && PeriodBars.ActualHeight >= 118 && bottom <= Scroller.ViewportHeight + 0.5 &&
                PageHeadingVisible(frame, pixels) &&
                PaintedRows(Surface, WeekRange.IsChecked == true ? WeekRange : TodayRange,
                    (Brush)Palette["AccentBrush"], 24, frame, pixels);
        }
        await Capture(Surface, "traffic", theme, commit, output, ready: AtTop);
        Console.WriteLine($"traffic-origin/{theme}: date strip and full hourly chart visible at scroll={Scroller.VerticalOffset}");
        // Both targets are already on screen. The generic navigation helper
        // aligns its target to the top, which is not part of a range change.
        async Task PickVisible(Control control)
        {
            await WaitForLayout(control);
            double y = control.TransformToVisual(Scroller).TransformPoint(default).Y;
            if (y < 0 || y + control.ActualHeight > Scroller.ViewportHeight + .5 || !control.Focus(FocusState.Keyboard))
                throw new InvalidDataException("The range or recorded date is outside the keyboard viewport");
            await InvokeReading(control);
        }
        await PickVisible(WeekRange);
        if (PeriodBars.Children.Count != DateStrip.Children.Count || !PeriodSummary.Text.Contains("合计"))
            throw new InvalidDataException("Week added unobserved dates or omitted the total");
        var dayBar = (Button)PeriodBars.Children[PeriodBars.Children.Count - 1];
        await PickVisible(dayBar);
        if (!PeriodAmount.Text.Contains(daily.Date) || !PeriodAmount.Text.Contains(TotalBytes.Text) ||
            PeriodUp.Text.TrimStart(' ', '│') != TrafficUp.Text || PeriodDown.Text.TrimStart() != TrafficDown.Text)
            throw new InvalidDataException("Date, daily total or transfer directions disagree");
        AssertInk(PeriodUp.Foreground, TrafficUp.Foreground, "selected upload");
        AssertInk(PeriodDown.Foreground, TrafficDown.Foreground, "selected download");
        double pitch = (PeriodBars.ActualWidth + PeriodBars.ColumnSpacing) / 7;
        if (Math.Abs(dayBar.ActualWidth + PeriodBars.ColumnSpacing - pitch) > 1 ||
            AutomationProperties.GetItemStatus(dayBar) != "当前查看")
            throw new InvalidDataException("A sparse week stretched the selected day or lost its reading");
        var plot = (Grid)((StackPanel)dayBar.Content).Children[0];
        await Capture(Surface, "traffic-week", theme, commit, output, ready: (frame, pixels) => AtTop(frame, pixels) &&
            dayBar.FocusState != FocusState.Unfocused &&
            PaintedRows(Surface, plot, SeriesBrush("teal"), 1, frame, pixels) &&
            PaintedRows(Surface, plot, SeriesBrush("steel"), 1, frame, pixels));
        Console.WriteLine($"traffic-week/{theme}: {PeriodBars.Children.Count} recorded days, day={dayBar.ActualWidth}, plot={PeriodBars.ActualWidth}");
        await PickVisible(TodayRange);
        if (PeriodBars.Children.Count != 24 || Scroller.VerticalOffset > .5 || !PeriodSummary.Text.StartsWith("每小时"))
            throw new InvalidDataException("Returning from the recorded day lost the hourly chart origin");
        var trafficSize = AppWindow.Size;
        await ResizeCaptureWindow(500, 820);
        bool NarrowTotals(RenderTargetBitmap frame, byte[] pixels)
        {
            var start = TrafficDirections.TransformToVisual(Scroller).TransformPoint(default);
            double split = FlowBar.TransformToVisual(Scroller).TransformPoint(default).Y + FlowBar.ActualHeight;
            double bottom = PeriodDetail.TransformToVisual(Scroller).TransformPoint(default).Y + PeriodDetail.ActualHeight;
            return PageHeadingVisible(frame, pixels) && Grid.GetRow(TrafficDirections) == 1 && start.Y >= split &&
                PeriodBars.Children.Count == 24 && bottom + 4 <= Scroller.ViewportHeight &&
                PaintedRows(Surface, PeriodDetail, PeriodUp.Foreground, 4, frame, pixels) &&
                PaintedRows(Surface, PeriodDetail, PeriodDown.Foreground, 4, frame, pixels) &&
                !TrafficDirections.IsTextTrimmed && start.X >= 0 && start.X + TrafficDirections.ActualWidth <= Scroller.ViewportWidth + .5 &&
                PaintedRows(Surface, TrafficDirections, TrafficUp.Foreground, 4, frame, pixels) &&
                PaintedRows(Surface, TrafficDirections, TrafficDown.Foreground, 4, frame, pixels);
        }
        await Capture(Surface, "traffic-compact", theme, commit, output, ready: NarrowTotals);
        await ResizeCaptureWindow(trafficSize.Width, trafficSize.Height);
        if (Grid.GetRow(TrafficDirections) != 0 || FlowBar.ActualWidth < 100)
            throw new InvalidDataException("Daily readings did not return to one line after resize");
        await ExerciseDailyCoverage(theme);
        await ActivateReading(destinations["dns"]);
        if (DnsMatrix.Visibility != Visibility.Visible || DnsLegend.Children.Count == 0 ||
            !DnsBasis.Text.Contains("分母") || !CacheHit.Text.Contains("缓存命中"))
            throw new InvalidDataException("Live DNS outcomes or cache denominator missing");
        // Navigation raises Checked before the scroll viewer has presented
        // the new origin. A visible heading alone doesn't prove the matrix fits.
        bool DnsAtTop(RenderTargetBitmap frame, byte[] pixels)
        {
            double top = DnsPanel.TransformToVisual(Scroller).TransformPoint(default).Y;
            double bottom = DnsMatrix.TransformToVisual(Scroller).TransformPoint(default).Y + DnsMatrix.ActualHeight;
            if (top < -0.5 || bottom > Scroller.ViewportHeight + 0.5 || DnsMatrix.ActualHeight <= 0 ||
                DnsMatrix.Children.Count != (DnsRoutes.Length + 2) * (DnsOutcomes.Length + 2) ||
                !PageHeadingVisible(frame, pixels)) return false;
            // These six header stripes exist only above the values, not in
            // the result legend. Check them in the frame that will be saved.
            double scale = Surface.XamlRoot.RasterizationScale;
            int origin = 0;
            while (origin < frame.PixelHeight && pixels[4 * origin * frame.PixelWidth + 3] == 0) origin++;
            for (int c = 0; c < DnsOutcomes.Length; c++)
            {
                var cell = (Border)DnsMatrix.Children[c + 1];
                if (cell.ActualWidth < 1 || ((TextBlock)cell.Child).IsTextTrimmed) return false;
                var pt = cell.TransformToVisual(Surface).TransformPoint(default);
                int x = (int)Math.Round((pt.X + cell.ActualWidth / 2) * scale);
                int y = origin + (int)Math.Round((pt.Y + 1) * scale);
                if (x < 0 || x >= frame.PixelWidth || y < 0 || y >= frame.PixelHeight) return false;
                int i = 4 * (frame.PixelWidth * y + x);
                var color = ((SolidColorBrush)cell.BorderBrush).Color;
                if (pixels[i] != color.B || pixels[i + 1] != color.G || pixels[i + 2] != color.R) return false;
            }
            return true;
        }
        await Capture(Surface, "dns", theme, commit, output, ready: DnsAtTop);
        if (((TextBlock)((Border)DnsMatrix.Children[1]).Child).Text != "Fake-IP")
            throw new InvalidDataException("DNS matrix and reverse lookup use different names for Fake-IP");
        Console.WriteLine($"dns-origin/{theme}: all route rows and six outcome headers visible at scroll={Scroller.VerticalOffset}");
        async Task LeaveFromBottom(string target)
        {
            Scroller.ChangeView(null, Scroller.ScrollableHeight, null, true);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            while (Scroller.VerticalOffset < 1 || Scroller.VerticalOffset + 1 < Scroller.ScrollableHeight)
                await Task.Delay(16, deadline.Token);
            // Request a scroll on a descendant of the about-to-be-hidden page.
            // The destination must win even if that request arrives after Checked.
            ScrollTo(target == "traffic" ? DnsName : RateCard);
            await ActivateReading(destinations[target]);
            if (currentPage != target || destinations[target].FocusState == FocusState.Unfocused)
                throw new InvalidDataException($"Lost destination focus entering {target} from the end of the page");
        }
        await LeaveFromBottom("traffic");
        await Capture(Surface, "traffic-return", theme, commit, output, ready: AtTop);
        await LeaveFromBottom("dns");
        await Capture(Surface, "dns-return", theme, commit, output, ready: DnsAtTop);
        Console.WriteLine($"return-origin/{theme}: traffic and DNS returned from the bottom with navigation focus and full headers");
        await ExerciseRuleDrill(false);
        await ActivateReading(destinations["overview"]);
    }

    private async Task ExerciseDailyCoverage(string theme)
    {
        // Detached samples only, after the live capture. Never publish these as runtime readings.
        var live = sample ?? throw new InvalidDataException("Missing live traffic");
        if (runtime.TrafficHistoryBound != true) throw new InvalidDataException("Expected a bound history store");
        var trayDay = (TextBlock)tray.Root.FindName("DayReading");
        static long At(int hour) => new DateTimeOffset(new DateTime(2026, 1, 4, hour, 0, 0, DateTimeKind.Local)).ToUnixTimeMilliseconds();
        static JsonObject Amount(ulong bytes) => new() { ["uploaded"] = bytes, ["downloaded"] = 0UL };
        var pacific = TimeZoneInfo.FindSystemTimeZoneById("Pacific Standard Time");
        long before = new DateTimeOffset(2026, 3, 8, 9, 30, 0, TimeSpan.Zero).ToUnixTimeMilliseconds();
        var spring = DayWindow("2026-03-08", before, before + 3_600_000, pacific);
        if (spring.Last != 3 || spring.Hours != ((1 << 1) | (1 << 3)) || !spring.Label.EndsWith("01:30:00–03:30:00"))
            throw new InvalidDataException("Spring-forward gap became a zero reading");
        string Hour(int i) => AutomationProperties.GetName(PeriodBars.Children[i]);
        void Render(JsonObject reading)
        {
            // Live polls deliver separate trees. Editing the retained tree in
            // place would make a changed interval look like an idle refresh.
            sample = (JsonObject)reading.DeepClone();
            PaintDaily();
            PaintListener(reading);
            PaintTrayTraffic();
        }
        var hours = new JsonArray();
        for (int i = 0; i < 24; i++) hours.Add(i == 10 ? null : Amount(i == 7 ? 3UL : i == 13 ? 8UL : 0UL));
        var day = Amount(11);
        day["routes"] = new JsonArray(Amount(11));
        day["hourly"] = hours;
        day["date"] = "2026-01-04";
        day["from_unix_ms"] = At(8);
        day["persisted"] = true;
        var reading = new JsonObject { ["traffic"] = new JsonObject { ["daily"] = day }, ["sampled_unix_ms"] = At(12),
            ["capabilities"] = new JsonObject { ["traffic_history"] = true } };
        try
        {
            Render(reading);
            if (!Hour(7).Contains("3 B") || !Hour(8).Contains("0 B") || !Hour(10).Contains(Unsampled) ||
                !Hour(13).Contains("8 B") || !Hour(14).Contains("未到") || !PeriodSummary.Text.Contains("13 时 8 B"))
                throw new InvalidDataException("Hourly traffic confused missing, zero and measured hours after a clock change");
            Grid Plot(int index) => (Grid)((StackPanel)((Button)PeriodBars.Children[index]).Content).Children[0];
            var baseline = (Border)Plot(8).Children[0];
            if (baseline.Height != 3 || ((Border)Plot(10).Children[0]).Height != 0 ||
                Plot(10).Children[2].Visibility != Visibility.Visible || Plot(8).Children[2].Visibility != Visibility.Collapsed ||
                Plot(14).Children[2].Visibility != Visibility.Collapsed || Plot(14).Children[4].Visibility != Visibility.Visible ||
                Plot(10).Children[4].Visibility != Visibility.Collapsed || Plot(8).Children[4].Visibility != Visibility.Collapsed ||
                ((Button)PeriodBars.Children[10]).IsEnabled || ((Button)PeriodBars.Children[14]).IsEnabled)
                throw new InvalidDataException("Measured zero, missing data and future hours need distinct markers and actions");
            await ActivateReading((Button)PeriodBars.Children[9]);
            if (!PeriodAmount.Text.Contains("09 时") || !PeriodAmount.Text.Contains("0 B"))
                throw new InvalidDataException("An observed zero was not selectable");
            AssertInk(((Border)Plot(13).Children[1]).Background, SeriesBrush("steel"), "hourly upload");
            var smallUp = (Border)Plot(7).Children[1];
            var largeDown = (Border)Plot(7).Children[0];
            hours[7]!["uploaded"] = 1UL;
            hours[7]!["downloaded"] = 999UL;
            Render(reading);
            if (smallUp.Height < 1 || largeDown.Height < 112 || smallUp.Margin.Bottom + smallUp.Height > 116 ||
                largeDown.Margin.Bottom < 2 || !Hour(7).Contains("1 B"))
                throw new InvalidDataException("Selection hid the small upload or changed its reading");
            hours[7] = Amount(3);
            day["observed_hours"] = (1 << 8) | (1 << 12);
            Render(reading);
            if (!Hour(8).Contains("0 B") || !Hour(9).Contains(Unsampled) || !Hour(11).Contains(Unsampled) ||
                !Hour(12).Contains("0 B") || !Hour(13).Contains("8 B") || !PeriodAmount.Text.Contains("12 时"))
                throw new InvalidDataException("A restart gap retained a selection, became a measured zero or hid a real bucket");
            day.Remove("observed_hours");
            reading["sampled_unix_ms"] = At(8) - 1;
            Render(reading);
            if (!Hour(8).Contains(Unsampled) || !Hour(13).Contains("8 B") || !PeriodAmount.Text.Contains("13 时"))
                throw new InvalidDataException("Rollback invented an observed hour or hid actual traffic");
            reading["sampled_unix_ms"] = At(12) + 86_400_000;
            Render(reading);
            if (!Hour(12).Contains(Unsampled) || !Hour(7).Contains("3 B") || !trayDay.Text.Contains("–" + Unsampled))
                throw new InvalidDataException("Next-day sample created a false same-day interval");
            reading["sampled_unix_ms"] = At(12);
            day["persisted"] = false;
            Render(reading);
            foreach (var text in new[] { Status.Text, trayDay.Text, DailyBasis.Text, PolicyBasis.Text, ExitBasis.Text })
                if (!text.Contains("最新流量未保存") || text.Contains("仅本次") || text.Contains("仅计本次"))
                    throw new InvalidDataException("A failed save hid the restored daily coverage");
            day["from_unix_ms"] = At(9);
            Render(reading);
            if (!Hour(8).Contains(Unsampled) || !trayDay.Text.Contains("09:00:00–12:00:00") ||
                !DailyBasis.Text.Contains("2026-01-04　09:00:00–12:00:00") || TotalBytes.Text != "11 B")
                throw new InvalidDataException("Same-day refresh kept an old start time or changed the recorded total");
            day["persisted"] = true;
            Render(reading);
            if (Status.Text.Contains("未保存") || DailyBasis.Text.Contains("未保存") || trayDay.Text.Contains("未保存"))
                throw new InvalidDataException("Saving recovered but the warning stayed visible");
            static JsonObject DateRow(string date, ulong bytes)
            {
                var row = Amount(bytes);
                row["date"] = date;
                return row;
            }
            var history = new JsonArray(DateRow("2026-01-02", 5), DateRow("2026-01-04", 11));
            day["days"] = history;
            Render(reading);
            await ActivateReading(WeekRange);
            await ActivateReading((Button)PeriodBars.Children[0]);
            history.Insert(0, DateRow("2025-12-31", 20));
            history[1]!["uploaded"] = 6UL;
            Render(reading);
            if (PeriodBars.Children.Count != 3 || !PeriodAmount.Text.Contains("2026-01-02") ||
                !PeriodUp.Text.Contains("6 B") || AutomationProperties.GetItemStatus(PeriodBars.Children[1]) != "当前查看")
                throw new InvalidDataException("Restoring an earlier day moved the selection or retained old counters");
            if (((Border)Plot(1).Children[0]).Height != 0 || Math.Abs(((Border)Plot(1).Children[1]).Height - 34.2) > .001 ||
                ((Border)Plot(2).Children[0]).Height != 0 || Math.Abs(((Border)Plot(2).Children[1]).Height - 62.7) > .001)
                throw new InvalidDataException("A fractional upload-only day showed download traffic or lost its scale");
            history[1] = DateRow("2026-01-03", 99);
            Render(reading);
            if (!PeriodAmount.Text.Contains("2026-01-04") || !PeriodUp.Text.Contains("11 B"))
                throw new InvalidDataException("A new day silently took the place of an evicted selection");
            history[1] = DateRow("2026-01-02", 6);
            Render(reading);
            if (!PeriodAmount.Text.Contains("2026-01-04")) throw new InvalidDataException("Evicted selection returned");
            await ActivateReading(TodayRange);
            Console.WriteLine($"traffic-refresh/{theme}: sparse history, fresh counters, eviction and lost coverage passed");
            var zero = Amount(0);
            zero["routes"] = new JsonArray();
            zero["hourly"] = new JsonArray(new JsonNode?[24]);
            zero["date"] = "2026-01-04";
            zero["from_unix_ms"] = At(9);
            zero["persisted"] = true;
            reading["traffic"]!["daily"] = zero;
            Render(reading);
            if (TotalBytes.Text != "0 B" || !trayDay.Text.Contains("0 B") || !PeriodSummary.Text.Contains(Unsampled) ||
                !PeriodAmount.Text.Contains(Unsampled) || PeriodUp.Text.Length != 0 || PeriodDown.Text.Length != 0 ||
                DailyDirections.Visibility != Visibility.Visible)
                throw new InvalidDataException("Observed daily zero and absent hourly readings must remain distinct");
            reading.Remove("sampled_unix_ms");
            Render(reading);
            if (TotalBytes.Text != Unsampled || !Status.Text.Contains(Unsampled) || !trayDay.Text.Contains(Unsampled) ||
                PeriodBars.Children.Count != 0 || DailyDirections.Visibility != Visibility.Collapsed)
                throw new InvalidDataException("Missing sample time left stale coverage or a fabricated zero");
        }
        finally { Render(live); }
        Console.WriteLine($"daily-coverage/{theme}: restored range, save failure and recovery, missing readings and clock changes passed");
    }

    private static void ExerciseExitBoundaries()
    {
        // Detached input only: the captured runtime snapshot and route history stay untouched.
        const long now = 1_700_000_000_000;
        const string name = "新加坡 secret";
        var obs = new JsonObject { ["exit_ip"] = "192.0.2.1", ["country_code"] = "jp", ["observed_unix_ms"] = now };
        var node = new JsonObject { ["exit_observation"] = obs };
        var totals = new ExitTotals();
        var future = ReadExit(name, node, now - 1);
        var stale = ReadExit(name, node, now + 86_400_000);
        if (future.State != Verification.None || ExitDetail(future, node).Contains("192.0.2.1") ||
            stale.State != Verification.Stale || !ExitDetail(stale, node).Contains("历史观测：日本") ||
            stale.Slot(true) != "slate" || stale.Label.Contains("日本"))
            throw new InvalidDataException("Future or expired observations reached current exit readings");
        totals.Add(future); totals.Add(stale);
        node["exit_failed_unix_ms"] = now + 1;
        if (ReadExit(name, node, now).Mismatch != true || ReadExit(name, node, now + 1).State != Verification.Failed)
            throw new InvalidDataException("Exit failure ignored the snapshot clock");
        node["exit_failed_unix_ms"] = now;
        var failed = ReadExit(name, node, now);
        if (failed.State != Verification.Failed || ExitDetail(failed, node).Contains("192.0.2.1") || failed.Slot(true) != "slate")
            throw new InvalidDataException("A simultaneous failure did not supersede the observation");
        totals.Add(failed);
        node["exit_failed_unix_ms"] = now - 1;
        var fresh = ReadExit(name, node, now + 86_399_999);
        if (fresh.Slot(false) != "SG" || fresh.Slot(true) != "JP" || fresh.Mismatch != true ||
            !ExitDetail(fresh, node).Contains("出口不符") || !fresh.Label.Contains("实测日本"))
            throw new InvalidDataException("A fresh exit lost its region to an old failure, claim or warning color");
        if (!MatchesNode("JP", name, node, fresh) || !MatchesNode("sg", name, node, stale) ||
            MatchesNode("jp", name, node, stale) || MatchesNode("jp", name, node, failed) || MatchesNode("secret", name, node, fresh))
            throw new InvalidDataException("Search exposed a raw name or mixed up declared and current exit regions");
        var timeout = new JsonObject { ["healthy"] = false, ["last_error"] = "timed_out", ["probe_rtt_ms"] = 1UL };
        if (EndToEnd(timeout) != "超时") throw new InvalidDataException("A timeout displayed an old probe");
        var ambiguous = ReadExit("日本经新加坡", node, now);
        if (ambiguous.Slot(false) != "slate" || ambiguous.Measured != "JP" || ambiguous.Mismatch != null)
            throw new InvalidDataException("Ambiguous name was compared to a measured region");
        totals.Add(ambiguous);
        foreach (string? code in new string?[] { null, "xx", "ZZ", "USA", "A1" })
        {
            obs["country_code"] = code;
            var unknown = ReadExit(name, node, now);
            if (unknown.State != Verification.Verified || unknown.Measured != null || unknown.Mismatch != null ||
                !unknown.Label.Contains("地区未确认")) throw new InvalidDataException("IP verification invented a region");
            totals.Add(unknown);
        }
        if (totals.Located != 1 || totals.Mismatches != null || totals.Reading != Unsampled)
            throw new InvalidDataException("Non-comparable observations contributed a mismatch count");
        obs["country_code"] = "sg";
        totals.Add(ReadExit(name, node, now));
        if (totals.Reading != "0") throw new InvalidDataException("A measured match must produce a real zero");
        obs["country_code"] = " de ";
        if (ReadExit("德国 01", node, now).Mismatch != false || ReadExit("英国 02", node, now).Mismatch != true)
            throw new InvalidDataException("Uncolored claims must compare against normalized measurements");
        obs["country_code"] = "fr";
        totals.Add(ReadExit(name, node, now));
        if (totals.Comparable != 2 || totals.Mismatches != 1)
            throw new InvalidDataException("Measured countries outside the color palette must remain comparable");
    }

    private static void ExerciseKernelBlockBoundaries()
    {
        // Detached samples only. The captured window always uses the actual controller response.
        const long now = 1_700_000_000_000;
        var snapshot = new JsonObject { ["origin"] = "live_runtime", ["sampled_unix_ms"] = now };
        KernelBlock Read() => ReadKernelBlock(true, 2, 2, snapshot, now);
        if (Read() != KernelBlock.Unknown) throw new InvalidDataException("Missing takeover looked disabled");
        foreach (var invalid in new[]
        {
            "null", "[]", "false", "{}", """{"kill_switch":false}""", """{"kill_switch_tripped":false}""",
            """{"kill_switch":false,"kill_switch_tripped":true}""", """{"kill_switch":"false","kill_switch_tripped":false}""",
            """{"kill_switch":true,"kill_switch_tripped":"true"}""", """{"kill_switch":0,"kill_switch_tripped":false}""",
            """{"kill_switch":true,"kill_switch_tripped":1}""", """{"kill_switch":null,"kill_switch_tripped":false}"""
        })
        {
            snapshot["takeover"] = JsonNode.Parse(invalid);
            var result = Read();
            if (result != KernelBlock.Unknown || !BlockLabel(result).Contains("状态未确认"))
                throw new InvalidDataException("Invalid kernel block flags produced a definite reading");
        }
        var flags = new JsonObject { ["kill_switch"] = false, ["kill_switch_tripped"] = false };
        snapshot["takeover"] = flags;
        if (Read() != KernelBlock.Off || !BlockLabel(Read()).EndsWith("未开启")) throw new InvalidDataException("Disabled block misreported");
        flags["kill_switch"] = true;
        if (Read() != KernelBlock.Armed || !BlockLabel(Read()).Contains("已开启，尚未阻断")) throw new InvalidDataException("Armed block misreported");
        flags["kill_switch_tripped"] = true;
        if (Read() != KernelBlock.Tripped || !BlockLabel(Read()).Contains("已阻断") || !BlockLabel(Read()).Contains("手动重置") ||
            !BlockWarning(false).Contains("含直连") || !BlockWarning(true).Contains(ProxyRecovery) || !BlockWarning(true).Contains("手动重置") ||
            ReadKernelBlock(false, 2, 2, snapshot, now) != KernelBlock.Disconnected ||
            ReadKernelBlock(true, 2, 2, null, now) != KernelBlock.NoSample ||
            ReadKernelBlock(true, 3, 2, snapshot, now) != KernelBlock.NoSample ||
            ReadKernelBlock(true, 2, 2, snapshot, now + 6_000) != KernelBlock.NoSample ||
            ReadKernelBlock(true, 2, 2, snapshot, now - 1) != KernelBlock.NoSample)
            throw new InvalidDataException("Tripped reading or session freshness mismatch");
        snapshot["origin"] = "preview";
        if (Read() != KernelBlock.NoSample) throw new InvalidDataException("Preview reported a live kernel block");
        Console.WriteLine("kernel-block-boundaries: off, armed, tripped, malformed, disconnected, stale, replaced and preview readings distinguished");
    }

    private async Task CaptureKernelBlock(string theme, string commit, string output)
    {
        await Refresh();
        await ActivateReading(wingValues["diag"].Button);
        if (currentPage != "diag" || !runtime.Running || !hadRuntime || guard.Active || runtime.TunActive ||
            (bool?)SampleTakeover?["kill_switch"] != false || (bool?)SampleTakeover?["kill_switch_tripped"] != false ||
            KernelBlockReading.Text != "内核故障阻断 │ 未开启" || !KernelBlockScope.Text.Contains("含直连") ||
            !KernelBlockScope.Text.Contains("不提供系统级断网保护") || !KernelBlockScope.Text.Contains("系统可能直连"))
            throw new InvalidDataException("Diagnostics did not reflect both live default flags or their kernel-only scope");
        bool Visible(TextBlock text, RenderTargetBitmap frame, byte[] pixels)
        {
            var at = text.TransformToVisual(Scroller).TransformPoint(default);
            return !text.IsTextTrimmed && at.X >= 0 && at.Y >= 0 && at.X + text.ActualWidth <= Scroller.ViewportWidth + .5 &&
                at.Y + text.ActualHeight <= Scroller.ViewportHeight + .5 &&
                PaintedRows(Surface, text, text.Foreground, text.FontSize * .45, frame, pixels);
        }
        await Capture(Surface, "kernel-block-compact", theme, commit, output, AppWindow.Size.Width, AppWindow.Size.Height,
            (frame, pixels) => PageHeadingVisible(frame, pixels) && Visible(KernelBlockReading, frame, pixels) &&
                Visible(KernelBlockScope, frame, pixels) && KernelBlockScope.TransformToVisual(Scroller).TransformPoint(default).Y >=
                    KernelBlockReading.TransformToVisual(Scroller).TransformPoint(default).Y + KernelBlockReading.ActualHeight);
        await ActivateReading(destinations["overview"]);
        Console.WriteLine($"kernel-block/{theme}: live default off and kernel-only scope visible in compact diagnostics");
    }

    private static void ExerciseReadingBoundaries()
    {
        ExerciseExitBoundaries();
        ExerciseKernelBlockBoundaries();
        (string? Name, string Slot)[] policies =
        [
            ("Streaming", "teal"), ("AI", "magenta"), ("Final", "orange"), ("代理", "steel"), ("Proxy", "steel"),
            ("PROXY", "steel"), ("GLOBAL", "steel"), ("Auto", "violet"), ("Direct", "sand"), ("DIRECT", "sand"),
            ("Apple", "slate"), ("其他", "slate"), ("其他策略", "slate"), ("策略未记录", "slate"), ("策略未确认", "slate"),
            (null, "slate"), ("", "slate"), ("proxy", "magenta"), ("Main", "steel"), ("A", "orange"),
            ("Office-3", "mint"), ("上海", "orange"), ("𠮷", "magenta")
        ];
        foreach (var (name, slot) in policies)
            if (PolicyColor(name) != slot) throw new InvalidDataException($"Wrong policy slot: {name} should be {slot}");
        if (PolicyColor(RoutePolicy(JsonNode.Parse("""{"chains":["DIRECT","Auto","Streaming"]}""")!)) != "teal" ||
            PolicyColor(RoutePolicy(JsonNode.Parse("""{"chains":["REJECT","Streaming"]}""")!)) != "slate" ||
            PolicyColor(RoutePolicy(JsonNode.Parse("""{"chains":["REJECT-DROP","AI"]}""")!)) != "slate" ||
            PolicyColor(RoutePolicy(new JsonObject())) != "slate")
            throw new InvalidDataException("Request did not use the outer policy or respect rejection");
        if (ProtocolColor("Shadowsocks 2022") != "teal" || ProtocolColor("shadowsocks-2022") != "teal" ||
            ProtocolColor("SS2022") != "teal" || ProtocolColor("Trojan") != "steel" || ProtocolColor("VLESS Reality") != "violet" ||
            ProtocolColor("vLess-Reality") != "violet" || ProtocolColor("HY2") != "orange" || ProtocolColor("Hysteria2") != "orange" ||
            ProtocolColor("other") != "slate" || ProtocolColor(null) != "slate")
            throw new InvalidDataException("Protocol legends lost a mixed-case alias or colored an unknown type");

        var health = new NodeAvailability();
        if (health.Reading != Unsampled) throw new InvalidDataException("Empty inventory has an availability ratio");
        health.Add(JsonNode.Parse("""{"healthy":true,"success_count":0,"failure_count":0}"""));
        health.Add(JsonNode.Parse("""{"healthy":true,"handshake_rtt_ms":0,"last_sample_unix_ms":1}"""));
        health.Add(JsonNode.Parse("""{"healthy":true,"exit_observation":{"exit_ip":"192.0.2.1","observed_unix_ms":1},"last_sample_unix_ms":1}"""));
        health.Add(JsonNode.Parse("""{"healthy":false,"exit_failed_unix_ms":1,"last_sample_unix_ms":1}"""));
        if (health.Reading != Unsampled || health.Observed != 0)
            throw new InvalidDataException("Initial routing state, handshake or exit check counted as node health");
        var failure = JsonNode.Parse("""{"healthy":false,"failure_count":1,"last_error":"timed_out","success_ewma_ppm":0}""")!;
        health.Add(failure);
        if (health.Reading != "0/5" || !TimedOut(failure) || SuccessRate(failure) == Unsampled)
            throw new InvalidDataException("Failure-only readings require a measured zero, not a missing value");
        var probe = JsonNode.Parse("""{"healthy":true,"probe_rtt_ms":0,"success_count":0,"failure_count":0}""")!;
        health.Add(probe);
        if (health.Reading != "1/6" || EndToEnd(probe) != "0 ms" || SuccessRate(probe) != Unsampled || HasOutcomes(probe))
            throw new InvalidDataException("Zero-latency probe lost or credited as a connection success");
        health.Add(JsonNode.Parse("""{"healthy":true,"last_rtt_ms":0}"""));
        health.Add(JsonNode.Parse("""{"healthy":true,"success_count":1}"""));
        health.Add(JsonNode.Parse("""{"healthy":false,"probe_rtt_ms":12,"success_count":2,"failure_count":1}"""));
        if (health.Reading != "3/9" || health.Unavailable != 2 || !health.Summary.Contains("未采样 4"))
            throw new InvalidDataException("Partial node coverage lost the denominator or overrode current health with historical RTT");
        var input = JsonNode.Parse("""
            {"date":"2026-01-04","from_unix_ms":1767484800000,"uploaded":30,"downloaded":70,"routes":[
             {"policy":"private/one","node":"日本 secret","country_code":"sg","uploaded":30,"downloaded":0},
             {"policy":"private/one","node":"日本 secret","country_code":null,"uploaded":0,"downloaded":35},
             {"policy":"private/two","node":"DIRECT","uploaded":0,"downloaded":35}]}
            """)!;
        input["persisted"] = false;
        var report = SummarizeDay(input, input["from_unix_ms"], null);
        if (report?.Notice != "最新流量未保存" || SummarizeDay(input, input["from_unix_ms"], false)?.Notice != "今日流量仅计本次连接")
            throw new InvalidDataException("Only confirmed unbound history may narrow the daily scope to one session");
        if (SummarizeDay(null, null, null) != null || report == null || report.Exits["SG"] != 30 || report.Exits[""] != 70 ||
            report.Nodes[0].Value != 65 || report.Nodes[0].Label.Contains("secret") || report.Policies[0].Label.Contains("private"))
            throw new InvalidDataException("Claimed geography or raw aliases entered daily attribution");
        var counts = DnsCounts(JsonNode.Parse("""{"direct":{"local":2,"cache":0},"proxy":{"cache":5,"blocked":1}}""")!.AsObject());
        if (counts[1, 0] != null || counts[1, 1] != 0 || counts[3, 1] != 5 || counts[3, 6] != 8)
            throw new InvalidDataException("DNS zero, not applicable, cache and total must remain distinct");
        var zero = JsonNode.Parse("""{"success_ewma_ppm":0,"disconnect_count":0}""")!;
        if (SuccessRate(zero) == Unsampled || SuccessRate(new JsonObject()) != Unsampled || TimedOut(zero) ||
            !NodeMetrics(zero).Contains("掉线 0")) throw new InvalidDataException("Unsampled node metrics confused with zero or timeout");
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowPos(IntPtr hwnd, IntPtr insertAfter, int x, int y, int width, int height, uint flags);

    private static void AssertInk(Brush actual, Brush expected, string name)
    {
        if (actual is not SolidColorBrush a || expected is not SolidColorBrush b || !a.Color.Equals(b.Color))
            throw new InvalidDataException($"Wrong ink on {name}: {(actual as SolidColorBrush)?.Color} instead of {(expected as SolidColorBrush)?.Color}");
    }

    private static void AssertGlyph(UIElement icon, TextBlock caption, Brush expected)
    {
        var canvas = (Canvas)((Viewbox)icon).Child;
        var path = (Microsoft.UI.Xaml.Shapes.Path)canvas.Children[0];
        AssertInk(caption.Foreground, expected, caption.Text);
        AssertInk(path.Stroke, caption.Foreground, $"{caption.Text} icon ({caption.ActualTheme})");
    }

    private async Task ExerciseTrayReopen(string theme, string commit, string output)
    {
        tray.ShowAtTray();
        var scroll = (ScrollViewer)tray.Root.FindName("QuickScroll");
        var pages = (Expander)tray.Root.FindName("PageExpander");
        async Task ReopenFrom(Control target)
        {
            await WaitForLayout(target);
            if (!target.Focus(FocusState.Keyboard)) throw new InvalidDataException("Cannot focus tray navigation");
            ScrollTo(target);
            for (int i = 0; i < 40 && scroll.VerticalOffset < 1; i++) await Task.Delay(50);
            if (scroll.VerticalOffset < 1) throw new InvalidDataException("Tray did not scroll before reopening");
            // Cover a pending descendant request as well as the committed scroll.
            ScrollTo(target);
            tray.OpenConsole();
            tray.ShowAtTray();
        }
        var dismiss = (Button)tray.Root.FindName("DismissButton");
        var upload = (TextBlock)tray.Root.FindName("UploadRate");
        var download = (TextBlock)tray.Root.FindName("DownloadRate");
        var toggle = (Button)tray.Root.FindName("RuntimeButton");
        bool Visible(FrameworkElement control)
        {
            double top = control.TransformToVisual(scroll).TransformPoint(default).Y;
            return control.ActualHeight > 0 && top >= 0 && top + control.ActualHeight <= scroll.ViewportHeight;
        }
        bool AtOrigin(RenderTargetBitmap frame, byte[] pixels) =>
            dismiss.FocusState != FocusState.Unfocused && scroll.VerticalOffset <= 0.5 &&
            Visible(upload) && Visible(download) && Visible(toggle) &&
            PaintedRows(tray.Root, upload, upload.Foreground, upload.FontSize * .45, frame, pixels) &&
            PaintedRows(tray.Root, download, download.Foreground, download.FontSize * .45, frame, pixels) &&
            PaintedRows(tray.Root, toggle, (Brush)Palette["AccentBrush"], toggle.ActualHeight * .65, frame, pixels);
        try
        {
            await ReopenFrom(pages);
            await Capture(tray.Root, "flyout", theme, commit, output, ready: AtOrigin);
            await ReopenFrom((Expander)tray.Root.FindName("MemberExpander"));
            await Capture(tray.Root, "reopened-flyout", theme, commit, output, ready: AtOrigin);
            Console.WriteLine($"tray-frame/{theme}: both live rates and the connection switch painted at the top after reopening");
        }
        finally
        {
            Console.WriteLine($"tray-reopen/{theme}: scroll={scroll.VerticalOffset}, viewport={scroll.ViewportHeight}, upload={Visible(upload)}, download={Visible(download)}, switch={Visible(toggle)}, header={dismiss.FocusState}");
        }
    }

    private void AssertTrayPresentation(string expectedPhase)
    {
        if (tray.Root.ActualTheme != Surface.ActualTheme) throw new InvalidDataException("Tray and console themes diverged");
        var phase = (TextBlock)tray.Root.FindName("PhaseReading");
        var spoken = AutomationProperties.GetItemStatus((Button)tray.Root.FindName("RuntimeButton"));
        if (phase.Text != expectedPhase || CoreState.Text != expectedPhase || spoken != expectedPhase || phase.IsTextTrimmed)
            throw new InvalidDataException($"Expected {expectedPhase}; tray={phase.Text}, console={CoreState.Text}, switch={spoken}, trimmed={phase.IsTextTrimmed}");
        Console.WriteLine($"tray-state/{phase.ActualTheme}: {expectedPhase} in tray, console and accessible switch");
        AssertInk(((TextBlock)tray.Root.FindName("UploadRate")).Foreground, UpRate.Foreground, "tray upload");
        AssertInk(((TextBlock)tray.Root.FindName("DownloadRate")).Foreground, DownRate.Foreground, "tray download");
        var stats = (Grid)tray.Root.FindName("QuickStats");
        if (stats.Children.Count != 4) throw new InvalidDataException("Missing tray statistics");
        foreach (Button item in stats.Children)
        {
            var face = (StackPanel)item.Content;
            var id = (string)item.Tag;
            AssertInk(((TextBlock)face.Children[0]).Foreground, DestinationInk(id), $"tray {id}");
            AssertInk(((TextBlock)face.Children[1]).Foreground, (Brush)Palette["InkBrush"], $"tray {id} reading");
            if (id == "nodes" && (((TextBlock)face.Children[1]).Text != wingValues[id].Value.Text ||
                AutomationProperties.GetHelpText(item) != NodeHealthSummary.Text ||
                AutomationProperties.GetHelpText(wingValues[id].Button) != NodeHealthSummary.Text))
                throw new InvalidDataException("Tray and overview disagree on node availability or unmeasured nodes");
        }
    }

    private async Task ExerciseTrayRouting(string theme)
    {
        var modes = (Grid)tray.Root.FindName("ModeButtons");
        var reading = (TextBlock)tray.Root.FindName("ModeState");
        var policy = (TextBlock)tray.Root.FindName("GroupReading");
        var expander = (Expander)tray.Root.FindName("MemberExpander");
        var choices = (StackPanel)expander.Content;
        var session = runtime.SessionId;
        string local = ClashNext.Windows.Presentation.Alias("Local", "Group");
        string FirstRow() => ((TextBlock)((Border)((Border)HomeGroups.Children[0]).Child).Child).Text;
        // Browsing a different group must not redirect a tray action.
        Groups.SelectedItem = Groups.Items.OfType<Choice>().Single(g => g.Key == "GLOBAL");
        await Refresh();
        if (!policy.Text.Contains(local) || policy.Text.Contains("Local") || !FirstRow().Contains(local))
            throw new InvalidDataException("Rule mode used the editor or exposed the source group");
        expander.IsExpanded = true;
        foreach (var target in new[] { "REJECT", "DIRECT" })
        {
            var member = choices.Children.OfType<Button>().Single(b => (string)b.Tag == target);
            await ClickAndWait(member);
            var live = await runtime.Snapshot();
            if ((string?)live["groups"]?["Local"]?["now"] != target || (string?)live["groups"]?["GLOBAL"]?["now"] != "Local" ||
                !policy.Text.EndsWith(target) || !FirstRow().EndsWith(target) || Groups.SelectedItem is not Choice { Key: "GLOBAL" } ||
                AutomationProperties.GetItemStatus(member) != "当前成员" || runtime.SessionId != session)
                throw new InvalidDataException("Tray member change diverged from the intended group or overview");
        }
        expander.IsExpanded = false;
        foreach (var (mode, label) in new[] { ("global", "全局"), ("direct", "直连"), ("rule", "规则") })
        {
            var button = modes.Children.OfType<Button>().Single(b => (string)b.Tag == mode);
            await ActivateReading(button);
            for (int i = 0; i < 100 && busy; i++) await Task.Delay(30);
            if (busy) throw new TimeoutException("Tray mode change did not complete");
            await Refresh();
            if (!tray.AppWindow.IsVisible || runtime.SessionId != session || (string?)sample?["mode"] != mode ||
                AutomationProperties.GetItemStatus(button) != "当前模式" || reading.Text != ModeReading.Text ||
                HeroMode.Text != mode.ToUpperInvariant() || dns.Mode != "direct" || SelectedMode != mode ||
                reading.Text != $"运行 / {label} │ 已保存 / 直连" || QuickState.Text != reading.Text ||
                (string)button.Content != $"✓ {label}" || !((TextBlock)tray.Root.FindName("ModeFeedback")).Text.Contains($"已临时切换 / {label}"))
                throw new InvalidDataException($"Tray, dashboard and runtime disagree after temporary switch to {mode}");
            string expected = mode == "direct" ? "直连 → DIRECT" : mode == "global" ? "GLOBAL → " + local : local + " → DIRECT";
            if (!policy.Text.EndsWith(expected) || FirstRow().Replace("   ", " ") != expected ||
                (mode == "direct" ? expander.Visibility != Visibility.Collapsed || choices.Children.Count != 0
                                  : expander.Visibility != Visibility.Visible || choices.Children.Count == 0))
                throw new InvalidDataException($"Wrong quick selector or stale choices for {mode}: {policy.Text}");
        }
        Console.WriteLine($"tray-routing/{theme}: rule group switched twice independently of editor; global, direct and rule read back on the same session, saved direct preserved");
    }

    private async Task ExerciseTraySession(string theme, string commit, string output)
    {
        var toggle = (Button)tray.Root.FindName("RuntimeButton");
        var reading = (TextBlock)tray.Root.FindName("Reading");
        var mode = (TextBlock)tray.Root.FindName("ModeState");
        const string connected = "已连接 │ 仅本地端口", stopped = "未连接 │ 仅本地端口";

        async Task OpenTray()
        {
            await ActivateReading(TrayAction);
            if (AppWindow.IsVisible || !tray.AppWindow.IsVisible) throw new InvalidDataException("Main window did not minimize to tray");
        }

        async Task ReturnToOverview(string phase)
        {
            tray.Root.UpdateLayout();
            AssertTrayPresentation(phase);
            if (!toggle.IsEnabled || !Equals(toggle.Content, Run.Content) || !reading.Text.EndsWith(Status.Text, StringComparison.Ordinal) ||
                mode.Text != ModeReading.Text) throw new InvalidDataException("Tray and overview disagree on connection details");
            var pages = (Expander)tray.Root.FindName("PageExpander");
            pages.IsExpanded = true;
            var sections = (StackPanel)pages.Content;
            var tools = sections.Children.OfType<Grid>().Single(g => g.Children.OfType<TextBlock>().Any(t => t.Text == "工具"));
            foreach (var tool in new[] { "测试", "抓包", "诊断" })
                if (!tools.Children.OfType<Button>().Any(button => button.Visibility == Visibility.Visible && button.IsEnabled &&
                    AutomationProperties.GetName(button) == tool)) throw new InvalidDataException("Missing independent tray tool");
            var overview = sections.Children.OfType<Grid>().SelectMany(g => g.Children.OfType<Button>())
                .Single(b => AutomationProperties.GetAutomationId(b) == "tray-overview");
            await ActivateReading(overview);
            if (tray.AppWindow.IsVisible || !AppWindow.IsVisible || currentPage != "overview" || !Run.IsEnabled ||
                CoreState.Text != phase || QuickScope.Text != phase || QuickState.Text != mode.Text)
                throw new InvalidDataException($"Tray return mismatch: page={currentPage}, phase={CoreState.Text}, dock={QuickScope.Text} / {QuickState.Text}, tray={mode.Text}");
        }

        async Task CheckLive(ulong session, string endpoint, string expectedMode)
        {
            var snapshot = await runtime.Snapshot();
            var saved = await runtime.ReadMode();
            if (!hadRuntime || guard.Active || runtime.TunActive || runtime.SessionId != session || runtime.Listener != endpoint ||
                (string?)snapshot["takeover"]?["listen_addr"] != endpoint || (string?)snapshot["mode"] != expectedMode ||
                (bool?)snapshot["takeover"]?["kill_switch"] != false || (bool?)snapshot["takeover"]?["kill_switch_tripped"] != false ||
                KernelBlockReading.Text != "内核故障阻断 │ 未开启" ||
                saved is not { Value: "direct", Inherited: false } || SelectedMode != expectedMode ||
                ModeReading.Text != $"运行 / {ModeLabel(expectedMode)} │ 已保存 / 直连" || HeroMode.Text != expectedMode.ToUpperInvariant() ||
                Run.Content is not "断开连接" || !Status.Text.StartsWith($"监听中 / {endpoint} / ", StringComparison.Ordinal))
                throw new InvalidDataException("Overview disagrees with the live listener, runtime mode or saved preference");
            var listener = IPEndPoint.Parse(endpoint);
            if (!IPAddress.IsLoopback(listener.Address)) throw new InvalidDataException("Expected a sandbox listener");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            using var client = new TcpClient();
            await client.ConnectAsync(listener.Address, listener.Port, timeout.Token);
        }

        async Task Decide(bool cancel, bool replace = false)
        {
            if (!toggle.Focus(FocusState.Keyboard)) throw new InvalidDataException("Cannot focus the tray connection control");
            await ActivateReading(toggle);
            var dialog = tray.DisconnectPrompt ?? throw new InvalidDataException("Missing tray disconnect confirmation");
            await WaitForLayout(dialog);
            var primary = DialogButton(dialog, "断开连接");
            var close = DialogButton(dialog, "取消");
            if (primary == null || close == null || dialog.DefaultButton != ContentDialogButton.Close ||
                dialog.ActualTheme != Surface.ActualTheme || dialog.XamlRoot != tray.Root.XamlRoot || !tray.AppWindow.IsVisible)
                throw new InvalidDataException("Disconnect confirmation must offer cancellation on the visible themed tray");
            await WaitForLayout(primary);
            await WaitForLayout(close);
            if (cancel) await Capture(dialog, "tray-disconnect", theme, commit, output);
            if (replace)
            {
                // WinUI automation can operate the other visible HWND without dismissing this prompt.
                var previous = runtime.SessionId;
                await ClickAndWait(Run);
                await ClickAndWait(Run);
                if (runtime.SessionId == previous || !runtime.Running || tray.DisconnectPrompt != dialog || !tray.AppWindow.IsVisible)
                    throw new InvalidDataException("Could not replace the child while a tray confirmation was pending");
            }
            var pendingSession = runtime.SessionId;
            var pendingListener = runtime.Listener;
            await ActivateReading(cancel ? close : primary);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (tray.DisconnectPrompt != null || busy) await Task.Delay(16, timeout.Token);
            if (replace && (!runtime.Running || runtime.SessionId != pendingSession || runtime.Listener != pendingListener))
                throw new InvalidDataException("Stale approval changed the replacement session");
            if (!tray.AppWindow.IsVisible || toggle.FocusState == FocusState.Unfocused)
                throw new InvalidDataException("Tray lost keyboard focus after disconnect confirmation");
        }

        var original = runtime.SessionId;
        string endpoint = runtime.Listener!;
        using var child = System.Diagnostics.Process.GetProcessById(runtime.Pid);
        await OpenTray();
        await Decide(cancel: true);
        await ReturnToOverview(connected);
        await CheckLive(original, endpoint, "rule");
        Console.WriteLine($"tray-session/{theme}: cancelled in WinUI; same session {original}, RULE, saved DIRECT and {endpoint} on overview and TCP");

        await OpenTray();
        await Decide(cancel: false);
        await ReturnToOverview(stopped);
        if (hadRuntime || runtime.Running || !child.HasExited || runtime.Listener != null || sample != null ||
            KernelBlockReading.Text != "内核故障阻断 │ 未连接" ||
            Run.Content is not "连接" || Status.Text.Contains(endpoint) || HeroMode.Text != "—" || ModeReading.Text != "运行 / — │ 已审阅 / 直连")
            throw new InvalidDataException("Tray disconnect left a running child or stale overview");
        var old = IPEndPoint.Parse(endpoint);
        using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        using (var client = new TcpClient())
        {
            try
            {
                await client.ConnectAsync(old.Address, old.Port, timeout.Token);
                throw new InvalidDataException("Disconnected listener still accepted TCP");
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused) { }
        }
        Console.WriteLine($"tray-session/{theme}: confirmed in WinUI; child exited, {endpoint} refused TCP, overview stopped");

        await OpenTray();
        await ClickAndWait(toggle);
        await ReturnToOverview(connected);
        if (runtime.SessionId == original || runtime.DnsListener != null) throw new InvalidDataException("Reused session or DNS opt-in");
        await CheckLive(runtime.SessionId, runtime.Listener!, "direct");
        Console.WriteLine($"tray-session/{theme}: reconnected via tray; session {runtime.SessionId}, saved DIRECT and {runtime.Listener} on overview and TCP");

        tray.ShowAtTray();
        await Decide(cancel: false, replace: true);
        await ReturnToOverview(connected);
        await CheckLive(runtime.SessionId, runtime.Listener!, "direct");
        Console.WriteLine($"tray-session/{theme}: stale confirmation left replacement session {runtime.SessionId} and {runtime.Listener} live");

        await OpenTray();
        var interrupted = runtime.SessionId;
        using (var kernel = System.Diagnostics.Process.GetProcessById(runtime.Pid))
        {
            kernel.Kill();
            await kernel.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(4));
        }
        await Action(Refresh, false);
        tray.Root.UpdateLayout();
        AssertTrayPresentation("连接失败 │ 仅本地端口");
        if (hadRuntime || runtime.Listener != null || sample != null || HeroMode.Text != "—" || !toggle.IsEnabled ||
            KernelBlockReading.Text != "内核故障阻断 │ 未连接" ||
            toggle.Content is not "重试连接" || !Status.Text.Contains("本地内核已退出") || !reading.Text.Contains(Status.Text))
            throw new InvalidDataException("Unexpected exit looked like a clean disconnect or retained live readings");
        await Capture(tray.Root, "tray-unexpected-exit", theme, commit, output);

        // An inaccessible journal location must not be treated as absence. Never touch the user profile.
        var lease = Directory.CreateDirectory(Path.Combine(smokeDirectory, "lease.dpapi"));
        try
        {
            await Action(Refresh, false);
            tray.Root.UpdateLayout();
            AssertTrayPresentation("连接失败 │ 等待恢复");
            if (Run.IsEnabled || toggle.IsEnabled || PeriodicStart.IsEnabled || ReviewRewrite.IsEnabled ||
                !Status.Text.Contains("等待恢复") || !reading.Text.Contains(Status.Text) || !TakeoverReading.Text.Contains("等待恢复"))
                throw new InvalidDataException("Pending recovery offered a new connection");
            var recovery = (Button)tray.Root.FindName("RecoverProxy");
            var top = recovery.TransformToVisual(tray.Root).TransformPoint(default).Y;
            if (toggle.Content is not "等待恢复" || !recovery.IsEnabled || !RecoverProxy.IsEnabled ||
                recovery.Visibility != Visibility.Visible || RecoverProxy.Visibility != Visibility.Visible ||
                recovery.ActualHeight < 44 || top < 0 || top + recovery.ActualHeight > tray.Root.ActualHeight ||
                !recovery.Focus(FocusState.Keyboard)) throw new InvalidDataException("Recovery must be visible and keyboard accessible");
            await Capture(tray.Root, "tray-pending-recovery", theme, commit, output);
            var originalTakeover = takeover;
            await ActivateReading(recovery);
            var review = recoveryPrompt ?? throw new InvalidDataException("Missing proxy recovery prompt");
            await WaitForLayout(review);
            if (review.XamlRoot != tray.Root.XamlRoot || review.DefaultButton != ContentDialogButton.Close ||
                DialogButton(review, "确认恢复") == null) throw new InvalidDataException("Recovery prompt did not default to cancel");
            await ActivateReading(DialogButton(review, "取消") ?? throw new InvalidDataException("Missing recovery cancellation"));
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (busy || recoveryPrompt != null) await Task.Delay(16, deadline.Token);
            if (takeover != originalTakeover || !recovery.IsEnabled || toggle.IsEnabled || !lease.Exists)
                throw new InvalidDataException("Cancelled recovery changed ownership, preferences or restart eligibility");
            Console.WriteLine($"tray-recovery/{theme}: visible keyboard review and cancel kept lease, mode and restart gate");
            await Action(StartConnection);
            if (runtime.SessionId != interrupted || runtime.Running || hadRuntime || !lease.Exists)
                throw new InvalidDataException("A pending recovery started a replacement listener");
        }
        finally { lease.Delete(); }
        await Action(Refresh, false);
        if (RecoverProxy.Visibility != Visibility.Collapsed || toggle.Content is not "重试连接" || runtime.Running)
            throw new InvalidDataException("Cleared recovery did not require an explicit retry");
        await ClickAndWait(toggle);
        await ReturnToOverview(connected);
        await CheckLive(runtime.SessionId, runtime.Listener!, "direct");
        Console.WriteLine($"tray-session/{theme}: unexpected exit, unresolved proxy blocked restart, explicit retry verified");
    }

    private async Task AssertBundledType()
    {
        // WinUI silently falls back on an invalid ms-appx URI or family. Compare real glyphs too.
        async Task<byte[]> Pixels(TextBlock text)
        {
            Surface.UpdateLayout();
            var bitmap = new RenderTargetBitmap();
            await bitmap.RenderAsync(text);
            return (await bitmap.GetPixelsAsync()).ToArray();
        }
        var fonts = Path.Combine(AppContext.BaseDirectory, "Fonts");
        if (!File.Exists(Path.Combine(fonts, "HYTangMeiRen55W.ttf")) || !File.Exists(Path.Combine(fonts, "Saira.ttf")) ||
            !File.Exists(Path.Combine(fonts, "ClashNextDisplay.ttf")) || !File.Exists(Path.Combine(fonts, "ClashNextDisplay-OFL.txt")) ||
            !Status.FontFamily.Source.Contains("#HYTangMeiRen") || !BrandName.FontFamily.Source.Contains("#Saira") ||
            UpRate.FontFamily.Source != Status.FontFamily.Source || DownRate.FontFamily.Source != Status.FontFamily.Source)
            throw new InvalidDataException("Missing packaged console fonts or wrong status typeface");
        if (Wordmark.Child is not TextBlock title || AutomationProperties.GetName(title) != "工业控制台" ||
            !title.FontFamily.Source.Contains("#ClashNext Display") || title.FontWeight.Weight != 400 ||
            title.ActualHeight < 2 * title.LineHeight - 1 || title.ActualHeight > 2 * title.LineHeight + 1)
            throw new InvalidDataException("Expected a single two-line display heading");
        foreach (var text in new[] { Status, title })
        {
            byte[] bundled = await Pixels(text);
            try
            {
                text.FontFamily = new FontFamily("Microsoft YaHei UI, Segoe UI");
                if (bundled.SequenceEqual(await Pixels(text))) throw new InvalidDataException("Chinese text fell back to the system font");
            }
            finally { text.ClearValue(TextBlock.FontFamilyProperty); Surface.UpdateLayout(); }
        }
    }

    // Substitute only the native Open dialog. The editor, private pipe and review run normally.
    private string[] smokeNodeFiles = [];

    private async Task ExerciseEmptyNodeConversion(string theme, string commit, string output)
    {
        if (profilePath != null || runtime.Running || subscriptions.Count != 0 || !string.IsNullOrEmpty(SourceUrl.Password))
            throw new InvalidDataException("Node conversion capture requires an unconfigured console");
        var entry = DialogButton(SubscriptionPanel, "节点转换…") ?? throw new InvalidDataException("Missing node conversion entry");
        await WaitForLayout(entry);
        await Capture(Surface, "node-conversion-entry", theme, commit, output, ready: (frame, pixels) =>
            PageHeadingVisible(frame, pixels) && PaintedRows(Surface, entry, entry.Foreground, 6, frame, pixels));
        await InvokeReading(entry);
        var dialog = nodeDialog ?? throw new InvalidDataException("Node conversion did not open");
        await WaitForLayout(dialog);
        Button Command(string label) => DialogButton(dialog, label) ?? throw new InvalidDataException($"Missing node conversion command: {label}");
        var add = Command("添加列表…");
        var preview = Command("预览");
        var export = Command("导出…");
        var close = Command("关闭");
        await WaitForLayout(add);
        await WaitForLayout(preview);
        await WaitForLayout(export);
        await WaitForLayout(close);
        if (!Equals(dialog.Title, "节点转换") || dialog.XamlRoot != Surface.XamlRoot || dialog.ActualTheme != Surface.ActualTheme ||
            dialog.DefaultButton != ContentDialogButton.Close || !close.IsEnabled || !add.IsEnabled ||
            nodeConversion is not { Count: 0, Preview: null } || dialog.IsPrimaryButtonEnabled || preview.IsEnabled ||
            dialog.IsSecondaryButtonEnabled || export.IsEnabled || Command("清空").IsEnabled || Command("移除").IsEnabled ||
            Command("上移").IsEnabled || Command("下移").IsEnabled)
            throw new InvalidDataException("Unsafe or unavailable empty node conversion commands");
        var form = (StackPanel)((ScrollViewer)dialog.Content).Content;
        var options = (StackPanel)form.Children[0];
        var formats = options.Children.OfType<ComboBox>();
        var from = formats.Single(c => Equals(c.Header, "来源格式"));
        if (!from.IsEnabled || !Equals(from.SelectedItem, "URI 列表（含 Base64）") ||
            !from.Items.Cast<string>().SequenceEqual(new[] { "URI 列表（含 Base64）", "Clash YAML", "Surge 节点列表", "sing-box JSON",
                "逐文件自动识别", "Quantumult X", "Loon" }) ||
            !formats.Any(c => c is { Header: "目标格式", IsEnabled: true, SelectedItem: "Clash YAML" } &&
                c.Items.Cast<string>().SequenceEqual(new[] { "Clash YAML", "sing-box JSON", "URI 列表", "Surge 列表", "Surge Mac", "Loon",
                    "Quantumult X", "Surfboard", "Egern", "Shadowrocket", "Stash", "Clash.Meta / Mihomo", "JSON", "V2Ray / Base64" })) ||
            !formats.Any(c => c is { Header: "来源顺序", Visibility: Visibility.Collapsed, SelectedIndex: -1 }) ||
            !options.Children.OfType<TextBox>().Where(t => t.IsEnabled && t.Text == "").Select(t => t.Header)
                .SequenceEqual(new object[] { "只包含名称（可选正则）", "排除名称（可选正则）" }) ||
            !options.Children.OfType<CheckBox>().Where(c => c.IsEnabled && c.IsChecked == false).Select(c => c.Content)
                .SequenceEqual(new object[] { "按节点名称排序", "去除完全相同的节点" }) ||
            form.Children.Last().Visibility != Visibility.Collapsed)
            throw new InvalidDataException("Missing conversion options or premature export approval");
        await Capture(dialog, "node-conversion-empty", theme, commit, output);
        // All screenshots precede editing. Exercise the real controls without opening a native picker.
        var steps = Command("处理链");
        await WaitForLayout(steps);
        await InvokeReading(steps);
        static IEnumerable<Control> Controls(Panel panel)
        {
            foreach (var child in panel.Children)
            {
                if (child is Control control) yield return control;
                else if (child is Panel nested)
                    foreach (var item in Controls(nested)) yield return item;
            }
        }
        var controls = Controls(options);
        var operation = controls.OfType<ComboBox>().Single(c => Equals(c.Header, "内置操作"));
        var enabled = controls.OfType<CheckBox>().Single(c => Equals(c.Content, "启用处理链"));
        var sort = controls.OfType<CheckBox>().Single(c => Equals(c.Content, "按节点名称排序"));
        var addStep = Command("添加步骤");
        await WaitForLayout(addStep);
        if (!operation.Items.Cast<string>().SequenceEqual(new[] { "保留匹配项", "删除匹配项", "添加前缀", "添加后缀", "替换名称",
                "优先匹配", "排序", "设置 UDP / TFO", "地区旗帜", "按配置去重" }) ||
            enabled.IsEnabled || Command("另存处理链…").IsEnabled || !Command("加载处理链…").IsEnabled)
            throw new InvalidDataException("Unexpected empty recipe state");
        operation.SelectedItem = "添加前缀";
        await InvokeReading(addStep);
        var prefix = controls.OfType<TextBox>().Single(t => Equals(t.Header, "前缀文本"));
        await WaitForLayout(prefix);
        prefix.Text = "Local-";
        operation.SelectedItem = "排序";
        await InvokeReading(addStep);
        var move = Command("向上移");
        await WaitForLayout(move);
        await InvokeReading(move);
        if (nodeConversion is not { RecipeEnabled: true, StepCount: 2 } || nodeConversion.StepAt(0).Op != "sort" ||
            nodeConversion.StepAt(1).Text != "Local-" || sort.IsEnabled || sort.Visibility != Visibility.Collapsed ||
            !Command("另存处理链…").IsEnabled || preview.IsEnabled || export.IsEnabled)
            throw new InvalidDataException("Recipe edits, order or consent boundary incorrect");
        ((IToggleProvider)new CheckBoxAutomationPeer(enabled)).Toggle();
        using var toggle = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        while (enabled.IsChecked != false) await Task.Delay(16, toggle.Token);
        if (nodeConversion.RecipeEnabled || !sort.IsEnabled || sort.Visibility != Visibility.Visible)
            throw new InvalidDataException("Ordinary sort not restored when recipe disabled");
        await InvokeReading(Command("向下移"));
        await InvokeReading(Command("删除步骤"));
        if (nodeConversion.StepCount != 1 || nodeConversion.StepAt(0).Text != "Local-")
            throw new InvalidDataException("Deleting selected recipe step damaged a different step");
        await InvokeReading(Command("清空处理链"));
        if (nodeConversion.StepCount != 0 || enabled.IsEnabled || Command("另存处理链…").IsEnabled || preview.IsEnabled || export.IsEnabled)
            throw new InvalidDataException("Clearing a recipe retained active controls");
        var session = nodeConversion;
        var approval = (StackPanel)form.Children.Last();
        var consent = approval.Children.OfType<CheckBox>().Single();
        var report = form.Children.OfType<TextBlock>().Single();
        ComboBox Choice(string label) => controls.OfType<ComboBox>().Single(c => Equals(c.Header, label));
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            string qx = Path.Combine(folder.FullName, "input-qx.list"), loon = Path.Combine(folder.FullName, "input-loon.list");
            await File.WriteAllTextAsync(qx, "shadowsocks=one.test:8443,method=aes-128-gcm,password=fixture,tag=HK01\n" +
                "shadowsocks=one.test:8443,method=aes-128-gcm,password=fixture,tag=HK02\nhttp=other.test:80,tag=HK-JP");
            await File.WriteAllTextAsync(loon, "JP03=shadowsocks,one.test,8443,aes-128-gcm,\"fixture-two\"");
            from.SelectedItem = "Quantumult X";
            smokeNodeFiles = [qx];
            await ClickAndWait(add);
            operation.SelectedItem = "保留匹配项";
            await InvokeReading(addStep);
            var regions = controls.OfType<TextBox>().Single(c => Equals(c.Header, "地区代码（英文逗号分隔）"));
            await WaitForLayout(regions);
            regions.Text = "hk, JP";
            Choice("端点格式有效").SelectedItem = "是";
            operation.SelectedItem = "地区旗帜";
            await InvokeReading(addStep);
            var flags = Choice("名称开头的旗帜");
            flags.SelectedItem = "移除";
            if (!session.StepAt(1).Remove) throw new InvalidDataException("Flag removal missing");
            flags.SelectedItem = "添加";
            operation.SelectedItem = "按配置去重";
            await InvokeReading(addStep);
            var keep = Choice("保留节点");
            keep.SelectedItem = "末个";
            if (session.StepAt(0) is not { Regions: "hk, JP", EndpointValid: true } || session.StepAt(1).Remove || !session.StepAt(2).KeepLast)
                throw new InvalidDataException("Missing label, endpoint, flag or alias options");
            async Task Review(int sources, int nodes, int filtered, int duplicates)
            {
                await ClickAndWait(preview);
                if (session.Preview is not { } counts || counts.Sources != sources || counts.Nodes != nodes || counts.Filtered != filtered ||
                    counts.Duplicates != duplicates || report.Text != counts.ToString() || !report.Text.Contains("02  地区旗帜") ||
                    !report.Text.Contains("03  按配置去重") || new[] { "fixture", ".test", "HK01", "JP03", "revision", folder.FullName }.Any(report.Text.Contains) ||
                    approval.Visibility != Visibility.Visible || consent.IsChecked != false || export.IsEnabled)
                    throw new InvalidDataException("Incorrect or unsafe node filter preview");
                consent.IsChecked = true;
                if (!export.IsEnabled) throw new InvalidDataException("Explicit node review did not enable export");
            }
            void Revoked()
            {
                if (session.Preview != null || export.IsEnabled || approval.Visibility != Visibility.Collapsed || consent.IsChecked != false || report.Text != "")
                    throw new InvalidDataException("Node filter edit retained approval");
            }
            await Review(1, 1, 1, 1);
            keep.SelectedItem = "首个";
            Revoked();
            await InvokeReading(Command("清空"));
            from.SelectedItem = "Loon";
            smokeNodeFiles = [loon];
            await ClickAndWait(add);
            await Review(1, 1, 0, 0);
            from.SelectedItem = "逐文件自动识别";
            Revoked();
            smokeNodeFiles = [qx];
            await ClickAndWait(add);
            await Review(2, 2, 1, 1);
            Choice("步骤顺序（选择编辑）").SelectedIndex = 0;
            var endpoint = Choice("端点格式有效");
            if (!Equals(endpoint.SelectedItem, "是") || !export.IsEnabled) throw new InvalidDataException("Reopening step lost endpoint or review");
            endpoint.SelectedItem = "否";
            Revoked();
            if (session.StepAt(0).EndpointValid != false) throw new InvalidDataException("Negative endpoint condition missing");
            endpoint.SelectedItem = "不限";
            if (session.StepAt(0).EndpointValid != null) throw new InvalidDataException("Optional endpoint condition cannot be cleared");
            Console.WriteLine($"node-filters/{theme}: PASS manual and mixed sources, editor, private counts and revoked approval");
        }
        finally
        {
            smokeNodeFiles = [];
            folder.Delete(recursive: true);
        }
        await InvokeReading(steps);
        Console.WriteLine($"node-recipe/{theme}: editor opened, edited, reordered, disabled and cleared without applying");
        await InvokeReading(close);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        while (nodeDialog != null) await Task.Delay(16, deadline.Token);
        if (nodeConversion != null || session is not { Count: 0, StepCount: 0, RecipeEnabled: false, Preview: null } ||
            currentPage != "subscriptions" || profilePath != null || subscriptions.Count != 0 || runtime.Running || !entry.IsEnabled)
            throw new InvalidDataException("Closing node conversion retained a session or changed the console");
        Console.WriteLine($"node-conversion/{theme}: entry opened, empty preview and export disabled, closed without applying");
    }

    private async Task CaptureUnconfigured(string theme, string commit, string output)
    {
        string directory = Path.Combine(output, "ui-audit");
        if (ThemeChoice.SelectedIndex != 0 || Surface.RequestedTheme != ElementTheme.Default || tray.Root.RequestedTheme != ElementTheme.Default)
            throw new InvalidDataException("First launch must follow the system");
        int requested = theme switch { "light" => 1, "dark" => 2, _ => throw new ArgumentException(nameof(theme)) };
        RadioButton ThemeButton(int index) => QuickAppearance.Children.OfType<RadioButton>().Single(b => (string)b.Tag == index.ToString());
        await ActivateReading(ThemeButton(3 - requested));
        await ActivateReading(ThemeButton(requested));
        var original = AppWindow.Size;
        await ResizeCaptureWindow(1440, 900);
        if (ThemeChoice.SelectedIndex != requested || Surface.ActualTheme != Surface.RequestedTheme ||
            Surface.ActualTheme != (requested == 1 ? ElementTheme.Light : ElementTheme.Dark) ||
            sample != null || profilePath != null || Run.IsEnabled || DialValue.Text != Unsampled ||
            DialEmpty.Visibility != Visibility.Visible || DialArcs.Children.Count != 0 ||
            wingValues.Any(pair => pair.Value.Value.Text != (pair.Key == "subscriptions" ? "0" : Unsampled)))
            throw new InvalidDataException("Unexpected readings, theme or active connection before profile selection");
        await AssertBundledType();
        AssertOverviewLayout();
        await Capture(Surface, "overview-empty", theme, commit, directory, AppWindow.Size.Width, AppWindow.Size.Height);
        foreach (var (id, pair) in wingValues)
        {
            await ActivateReading(pair.Button);
            await Task.Yield();
            Surface.UpdateLayout();
            var item = destinations[id];
            var page = Pages.Single(p => p.Id == id);
            if (currentPage != id || item.IsChecked != true || PageHeading.Visibility != Visibility.Visible ||
                Heading.ActualWidth == 0 || Heading.Text != page.Title ||
                (page.Title == page.English ? PageLabel.Visibility != Visibility.Collapsed :
                    PageLabel.Visibility != Visibility.Visible || PageLabel.ActualWidth == 0 || PageLabel.Text != page.English))
                throw new InvalidDataException($"Unconfigured destination unavailable: {id}");
            var row = (StackPanel)item.Content;
            AssertGlyph(row.Children[0], (TextBlock)row.Children[1], (Brush)Palette["OnAccentBrush"]);
            AssertInk(Heading.Foreground, DestinationInk(id), id);
            AssertInk(PageLabel.Foreground, Heading.Foreground, PageLabel.Text);
            if (id == "policies") await Capture(Surface, "navigation-empty", theme, commit, directory);
            if (id == "subscriptions")
            {
                await ExerciseEmptyNodeConversion(theme, commit, output);
                await ExerciseDocumentReviews(theme, commit, output);
            }
            if (id == "dns") await ExerciseDnsLab(theme, commit, output);
            await ActivateReading(destinations["overview"]);
        }
        tray.ShowAtTray();
        await Capture(tray.Root, "flyout-empty", theme, commit, directory);
        AssertTrayPresentation("未连接 │ 仅本地端口");
        tray.OpenConsole();
        await ResizeCaptureWindow(original.Width, original.Height);
    }

    private void AssertOverviewLayout()
    {
        double content = Surface.ActualWidth - RailTrack.ActualWidth;
        bool banks = content > 940, pair = content >= 900;
        var start = Run.TransformToVisual(Scroller).TransformPoint(default);
        if (Grid.GetColumn(HubCore) != (banks ? 1 : 0) || Grid.GetRow(West) != (banks ? 0 : 1) ||
            Grid.GetRow(East) != (banks ? 0 : content <= 580 ? 2 : 1) || Grid.GetColumn(GroupCard) != (pair ? 1 : 0) ||
            Grid.GetRow(ExitCard) != (pair ? Grid.GetRow(TakeoverCard) : 3) ||
            start.Y < -0.5 || start.Y + Run.ActualHeight > Scroller.ActualHeight + 0.5 ||
            start.X < -0.5 || start.X + Run.ActualWidth > Scroller.ActualWidth + 0.5 ||
            Rail.ScrollableWidth > 0.5 || Scroller.ScrollableHeight <= 0)
            throw new InvalidDataException($"Dashboard failed at {content} DIP: switch {start.X},{start.Y} in {Scroller.ActualWidth}×{Scroller.ActualHeight}");
        AssertInk(UpRate.Foreground, (Brush)Palette["CommandUploadInk"], "upload capsule");
        AssertInk(DownRate.Foreground, (Brush)Palette["CommandDownloadInk"], "download capsule");
        AssertInk(QuickUp.Foreground, UpRate.Foreground, "dock upload");
        AssertInk(QuickDown.Foreground, DownRate.Foreground, "dock download");
        foreach (var caption in new[] { QuickModeCaption, ToolsCaption, ThemeCaption })
            if (caption.Visibility != Show(content > 1100) || (content > 1100 && (caption.ActualWidth <= 0 || caption.IsTextTrimmed)))
                throw new InvalidDataException($"Missing or clipped dock caption {caption.Name} at {content} DIP");
        foreach (Button tool in DockTools.Children)
        {
            var face = (StackPanel)tool.Content;
            var frame = (Border)face.Children[0];
            var label = (TextBlock)face.Children[1];
            if (frame.ActualWidth < 24 || frame.ActualHeight < 24 || label.Visibility != Show(content > 940) ||
                (content > 940 && (label.ActualWidth <= 0 || label.IsTextTrimmed)) ||
                AutomationProperties.GetName(tool) != label.Text || label.Text.Length < 2)
                throw new InvalidDataException($"Missing dock label or accessible name for {tool.Tag} at {content} DIP");
            AssertInk(frame.BorderBrush, tool.Foreground, $"dock frame {tool.Tag}");
            AssertInk(((TextBlock)frame.Child).Foreground, tool.Foreground, $"dock symbol {tool.Tag}");
        }
        var categories = new System.Collections.Generic.HashSet<global::Windows.UI.Color>();
        foreach (var (id, (value, button)) in wingValues)
        {
            var row = (Grid)button.Content;
            var labels = (StackPanel)row.Children[1];
            var caption = (TextBlock)labels.Children[0];
            var english = (TextBlock)labels.Children[1];
            if (value.ActualWidth <= 0 || caption.ActualWidth <= 0 || english.ActualWidth <= 0 ||
                caption.IsTextTrimmed || english.IsTextTrimmed || value.IsTextTrimmed)
                throw new InvalidDataException($"Missing or clipped {id} wing at {content} DIP");
            var plate = (Microsoft.UI.Xaml.Shapes.Path)((Grid)VisualTreeHelper.GetChild(button, 0)).Children[0];
            bool highlighted = plate.Stroke != null;
            AssertInk(plate.Fill, (Brush)Palette[highlighted ? "AccentBrush" : "PlaneBrush"], $"{id} plate");
            AssertInk(button.Foreground, DestinationInk(id), id);
            categories.Add(((SolidColorBrush)button.Foreground).Color);
            AssertGlyph(row.Children[0], caption, highlighted ? (Brush)Palette["OnAccentBrush"] : button.Foreground);
            AssertInk(english.Foreground, caption.Foreground, english.Text);
            AssertInk(value.Foreground, (Brush)Palette[highlighted ? "OnAccentBrush" : "InkBrush"], $"{id} reading");
        }
        if (wingValues.Count != 8 || (!HighContrast && categories.Count != 8))
            throw new InvalidDataException("Overview categories disappeared or shared a color");
        foreach (var item in destinations.Values.Where(d => d.Visibility == Visibility.Visible))
        {
            var row = (StackPanel)item.Content;
            var expected = item.IsChecked == true ? (Brush)Palette["OnAccentBrush"] : DestinationInk((string)item.Tag);
            AssertInk(item.Foreground, expected, $"rail {item.Tag} ({Surface.ActualTheme})");
            AssertGlyph(row.Children[0], (TextBlock)row.Children[1], expected);
            var pos = item.TransformToVisual(Rail).TransformPoint(default);
            if (item.ActualWidth < 1 || pos.X < -0.5 || pos.X + item.ActualWidth > Rail.ActualWidth + 0.5)
                throw new InvalidDataException($"Navigation clipped {item.Tag} at {Surface.ActualWidth} DIP");
        }
    }

    private async Task ResizeCaptureWindow(int width, int height)
    {
        var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
        // Hosted displays may be narrower than the window. Suppress WM_WINDOWPOSCHANGING's
        // default desktop clamp for this smoke HWND only; never resize the XAML root or image.
        const uint flags = 0x0002 | 0x0004 | 0x0010 | 0x0400; // NOMOVE, NOZORDER, NOACTIVATE, NOSENDCHANGING
        if (!SetWindowPos(handle, IntPtr.Zero, 0, 0, width, height, flags))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        bool Arranged()
        {
            Surface.UpdateLayout();
            double scale = Surface.XamlRoot.RasterizationScale;
            return AppWindow.Size.Width == width && AppWindow.Size.Height == height &&
                Math.Abs(AppWindow.ClientSize.Width / scale - Surface.ActualWidth) <= 1 &&
                Math.Abs(AppWindow.ClientSize.Height / scale - Surface.ActualHeight) <= 1;
        }
        for (int i = 0; i < 30 && !Arranged(); i++) await Task.Delay(50);
        if (!Arranged()) throw new InvalidDataException($"Outer HWND requested {width}, got {AppWindow.Size.Width}; client {Surface.ActualWidth} DIP");
        Scroller.ChangeView(null, 0, null, true);
        await Task.Yield();
        Surface.UpdateLayout();
    }

    private async Task CaptureOverviewWidths(string theme, string commit, string output)
    {
        int chrome = AppWindow.Size.Width - AppWindow.ClientSize.Width;
        double scale = Surface.XamlRoot.RasterizationScale;
        foreach (int content in new[] { 940, 941, 1100, 1101 })
        {
            int width = chrome + (int)Math.Floor((content + RailWidth) * scale);
            await ResizeCaptureWindow(width, 900);
            double actual = Surface.ActualWidth - RailTrack.ActualWidth;
            if ((actual > 940) != (content > 940) || (actual > 1100) != (content > 1100) ||
                ActionViewport.ScrollableWidth > 0.5 || QuickState.IsTextTrimmed || QuickTraffic.IsTextTrimmed ||
                QuickAppearance.TransformToVisual(Dock).TransformPoint(default).X + QuickAppearance.ActualWidth > Dock.ActualWidth + .5)
                throw new InvalidDataException($"Dock did not fit at {actual} DIP");
            AssertOverviewLayout();
            await Capture(Surface, $"dock-{content}", theme, commit, output, AppWindow.Size.Width, AppWindow.Size.Height);
            Console.WriteLine($"dock-tools/{theme}: {actual} DIP, tool names and frames visible to the user or screen reader");
        }
        foreach (int width in new[] { 1440, 1280, 1180, 1024, 900 })
        {
            await ResizeCaptureWindow(width, 900);
            AssertOverviewLayout();
            await Capture(Surface, $"overview-w{width}", theme, commit, output, AppWindow.Size.Width, AppWindow.Size.Height);
        }
    }
}
