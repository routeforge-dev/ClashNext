using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using global::Windows.Foundation;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private bool themeReady;
    private bool splitContent;
    private const double RailWidth = 116;

    private void ResizeSurface(object sender, SizeChangedEventArgs e)
    {
        // Only the host determines the layout. A child's desired size changes while filtering.
        double width = e.NewSize.Width;
        bool rail = width > 720;
        double content = width - (rail ? RailWidth : 0);
        bool split = content >= 900;
        splitContent = split;
        RailTrack.Width = new GridLength(rail ? RailWidth : 0);
        ArrangeNavigation(rail);
        ArrangePageInsets(content);
        bool stack = content < 900;
        QuickModeCaption.Visibility = ToolsCaption.Visibility = ThemeCaption.Visibility = Show(content > 1100);
        Grid.SetColumnSpan(ActionViewport, stack ? 2 : 1);
        Grid.SetColumn(QuickReadings, stack ? 0 : 1);
        Grid.SetColumnSpan(QuickReadings, stack ? 2 : 1);
        Grid.SetRow(QuickReadings, stack ? 1 : 0);
        foreach (Button tool in DockTools.Children)
            ((StackPanel)tool.Content).Children[1].Visibility = Show(content > 940);
        ArrangeHub(content);
        double paneHeight = Math.Max(288, e.NewSize.Height - 180);
        ArrangeCards(paneHeight);
        ResizeObservations(!split);
        PolicyControls.MaxHeight = split ? paneHeight : double.PositiveInfinity;
        if (currentPage is "rules" or "advanced") PaintRules();
        ArrangePolicy();
        if (width != e.PreviousSize.Width) PaintNodes();
    }

    private void ArrangeHeadingHatch(object sender, SizeChangedEventArgs e)
    {
        // Match the 9.2 DIP header pitch without stretching the stroke itself.
        var geometry = new PathGeometry();
        for (double x = 14; x + 14 <= e.NewSize.Width; x += 9.2)
        {
            var stripe = new PathFigure { StartPoint = new Point(x, 13.5) };
            stripe.Segments.Add(new LineSegment { Point = new Point(x + 13, .5) });
            geometry.Figures.Add(stripe);
        }
        ((Microsoft.UI.Xaml.Shapes.Path)sender).Data = geometry;
    }

    private void ArrangePageInsets(double width)
    {
        var pad = width switch { < 580 => new Thickness(12), < 1100 => new Thickness(20), _ => new Thickness(32, 24, 32, 36) };
        // The heading stays in its own row even when the inventory scrolls.
        PageHeading.Padding = new Thickness(pad.Left, pad.Top, pad.Right, 12);
        PageBody.Padding = currentPage == "overview" ? pad : new Thickness(pad.Left, 0, pad.Right, pad.Bottom);
    }

    private void ArrangePolicy()
    {
        bool inventory = currentPage == "nodes";
        bool paired = splitContent && !inventory;
        PolicyControls.Visibility = Show(!inventory);
        PolicyControls.VerticalScrollMode = NodeViewport.VerticalScrollMode = splitContent ? ScrollMode.Enabled : ScrollMode.Disabled;
        PolicyControls.VerticalScrollBarVisibility = NodeViewport.VerticalScrollBarVisibility = splitContent ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled;
        PolicyTrack.Width = paired ? new GridLength(392) : new GridLength(1, GridUnitType.Star);
        Grid.SetColumnSpan(PolicyControls, paired ? 1 : 2);
        Grid.SetColumn(NodePanel, paired ? 1 : 0);
        Grid.SetColumnSpan(NodePanel, paired ? 1 : 2);
        Grid.SetRow(NodePanel, paired || inventory ? 0 : 1);
        InventoryTabs.Visibility = Show(inventory);
        InspectorViewport.VerticalScrollMode = NodeViewport.VerticalScrollMode;
        InspectorViewport.VerticalScrollBarVisibility = NodeViewport.VerticalScrollBarVisibility;
        if (splitContent && inventory) FitInventory();
        else InspectorViewport.MaxHeight = NodeViewport.MaxHeight = splitContent ? Math.Max(170, Surface.ActualHeight - 290) : double.PositiveInfinity;
    }

    private void ResizePageBody(object sender, SizeChangedEventArgs e)
    {
        FitInventory();
        // A new banner or a wrapped listener can change the available height without a window resize.
        if (currentPage == "overview" && Scroller.ActualWidth <= 940)
            FitDial(Scroller.ActualWidth, Scroller.ActualHeight);
    }

    private void FitInventory()
    {
        if (!splitContent || currentPage != "nodes" || !InventoryBody.IsLoaded || Scroller.ActualHeight <= 0) return;
        // Measure in content coordinates: scrolling to a selected card must not
        // change the height budget or push the filter bar out of the page.
        double top = InventoryBody.TransformToVisual(PageBody).TransformPoint(default).Y;
        double bottom = NodePanel.Padding.Bottom + Policy.RowSpacing + PageBody.Padding.Bottom;
        double available = Math.Max(170, Math.Floor(Scroller.ActualHeight - top - bottom));
        InspectorViewport.MaxHeight = NodeViewport.MaxHeight = available;
    }

    private void ArrangeCards(double paneHeight)
    {
        void Pair(FrameworkElement left, FrameworkElement right, int row, bool fullPage)
        {
            bool wide = !fullPage && splitContent;
            Grid.SetColumnSpan(left, wide ? 1 : 2);
            Grid.SetColumnSpan(right, wide ? 1 : 2);
            Grid.SetColumn(right, wide ? 1 : 0);
            Grid.SetRow(left, fullPage ? 0 : row);
            Grid.SetRow(right, fullPage ? 0 : wide ? row : row + 1);
        }
        Pair(BasicFeatures, EnhancedFeatures, 0, false);
        Pair(NetworkAccess, NetworkBlock, 0, false);
        Pair(NetworkDns, NetworkSniff, 2, false);
        Pair(ProfilePanel, SubscriptionPanel, 0, currentPage != "profiles");
        Pair(TracePanel, DnsPanel, 0, currentPage != "advanced");
        Pair(DoctorPanel, RulePanel, splitContent ? 1 : 2, currentPage != "advanced");
        bool dnsColumns = splitContent && currentPage == "dns";
        DnsChartTrack.Width = dnsColumns ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
        DnsColumns.ColumnSpacing = dnsColumns ? 20 : 0;
        Grid.SetColumn(DnsResults, dnsColumns ? 1 : 0);
        Grid.SetRow(DnsResults, dnsColumns ? 0 : 1);
        Pair(PolicyBytesPanel, NodeBytesPanel, 1, false);
        PolicyByteScroll.MaxHeight = NodeByteScroll.MaxHeight = splitContent ? paneHeight - 60 : double.PositiveInfinity;
        PolicyByteScroll.VerticalScrollMode = NodeByteScroll.VerticalScrollMode = splitContent ? ScrollMode.Enabled : ScrollMode.Disabled;
        bool traffic = currentPage == "traffic";
        bool paired = splitContent && !traffic;
        RightTrack.Width = paired ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
        HomeGrid.ColumnSpacing = paired ? 16 : 0;
        int rows = traffic ? 1 : paired ? 3 : 6;
        while (HomeGrid.RowDefinitions.Count < rows) HomeGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        while (HomeGrid.RowDefinitions.Count > rows) HomeGrid.RowDefinitions.RemoveAt(rows);
        Grid[] cards = paired ? [ActiveCard, GroupCard, LiveCard, RateCard, TakeoverCard, ExitCard]
                              : [ActiveCard, GroupCard, TakeoverCard, ExitCard, LiveCard, RateCard];
        for (int i = 0; i < cards.Length; i++)
        {
            var card = cards[i];
            card.Visibility = Show(!traffic || card == RateCard);
            Grid.SetColumn(card, paired ? i % 2 : 0);
            Grid.SetRow(card, traffic ? 0 : paired ? i / 2 : i);
            var body = (ScrollViewer)card.Children[1];
            body.MaxHeight = paired ? paneHeight - 60 : double.PositiveInfinity;
            body.VerticalScrollMode = paired ? ScrollMode.Enabled : ScrollMode.Disabled;
            body.VerticalScrollBarVisibility = paired ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled;
        }
    }

    // Settings › 接管方式: 0 = local port only, 1 = also take over the WinINet system proxy.
    // Picking a radio button is a draft; SaveTakeover applies it.
    private string TakeoverFile => Path.Combine(smoke ? smokeDirectory : GuardClient.StateDirectory, "takeover");
    private static readonly string[] TakeoverScopes =
    {
        "范围：只有手动指向本地端口的应用。不接管整台电脑。",
        "范围：遵循 Windows 系统代理的应用（当前用户）。断开或退出时恢复原来的代理设置。"
    };
    private int takeover;
    private bool takeoverReady;
    private bool SystemProxyTakeover => takeover == 1;
    private void LoadTakeover()
    {
        takeover = 0;
        try { if (File.Exists(TakeoverFile) && File.ReadAllText(TakeoverFile) == "1") takeover = 1; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        TakeoverChoice.SelectedIndex = takeover;
        PaintTakeover();
        takeoverReady = true;
    }
    private void PaintTakeover()
    {
        int draft = TakeoverChoice.SelectedIndex < 0 ? takeover : TakeoverChoice.SelectedIndex;
        TakeoverScope.Text = TakeoverScopes[draft];
        TakeoverReading.Text = runtime.TunActive ? "增强模式 / Wintun 双栈" :
            runtime.Running && guard.Active ? "系统代理 / WinINet" : ProxyInUse ? "系统代理 / 等待恢复" :
            runtime.Running ? "仅本地端口" :
            (SystemProxyTakeover ? "下次连接 / 系统代理" : "下次连接 / 仅本地端口");
        QuickTakeover.Content = QuickTakeoverTitle;
        QuickTakeover.Visibility = Show(RecoverProxy.Visibility != Visibility.Visible);
        QuickTakeover.IsEnabled = CanToggleProxy;
        QuickTun.Content = TunTitle;
        QuickTun.IsEnabled = CanToggleTun;
        TunAvailability.Text = runtime.TunActive ? "增强模式已启用 / Wintun 双栈" : ProxyInUse ? "请先恢复系统代理。" : reviewedDns?.TunBlock ??
            (tunReason != null ? $"增强模式（TUN）/ {tunReason}" : "增强模式（TUN）系统预检通过，启用前仍需核对配置并单独确认。");
        bool changed = draft != takeover;
        TakeoverChoice.IsEnabled = !busy && !hadRuntime;
        TakeoverSave.IsEnabled = changed && TakeoverChoice.IsEnabled;
        TakeoverDraftNote.Text = hadRuntime ? "断开后可修改接管方式。" : "仅保存下次连接偏好，启用系统代理仍需确认。";
    }
    private void DraftTakeover(object sender, SelectionChangedEventArgs e)
    {
        if (takeoverReady) PaintTakeover();
    }
    private void CancelTakeover(object sender, RoutedEventArgs e) => TakeoverChoice.SelectedIndex = takeover;

    private void SaveTakeover(object sender, RoutedEventArgs e)
    {
        if (!TakeoverSave.IsEnabled || hadRuntime || runtime.Running || busy || quitting) return;
        StoreTakeover(TakeoverChoice.SelectedIndex);
    }

    internal string QuickTakeoverTitle => ProxyInUse
        ? "恢复为仅本地端口" : !runtime.Running && SystemProxyTakeover ? "切换到仅本地端口" : "切换到系统代理";

    private void StoreTakeover(int value)
    {
        takeover = value;
        TakeoverChoice.SelectedIndex = value;
        try
        {
            var directory = Path.GetDirectoryName(TakeoverFile)!;
            Directory.CreateDirectory(directory);
            var staging = Path.Combine(directory, Path.GetRandomFileName());
            using (var file = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                file.WriteByte((byte)('0' + value));
            try { File.Move(staging, TakeoverFile, true); }
            finally { File.Delete(staging); }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { Notice.Text = "本次接管方式已应用，无法保存偏好。"; }
        PaintTakeover();
    }

    private static string ThemeFile => Path.Combine(GuardClient.StateDirectory, "appearance");
    private void LoadTheme()
    {
        int index = 0;
        try { if (!smoke && File.Exists(ThemeFile)) int.TryParse(File.ReadAllText(ThemeFile), out index); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        ThemeChoice.SelectedIndex = Math.Clamp(index, 0, 2);
        ApplyTheme(ThemeChoice.SelectedIndex);
        themeReady = true;
    }
    private void ChangeTheme(object sender, SelectionChangedEventArgs e)
    {
        if (!themeReady || ThemeChoice.SelectedIndex < 0) return;
        int index = ThemeChoice.SelectedIndex;
        ApplyTheme(index);
        try { if (!smoke) File.WriteAllText(ThemeFile, index.ToString()); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { Notice.Text = "本次主题已应用，无法保存偏好。"; }
    }

    private void DockThemeChanged(object sender, RoutedEventArgs e)
    {
        if (themeReady) ThemeChoice.SelectedIndex = int.Parse((string)((RadioButton)sender).Tag);
    }

    private void ApplyTheme(int index)
    {
        Surface.RequestedTheme = tray.Root.RequestedTheme = index switch
        {
            1 => ElementTheme.Light,
            2 => ElementTheme.Dark,
            _ => ElementTheme.Default
        };
        QuickAppearance.Children.OfType<RadioButton>().Single(b => (string)b.Tag == index.ToString()).IsChecked = true;
    }

    private static string EndpointObservation(JsonNode? node)
    {
        var obs = node?["exit_observation"];
        if (!IPAddress.TryParse((string?)obs?["exit_ip"], out var ip)) return "尚无出口观测";
        string? asn = (string?)obs?["asn"];
        if (asn?.StartsWith("AS", StringComparison.OrdinalIgnoreCase) == true) asn = asn[2..];
        return $"{ip} · {(uint.TryParse(asn, out var numeric) ? $"AS{numeric}" : "ASN —")}";
    }
    private void PaintDashboard()
    {
        var history = !HasHistory ? Array.Empty<JsonNode?>() :
            sample?["traffic"]?["history"]?.AsArray().TakeLast(60).ToArray() ?? [];
        var upload = new PointCollection(); var download = new PointCollection();
        double peak = history.Select(p => Math.Max((double?)p?["up_bps"] ?? 0, (double?)p?["down_bps"] ?? 0)).DefaultIfEmpty(0).Max();
        for (int i = 0; i < history.Length; i++)
        {
            var x = i * 400d / Math.Max(history.Length - 1, 1);
            double Y(string key) => 86 - 84 * ((double?)history[i]?[key] ?? 0) / Math.Max(1, peak);
            upload.Add(new Point(x, Y("up_bps"))); download.Add(new Point(x, Y("down_bps")));
        }
        Upload.Points = upload; Download.Points = download;
        var area = new PointCollection();
        if (download.Count > 1)
        {
            area.Add(new Point(0, 86));
            foreach (var point in download) area.Add(point);
            area.Add(new Point(400, 86));
        }
        DownloadArea.Points = area;
        ChartEmpty.Text = history.Length < 2 ? "有足够的采样后将在此显示速率。" : peak == 0 ? "当前无流量" : "";
        PaintHub();
        PaintGroupRows();
        var takeover = SampleTakeover; var pool = takeover?["fake_ip_pool"];
        string dnsState = runtime.DnsListener?.ToString() ?? (Runtime.NetworkFlag(takeover, "dns_enabled") switch
            { true => "已启用", false => "已关闭", _ => "—" });
        PoolUsage.Text = pool == null ? Unsampled : $"IPv4　{Number(pool["ipv4_used"])} / {Number(pool["ipv4_capacity"])}\nIPv6　{Number(pool["ipv6_used"])} / {Number(pool["ipv6_capacity"])}";
        Diagnostics.Text = $"DNS 监听 │ {dnsState}\nFake-IP 池 │ {PoolUsage.Text}";
        ListenerInfo.Text = "监听地址　" + (runtime.Listener ?? "—");
        PaintNodes(); PaintSessions();
    }
    private void FilterNodes(object sender, TextChangedEventArgs e) => ResetInventory();
    private void SortNodes(object sender, RoutedEventArgs e) => ResetInventory();
    private string[] GroupNodes() => Members.Items.OfType<Choice>().Select(x => x.Key).Where(k => sample?["nodes"]?[k] != null).ToArray();
    private void PaintNodes()
    {
        if (NodeCards == null || Policy.Visibility != Visibility.Visible) return;
        PaintInventory();
    }
    private static Border RecordRow(UIElement content) => new()
    {
        Style = (Style)Application.Current.Resources["Record"], Child = content
    };
    private async void ProbeNodes(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var nodes = currentPage == "nodes" ? AllNodeKeys().ToArray() : GroupNodes();
        int failed = 0;
        await Parallel.ForEachAsync(nodes, new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (key, _) =>
        {
            try { await runtime.Probe(key); }
            catch { System.Threading.Interlocked.Increment(ref failed); }
        });
        await Refresh(); Notice.Text = $"已测试 {nodes.Length} 个节点，失败 {failed} 个。";
    });

    // The Policies combo is an editor, not evidence of which selector is live.
    private static IEnumerable<string> SummaryGroups(JsonObject? snapshot)
    {
        if (snapshot?["groups"] is not JsonObject groups) yield break;
        string? mode = (string?)snapshot["mode"];
        if (mode == "global" && groups["GLOBAL"] != null) yield return "GLOBAL";
        if (mode != "rule") yield break;
        if (groups["节点选择"] != null) yield return "节点选择";
        if (snapshot["group_order"] is not JsonArray order) yield break;
        foreach (var item in order)
            if ((string?)item is string key && key != "GLOBAL" && key != "节点选择" && groups[key] != null)
                yield return key;
    }

    private string MemberLabel(string? key) => Alias(key, key != null && sample?["groups"]?[key] != null ? "Group" : "Node");

    private void PaintGroupRows()
    {
        int count = 0;
        void Row(string? key, string text)
        {
            if (HomeGroups.Children.Count == count)
                HomeGroups.Children.Add(RecordRow(new Border { Padding = new Thickness(10, 0, 0, 0), BorderThickness = new Thickness(4, 0, 0, 0),
                    Child = new TextBlock { TextWrapping = TextWrapping.Wrap } }));
            var marker = (Border)((Border)HomeGroups.Children[count++]).Child;
            marker.BorderBrush = key == null ? null : SeriesBrush(PolicyColor(key));
            ((TextBlock)marker.Child).Text = text;
        }
        if ((string?)sample?["mode"] == "direct") Row("DIRECT", "直连   →   DIRECT");
        foreach (var key in SummaryGroups(sample))
        {
            var member = (string?)sample?["groups"]?[key]?["now"];
            Row(key, $"{Alias(key, "Group")}   →   {MemberLabel(member)}" +
                (member != null && sample?["nodes"]?[member] is JsonObject node ? $"\n{NodeMetrics(node)}\n{NodeExit(member, node)}" : ""));
            if (count == 3) break;
        }
        if (count == 0) Row(null, sample == null ? "连接后显示当前策略组选择。" : "没有可显示的策略组选择。");
        while (HomeGroups.Children.Count > count) HomeGroups.Children.RemoveAt(HomeGroups.Children.Count - 1);
    }

    // The recorded chain starts with the actual leaf and ends with the outermost policy.
    private static string? RoutePolicy(JsonNode connection)
    {
        if (connection["chains"] is not JsonArray { Count: > 0 } chain) return null;
        string? leaf = (string?)chain[0];
        return leaf is "REJECT" or "REJECT-DROP" ? leaf : (string?)chain[^1];
    }

    private Brush RouteColor(JsonNode connection) => SeriesBrush(PolicyColor(RoutePolicy(connection)));
    private void PaintLiveRows()
    {
        var connections = sample?["connections"]?.AsArray().OfType<JsonObject>()
            .OrderByDescending(c => (ulong?)c["started_unix_ms"]).Take(8).ToArray() ?? [];
        LiveEmpty.Visibility = Show(connections.Length == 0);
        while (LiveRows.Children.Count > connections.Length) LiveRows.Children.RemoveAt(connections.Length);
        for (int i = 0; i < connections.Length; i++)
        {
            if (LiveRows.Children.Count == i)
            {
                var button = new Button { Style = ConsoleStyle("HubLink"), HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Left, Content = new Border { Padding = new Thickness(10, 0, 0, 0),
                        BorderThickness = new Thickness(4, 0, 0, 0), Child = new TextBlock { TextWrapping = TextWrapping.Wrap, LineHeight = 23 } } };
                button.Click += OpenLiveRow;
                LiveRows.Children.Add(RecordRow(button));
            }
            var c = connections[i];
            var entry = (Button)((Border)LiveRows.Children[i]).Child;
            entry.Tag = (ulong)c["id"]!;
            var mark = (Border)entry.Content;
            mark.BorderBrush = RouteColor(c);
            string text = $"{StartedAt(c)} │ #{Number(c["id"])}　{ProtocolLabel(c["network"])} │ 规则 #{Number(c["rule_index"])} │ ↓ {Number(c["download"])} B\n{RecordedRoute(c)}";
            ((TextBlock)mark.Child).Text = text;
            AutomationProperties.SetName(entry, text + "，查看详情");
        }
    }
    private void OpenLiveRow(object sender, RoutedEventArgs args)
    {
        ulong id = (ulong)((Button)sender).Tag;
        SessionSearch.Text = ""; SessionDestination.SelectedIndex = 0;
        if (sessionRule != null) ClearRuleDrill(ClearRule, args);
        SessionTab.IsChecked = true;
        SelectPage("requests");
        Sessions.SelectedItem = Sessions.Items.OfType<Session>().FirstOrDefault(s => s.Id == id);
        if (Sessions.SelectedItem != null) Sessions.ScrollIntoView(Sessions.SelectedItem);
    }
    private sealed record Session(ulong Id, string Label, JsonNode Data, Brush Marker) { public override string ToString() => Label; }
    private static string Host(JsonNode c)
    {
        var host = (string?)c["host"];
        return Uri.CheckHostName(host) != UriHostNameType.Unknown && !string.IsNullOrEmpty(host) ? host : "—";
    }
    private void FilterSessionRoute(object sender, SelectionChangedEventArgs args)
    {
        if (SessionPane != null) PaintSessions();
    }
    private static bool MatchesDestination(JsonNode c, int filter)
    {
        if (filter <= 0) return true;
        if (c["chains"] is not JsonArray { Count: > 0 } chain) return false;
        return (string?)chain[0] switch
        {
            "DIRECT" => filter == 2, "REJECT" or "REJECT-DROP" => filter == 3, null or "" => false, _ => filter == 1
        };
    }
    private void PaintSessions()
    {
        if (ConnectionsPage.Visibility != Visibility.Visible || SessionPane.Visibility != Visibility.Visible) return;
        ulong? selected = (Sessions.SelectedItem as Session)?.Id;
        var rows = sample?["connections"]?.AsArray().OfType<JsonObject>()
            .Where(c => sessionRule == null || (ulong?)c["rule_index"] == sessionRule)
            .Where(c => MatchesDestination(c, SessionDestination.SelectedIndex))
            .Where(c => Host(c).Contains(SessionSearch.Text, StringComparison.OrdinalIgnoreCase) ||
                (c["chains"] is JsonArray { Count: > 0 } chain && Alias((string?)chain[0], "Node").Contains(SessionSearch.Text, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(c => (ulong?)c["started_unix_ms"])
            .Select(c => new Session((ulong)c["id"]!,
            $"{StartedAt(c)} │ {Host(c)}:{Number(c["destination_port"])}  │  {ProtocolLabel(c["network"])}\n规则 #{Number(c["rule_index"])}   ↑ {Number(c["upload"])} B   ↓ {Number(c["download"])} B\n{RecordedRoute(c)}", c, RouteColor(c))).ToArray() ?? [];
        Sessions.ItemsSource = rows; Sessions.SelectedItem = rows.FirstOrDefault(r => r.Id == selected) ?? rows.FirstOrDefault();
        SessionHint.Text = rows.Length != 0 ? $"{rows.Length} 个活动连接" : sessionRule != null ? "当前没有匹配的活动连接。已结束的请求仅在事先授权且仍在摘要窗口内时可见。" : "有活动连接时将在此显示连接记录。";
        PaintDetail();
    }
    private void Inspect(object sender, SelectionChangedEventArgs e) => PaintDetail();
    private void PaintDetail()
    {
        if (Detail == null) return;
        if (Sessions.SelectedItem is not Session row) { Detail.Text = "选择活动连接以查看路由详情。"; return; }
        var c = row.Data;
        var chain = c["chains"] as JsonArray;
        var route = chain is { Count: > 0 } ? string.Join(" › ", chain.Skip(1).Reverse().Select(g => Alias((string?)g, "Group"))
            .Append(Alias((string?)chain[0], "Node"))) : Unsampled;
        Detail.Text = $"#{row.Id}  {Host(c)}\n{c["rule_kind"]} │ #{Number(c["rule_index"])} › {route}\n{RecordedRoute(c)}\n连接建立时的出口 │ {EndpointObservation(c)}\n进程 │ 内核未提供";
    }

    private static string StartedAt(JsonNode c) => (long?)c["started_unix_ms"] is long ms
        ? DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime().ToString("HH:mm:ss") : Unsampled;

    private static string RecordedRoute(JsonNode connection)
    {
        string selected = connection["selected_node"] == null ? Unsampled : Alias((string?)connection["selected_node"], "Node");
        string actual = connection["chains"] is JsonArray { Count: > 0 } chain ? Alias((string?)chain[0], "Node") : Unsampled;
        string reason = (string?)connection["fallback_reason"] switch
        {
            "candidate_failed" => " │ 候选失败，已回退", "selection_changed" => " │ 选择已更改", _ => ""
        };
        string policy = Alias(RoutePolicy(connection), "Group");
        return $"策略 {policy} │ 选中 {selected} │ 实际 {actual}{reason} │ {RegionName(RegionOf(connection))}";
    }
}
