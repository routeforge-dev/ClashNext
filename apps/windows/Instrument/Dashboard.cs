using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using global::Windows.Foundation;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private static readonly string[] PageLabels = ["// OVERVIEW", "// ROUTING", "// CONNECTIONS", "// PROFILES", "// ADVANCED", "// SETTINGS"];
    private bool themeReady;
    private int navigationColumns;

    private void ResizeSurface(object sender, SizeChangedEventArgs e)
    {
        // Only the host determines available width. Never change tracks from a child's
        // SizeChanged: wrapping, filtering and collapsing pages all change its desired size.
        double width = e.NewSize.Width;
        if (width == e.PreviousSize.Width) return;
        bool wide = width >= 880;
        // Keep status and appearance in the viewport instead of scrolling them off the right edge.
        bool stackToolbar = width < 900;
        QuickModeCaption.Visibility = width < 540 ? Visibility.Collapsed : Visibility.Visible;
        Grid.SetColumnSpan(QuickActions, stackToolbar ? 2 : 1);
        Grid.SetColumn(QuickReadings, stackToolbar ? 0 : 1);
        Grid.SetColumnSpan(QuickReadings, stackToolbar ? 2 : 1);
        Grid.SetRow(QuickReadings, stackToolbar ? 1 : 0);
        int railWidth = wide ? 184 : 0;
        int columns = wide ? 1 : width < 640 ? 3 : 6;
        if (columns != navigationColumns)
        {
            navigationColumns = columns;
            RailTrack.Width = new GridLength(railWidth);
            ResizeNavigation(columns);
        }
        bool narrow = width - railWidth < 900;
        if (Grid.GetColumn(TakeoverCard) == (narrow ? 0 : 1)) return;
        ResizeHome(narrow);
        ResizeObservations(narrow);
    }

    private void ResizeNavigation(int columns)
    {
        bool wide = columns == 1;
        Grid.SetRow(Rail, wide ? 2 : 1);
        Grid.SetColumnSpan(Rail, wide ? 1 : 2);
        int[] railRows = [1, 4, 2, 6, 8, 9];
        Nav.RowDefinitions.Clear();
        for (int i = 0; i < (wide ? 10 : 6 / columns); i++)
            Nav.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Nav.ColumnDefinitions.Clear();
        for (int i = 0; i < columns; i++) Nav.ColumnDefinitions.Add(new ColumnDefinition());
        foreach (var label in Nav.Children.OfType<TextBlock>())
            label.Visibility = wide ? Visibility.Visible : Visibility.Collapsed;
        // Tray and automation use child indices, not the visual row order.
        for (int i = 0; i < railRows.Length; i++)
        {
            var item = (FrameworkElement)Nav.Children[i];
            Grid.SetColumn(item, i % columns);
            Grid.SetRow(item, wide ? railRows[i] : i / columns);
        }
    }

    private void ResizeHome(bool narrow)
    {
        RightTrack.Width = narrow ? new GridLength(0) : new GridLength(2, GridUnitType.Star);
        HomeGrid.ColumnSpacing = narrow ? 0 : 12;
        while (HomeGrid.RowDefinitions.Count < (narrow ? 4 : 2))
            HomeGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetColumn(TakeoverCard, narrow ? 0 : 1);
        Grid.SetRow(TakeoverCard, narrow ? 1 : 0);
        Grid.SetRow(GroupCard, narrow ? 2 : 1);
        Grid.SetColumn(ExitCard, narrow ? 0 : 1);
        Grid.SetRow(ExitCard, narrow ? 3 : 1);
        while (!narrow && HomeGrid.RowDefinitions.Count > 2) HomeGrid.RowDefinitions.RemoveAt(2);
    }

    internal void OpenPage(int index)
    {
        ((RadioButton)Nav.Children[index]).IsChecked = true;
        AppWindow.Show(); Activate();
    }

    private void Jump(object sender, RoutedEventArgs e) => OpenPage(int.Parse((string)((Button)sender).Tag));

    private void Navigate(object sender, RoutedEventArgs e)
    {
        if (SettingsPage == null || sender is not RadioButton item) return;
        FrameworkElement[] pages = [Home, Policy, ConnectionsPage, Config, Advanced, SettingsPage];
        int selected = int.Parse((string)item.Tag);
        for (int i = 0; i < pages.Length; i++) pages[i].Visibility = i == selected ? Visibility.Visible : Visibility.Collapsed;
        Heading.Text = (string)item.Content;
        PageLabel.Text = PageLabels[selected];
        HomeSubtitle.Visibility = Home.Visibility;
        if (selected != 5) ResetCertificateReview();
        Scroller.ChangeView(null, 0, null, true);
        PaintNodes(); PaintSessions();
        if (selected is 1 or 5) ReopenDns();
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
        TakeoverReading.Text = runtime.TunActive ? "TUN / Wintun 双栈" :
            runtime.Running ? (guard.Active ? "系统代理 / WinINet" : "仅本地端口") :
            (SystemProxyTakeover ? "下次连接 / 系统代理" : "下次连接 / 仅本地端口");
        QuickTakeover.Content = QuickTakeoverTitle;
        QuickTakeover.IsEnabled = CanToggleProxy;
        QuickTun.Content = TunTitle;
        QuickTun.IsEnabled = CanToggleTun;
        TunAvailability.Text = runtime.TunActive ? "Wintun 双栈已启用" : reviewedDns?.TunBlock ?? tunReason ??
            "Wintun 系统预检通过，启用前仍需核对配置并单独确认。";
        bool changed = draft != takeover;
        TakeoverChoice.IsEnabled = !busy && !hadRuntime;
        TakeoverSave.IsEnabled = changed && TakeoverChoice.IsEnabled;
        TakeoverDraftNote.Text = hadRuntime ? "断开后可修改接管方式。" : "仅保存下次连接偏好，启用系统代理仍需确认。";
    }
    private void DraftTakeover(object sender, SelectionChangedEventArgs e)
    {
        if (takeoverReady) PaintTakeover();
    }
    private void SaveTakeover(object sender, RoutedEventArgs e)
    {
        if (!TakeoverSave.IsEnabled || hadRuntime || runtime.Running || busy || quitting) return;
        StoreTakeover(TakeoverChoice.SelectedIndex);
    }

    internal string QuickTakeoverTitle => guard.Active || (!smoke && GuardClient.Pending)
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

    private void ApplyTheme(int index) =>
        Surface.RequestedTheme = tray.Root.RequestedTheme = index switch
        {
            1 => ElementTheme.Light,
            2 => ElementTheme.Dark,
            _ => ElementTheme.Default
        };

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
        var history = sample?["traffic"]?["history"]?.AsArray().TakeLast(60).ToArray() ?? [];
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
        CoreState.Text = runtime.Running ? "本地核心运行中" : "本地核心已停止";
        var groups = sample?["group_order"]?.AsArray();
        string[] groupRows = groups is { Count: > 0 }
            ? groups.Take(3).Select(g => $"{Alias((string?)g, "Group")}   →   {Alias((string?)sample?["groups"]?[(string)g!]?["now"], "Node")}").ToArray()
            : ["加载包含策略组的配置后将在此显示当前选择。"];
        HomeGroups.Children.Clear();
        foreach (var text in groupRows)
            HomeGroups.Children.Add(RecordRow(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap }));
        var takeover = sample?["takeover"]; var pool = takeover?["fake_ip_pool"];
        string dnsState = runtime.DnsListener?.ToString() ?? ((bool?)takeover?["dns_enabled"] switch
            { true => "已启用", false => "已关闭", _ => "—" });
        Diagnostics.Text = $"DNS · {dnsState}\nIPv4 · {Number(pool?["ipv4_used"])} / {Number(pool?["ipv4_capacity"])}\nIPv6 · {Number(pool?["ipv6_used"])} / {Number(pool?["ipv6_capacity"])}";
        ListenerInfo.Text = "监听地址　" + (runtime.Listener ?? "—");
        PaintNodes(); PaintSessions();
    }
    private void FilterNodes(object sender, TextChangedEventArgs e) => PaintNodes();
    private void SortNodes(object sender, RoutedEventArgs e) => PaintNodes();
    private string[] GroupNodes() => Members.Items.OfType<Choice>().Select(x => x.Key).Where(k => sample?["nodes"]?[k] != null).ToArray();
    private void PaintNodes()
    {
        if (NodeCards == null || Policy.Visibility != Visibility.Visible) return;
        var nodes = GroupNodes().Select(k => (Key: k, Label: Alias(k, "Node"), Data: sample!["nodes"]![k]!))
            .Where(n => (n.Label + " " + (string?)n.Data["protocol"]).Contains(Search.Text, StringComparison.OrdinalIgnoreCase));
        if (Sort.IsChecked == true) nodes = nodes.OrderBy(n => (ulong?)n.Data["probe_rtt_ms"] ?? ulong.MaxValue);
        var visible = nodes.Take(90).ToArray();
        NodeCount.Text = sample == null ? "本地核心运行后将在此显示策略组的节点。"
            : visible.Length == 0 ? "当前策略组没有匹配的节点。" : $"匹配 {nodes.Count()} 个节点 / 显示 {visible.Length} 个";
        NodeCards.Children.Clear();
        var current = Groups.SelectedItem is Choice group ? (string?)sample?["groups"]?[group.Key]?["now"] : null;
        foreach (var (key, label, data) in visible)
        {
            var panel = new Grid { ColumnSpacing = 12 };
            panel.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            panel.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            var selection = key == current ? " / 当前" : "";
            panel.Children.Add(new TextBlock { Text = $"{label}{selection}\n{((string?)data["protocol"] ?? "—").ToUpperInvariant()}", TextWrapping = TextWrapping.Wrap });
            var figures = new TextBlock { Text = $"端到端 {Number(data["probe_rtt_ms"])} ms / 握手 {Number(data["handshake_rtt_ms"])} ms / EWMA {Number(data["ewma_rtt_ms"])} ms", Style = (Style)Application.Current.Resources["Reading"] };
            Grid.SetColumn(figures, 1); panel.Children.Add(figures);
            NodeCards.Children.Add(RecordRow(panel));
        }
    }
    private static Border RecordRow(UIElement content) => new()
    {
        Style = (Style)Application.Current.Resources["Record"], Child = content
    };
    private async void ProbeNodes(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var nodes = GroupNodes(); int failed = 0;
        await Parallel.ForEachAsync(nodes, new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (key, _) =>
        {
            try { await runtime.Probe(key); }
            catch { System.Threading.Interlocked.Increment(ref failed); }
        });
        await Refresh(); Notice.Text = $"已测试 {nodes.Length} 个节点，失败 {failed} 个。";
    });

    private sealed record Session(ulong Id, string Label, JsonNode Data) { public override string ToString() => Label; }
    private static string Host(JsonNode c)
    {
        var host = (string?)c["host"];
        return Uri.CheckHostName(host) != UriHostNameType.Unknown && !string.IsNullOrEmpty(host) ? host : "—";
    }
    private void PaintSessions()
    {
        if (ConnectionsPage.Visibility != Visibility.Visible || SessionPane.Visibility != Visibility.Visible) return;
        ulong? selected = (Sessions.SelectedItem as Session)?.Id;
        var rows = sample?["connections"]?.AsArray().OfType<JsonObject>().Select(c => new Session((ulong)c["id"]!,
            $"{Host(c)}:{Number(c["destination_port"])}  ·  {c["network"]}\n规则 #{Number(c["rule_index"])}   ↑ {Number(c["upload"])} B   ↓ {Number(c["download"])} B", c)).ToArray() ?? [];
        Sessions.ItemsSource = rows; Sessions.SelectedItem = rows.FirstOrDefault(r => r.Id == selected) ?? rows.FirstOrDefault();
        SessionHint.Text = rows.Length == 0 ? "有活动连接时将在此显示连接记录。" : $"{rows.Length} 个活动连接";
        PaintDetail();
    }
    private void Inspect(object sender, SelectionChangedEventArgs e) => PaintDetail();
    private void PaintDetail()
    {
        if (Detail == null) return;
        if (Sessions.SelectedItem is not Session row) { Detail.Text = "选择活动连接以查看路由详情。"; return; }
        var c = row.Data; var chain = c["chains"]?.AsArray().Select(n => (string)n!).ToArray() ?? [];
        var hops = c["group_hops"]?.AsArray().Select(h => Alias((string?)h?["group"], "Group")) ?? Enumerable.Empty<string>();
        var route = string.Join(" → ", hops.Concat(chain.Select(n => Alias(n, "Node"))));
        var exit = chain.LastOrDefault(k => sample?["nodes"]?[k] != null);
        Detail.Text = $"#{row.Id}  {Host(c)}\n{c["rule_kind"]} · #{Number(c["rule_index"])}\n{route}\n出口节点最近观测 · {EndpointObservation(exit == null ? null : sample?["nodes"]?[exit])}\n进程 · 内核未提供";
    }
}
