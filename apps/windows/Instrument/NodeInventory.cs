using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private IEnumerable<string> AllNodeKeys() => sample?["nodes"] is JsonObject nodes
        ? nodes.Select(pair => pair.Key) : Enumerable.Empty<string>();

    private void UpdateProbeButton()
    {
        Probe.Content = currentPage switch { "nodes" => "测试全部", "speed" => "开始测速", _ => "测试组内节点" };
        Probe.IsEnabled = !busy && sample != null && (currentPage == "nodes" ? AllNodeKeys().Any() : GroupNodes().Length > 0);
        InventoryTest.IsEnabled = !busy && inventoryKey != null && sample?["nodes"]?[inventoryKey] != null;
    }

    private static string Rtt(JsonNode? n) => n == null ? Unsampled : Number(n) + " ms";

    private static string ProtocolLabel(JsonNode? node) => ((string?)node) switch
    {
        "tcp" => "TCP", "udp" => "UDP", "tls" => "TLS", "http" => "HTTP", "https" => "HTTPS", "ssh" => "SSH",
        "ss" => "SS", "ssr" => "SSR", "socks4" => "SOCKS4", "socks4a" => "SOCKS4a", "socks5" => "SOCKS5",
        "vmess" => "VMess", "vless" => "VLESS", "trojan" => "Trojan", "snell" => "Snell", "tuic" => "TUIC",
        "hysteria" => "Hysteria", "hysteria2" => "Hysteria2", "anytls" => "AnyTLS", "shadowtls" => "ShadowTLS",
        "naive" => "NaïveProxy", "mieru" => "Mieru", "juicity" => "Juicity", "masque" => "MASQUE",
        "wireguard" => "WireGuard", "amnezia-wg" => "AmneziaWG", "tailscale" => "Tailscale",
        "direct" => "DIRECT", "reject" => "REJECT", "reject-drop" => "REJECT-DROP",
        null or "" => Unsampled, var other => other
    };

    private static string ProtocolColor(string? protocol) => protocol?.ToLowerInvariant() switch
    {
        "ss" or "ss2022" or "shadowsocks" or "shadowsocks 2022" or "shadowsocks-2022" => "teal",
        "trojan" => "steel", "vless" or "vless reality" or "vless-reality" => "violet",
        "hy2" or "hysteria2" => "orange", _ => "slate"
    };

    private static bool HasOutcomes(JsonNode? node) => (ulong?)node?["success_count"] > 0 || (ulong?)node?["failure_count"] > 0;

    // The initial healthy flag is a routing default. Exit checks and handshakes also touch the sample clock.
    private static bool? MeasuredHealth(JsonNode? node) =>
        node?["probe_rtt_ms"] != null || node?["last_rtt_ms"] != null || HasOutcomes(node) ? (bool?)node?["healthy"] : null;

    private static bool TimedOut(JsonNode? node) => (string?)node?["last_error"] == "timed_out" && MeasuredHealth(node) == false;
    private static string HealthLabel(JsonNode node) => MeasuredHealth(node) switch
    {
        true => "可用", false => (string?)node["last_error"] == "timed_out" ? "不可用（超时）" : "不可用", null => Unsampled
    };
    private static string SuccessRate(JsonNode node) => (uint?)node["success_ewma_ppm"] is uint ppm and <= 1_000_000
        ? $"{ppm / 1_000_000m:P1}" : Unsampled;
    private static string EndToEnd(JsonNode node) => TimedOut(node) ? "超时" : Rtt(node["probe_rtt_ms"]);
    private static string NodeMetrics(JsonNode node) =>
        $"状态 {HealthLabel(node)}\n最近 RTT {Rtt(node["last_rtt_ms"])} │ EWMA RTT {Rtt(node["ewma_rtt_ms"])}\n" +
        $"握手 RTT {Rtt(node["handshake_rtt_ms"])} │ 端到端 RTT {EndToEnd(node)}\n" +
        $"连接成功率 EWMA {SuccessRate(node)} │ 掉线 {ReadingOf(node["disconnect_count"])}";

    private string NodeExit(string key, JsonNode data) => ExitDetail(ExitFor(key, data), data);

    private static string ExitDetail(ExitEvidence exit, JsonNode data)
    {
        string status = $"{exit.ClaimLabel} │ {exit.Label}";
        if (exit.State == Verification.Failed && (long?)data["exit_failed_unix_ms"] is long failed)
            return $"{status} │ {DateTimeOffset.FromUnixTimeMilliseconds(failed).ToLocalTime():yyyy-MM-dd HH:mm:ss}";
        if (exit.State == Verification.Stale)
            return $"{status} │ 历史观测：{RegionName(exit.Region ?? "")} │ {EndpointObservation(data)} │ " +
                $"{DateTimeOffset.FromUnixTimeMilliseconds((long)data["exit_observation"]!["observed_unix_ms"]!).ToLocalTime():yyyy-MM-dd HH:mm:ss}";
        if (exit.State != Verification.Verified) return status;
        return $"{status}{(exit.Mismatch == true ? " │ 出口不符" : "")} │ {EndpointObservation(data)}";
    }

    private static string LineLabel(JsonNode path)
    {
        string? label = (string?)path["verdict"]?["label"];
        return (string?)path["verdict"]?["kind"] switch
        {
            "optimized" => $"优化线路 {label}", "ordinary" => $"普通线路 {label}",
            "subscription" => $"订阅标注 {label}", _ => "线路未确认"
        };
    }

    private void PaintPath(Grid strip, JsonNode? path)
    {
        var segments = path?["segments"] as JsonArray;
        int count = segments is { Count: > 0 } ? segments.Count + 1 : 0;
        strip.Visibility = Show(count > 0);
        while (strip.Children.Count > count)
        {
            strip.Children.RemoveAt(count);
            strip.ColumnDefinitions.RemoveAt(count);
        }
        for (int i = 0; i < count; i++)
        {
            bool tunnel = i == count - 1;
            var segment = tunnel ? null : segments![i];
            if (i == strip.Children.Count)
            {
                var bar = new Border { Height = 13 };
                strip.Children.Add(bar); strip.ColumnDefinitions.Add(new ColumnDefinition());
                Grid.SetColumn(bar, i);
            }
            var part = (Border)strip.Children[i];
            int hops = (int?)segment?["hops"] ?? 1;
            strip.ColumnDefinitions[i].Width = tunnel ? new GridLength(64) : new GridLength(hops, GridUnitType.Star);
            string line = (string?)segment?["class"] switch
            {
                "metro" => "sand", "backbone" => "steel", "premium" => "teal", "international" => "violet", _ => "slate"
            };
            part.Background = tunnel ? null : SeriesBrush(line);
            if (tunnel && part.Child == null)
            {
                var hatches = new Canvas { IsHitTestVisible = false };
                for (int x = 0; x <= 48; x += 6)
                    hatches.Children.Add(new Microsoft.UI.Xaml.Shapes.Line { X1 = x, X2 = x + 13, Y1 = 13, Y2 = 0,
                        Stroke = SeriesBrush("slate"), StrokeThickness = 1.5 });
                part.Child = hatches;
            }
            else if (!tunnel) part.Child = null;
            string hint = tunnel ? "加密隧道，看不到中间跳" : $"AS{segment?["asn"]} │ {hops} 跳";
            ToolTipService.SetToolTip(part, hint); AutomationProperties.SetName(part, hint);
        }
    }

    private static string PathReading(JsonNode? path, bool details = false)
    {
        if (path == null) return "未探测";
        var text = new StringBuilder($"{Number(path["hops"])} 跳");
        if (path["segments"] is JsonArray { Count: > 0 } segments)
            text.Append(" │ ").AppendJoin(" › ", segments.Select(s => $"AS{(uint?)s?["asn"]} × {Number(s?["hops"])}"));
        text.Append(" │ ").Append(LineLabel(path));
        if ((ulong?)path["silent_tail_from"] is ulong start) text.Append($"\n第 {start} 跳起无响应，不能据此判定节点故障。");
        if (details && path["details"] is JsonArray hops)
        {
            text.Append("\n跳 / 地址 / ASN / 网络 / 类型 / RTT");
            foreach (var hop in hops)
            {
                text.Append($"\n{Number(hop?["ttl"])}　");
                if (hop?["addr"] == null) { text.Append("* * *"); continue; }
                text.Append($"{hop["addr"]} / {((uint?)hop["asn"] is uint asn ? $"AS{asn}" : "—")} / {(string?)hop["name"] ?? "—"} / {hop["class"]} / ");
                text.Append((double?)hop["rtt_ms"] is double rtt ? $"{rtt:0.0} ms" : Unsampled);
            }
            text.Append("\n仅显示到节点入口的探测结果，入口后的加密隧道不可见。");
        }
        return text.ToString();
    }

    private string? inventoryKey;
    private int nodePage;
    private const int NodePageSize = 90;

    private void SetNodeFilters(int? count, int timedOut, ExitTotals exits)
    {
        string[] labels = ["全部", "超时", "出口不符", "出口未确认"];
        int?[] counts = [count, timedOut, exits.Mismatches, count - exits.Located];
        for (int i = 0; i < labels.Length; i++)
        {
            if (NodeFilter.Items.Count == i) NodeFilter.Items.Add(new ComboBoxItem());
            string text = count.HasValue ? $"{labels[i]}　{counts[i]?.ToString("N0") ?? Unsampled}" : labels[i];
            var item = (ComboBoxItem)NodeFilter.Items[i];
            if ((string?)item.Content != text) item.Content = text;
        }
        if (NodeFilter.SelectedIndex < 0) NodeFilter.SelectedIndex = 0;
    }

    private void NodeViewChanged(object sender, RoutedEventArgs e) => ResetInventory();
    private void FilterInventory(object sender, SelectionChangedEventArgs e) => ResetInventory();
    private void ResetInventory()
    {
        nodePage = 0;
        PaintNodes();
        if (NodeViewport?.IsLoaded == true) NodeViewport.ChangeView(null, 0, null, true);
    }
    private void TurnNodes(object sender, RoutedEventArgs e)
    {
        nodePage += sender == NodeNext ? 1 : -1;
        PaintNodes();
        NodeViewport.ChangeView(null, 0, null, true);
        if (!splitContent) ScrollTo(NodePanel);
    }

    private static bool MatchesNode(string query, string key, JsonNode data, ExitEvidence exit)
    {
        const StringComparison ignoreCase = StringComparison.OrdinalIgnoreCase;
        // Raw names may contain credentials. Only search the displayed alias,
        // the public protocol and region metadata, never the underlying key.
        return query.Equals(exit.Claim, ignoreCase) || query.Equals(exit.Measured, ignoreCase) ||
            exit.ClaimLabel.Contains(query, ignoreCase) || RegionName(exit.Measured ?? "").Contains(query, ignoreCase) ||
            ((string?)data["protocol"])?.Contains(query, ignoreCase) == true || ProtocolLabel(data["protocol"]).Contains(query, ignoreCase) ||
            Alias(key, "Node").Contains(query, ignoreCase);
    }

    private void ResizeInventory(object sender, SizeChangedEventArgs e)
    {
        if (e.NewSize.Width != e.PreviousSize.Width && currentPage == "nodes") ArrangeInventory();
    }

    private void ArrangeInventory()
    {
        bool inspect = InspectorViewport.Visibility == Visibility.Visible;
        bool paired = inspect && splitContent;
        double reader = paired ? Math.Max(280, Math.Round(InventoryBody.ActualWidth * .26)) : 0;
        if (InspectorTrack.Width.Value != reader) InspectorTrack.Width = new GridLength(reader);
        InventoryBody.ColumnSpacing = paired ? 20 : 0;
        InventoryBody.RowSpacing = inspect && !paired ? 20 : 0;
        Grid.SetColumn(InspectorViewport, paired ? 1 : 0);
        Grid.SetRow(InspectorViewport, paired ? 0 : 1);
        // The viewport reflects both the actual page insets and the capped body width.
        double gap = NodeCards.ColumnSpacing;
        double minimum = Scroller.ActualWidth <= 1000 ? 102 : 116;
        int columns = inspect ? Math.Max(1, (int)((NodeViewport.ActualWidth + gap) / (minimum + gap))) : 1;
        LayoutGrid(NodeCards, columns);
    }

    private void PaintInventory()
    {
        bool inventory = currentPage == "nodes";
        bool map = inventory && MapViewTab.IsChecked == true;
        bool grid = inventory && (map || GridViewTab.IsChecked == true);
        var names = inventory ? AllNodeKeys() : GroupNodes();
        string query = Search.Text.Trim();
        int filter = inventory ? NodeFilter.SelectedIndex : 0;
        var nodes = names.Select(k =>
        {
            var data = sample!["nodes"]![k]!;
            return (Key: k, Data: data, Exit: ExitFor(k, data));
        }).Where(n => filter switch
        {
            1 => TimedOut(n.Data), 2 => n.Exit.Mismatch == true, 3 => n.Exit.Measured == null, _ => true
        });
        if (query.Length != 0)
            nodes = nodes.Where(n => MatchesNode(query, n.Key, n.Data, n.Exit));
        bool byLatency = Sort.IsChecked == true;
        if (byLatency || map)
            nodes = nodes.OrderBy(n => (map && n.Exit.Mismatch != true,
                byLatency && !TimedOut(n.Data) ? (ulong?)n.Data["probe_rtt_ms"] ?? ulong.MaxValue : ulong.MaxValue));
        var visible = nodes.ToArray();
        nodePage = Math.Clamp(nodePage, 0, Math.Max(0, (visible.Length - 1) / NodePageSize));
        int offset = nodePage * NodePageSize;
        int count = Math.Min(visible.Length - offset, NodePageSize);
        NodeCount.Text = sample == null ? "导入配置并连接后，这里会列出节点和延迟。" :
            sample["nodes"] is not JsonObject snapshotNodes ? "节点列表未采样。" : snapshotNodes.Count == 0 ? "当前配置没有节点。" :
            count == 0 ? "没有符合条件的节点。" :
            visible.Length > count ? $"{offset + 1}–{offset + count} / {visible.Length} 个节点" : $"{count} 个节点";
        if (grid && count > 0) NodeCount.Text += map ? " │ 顶条：实测出口" : " │ 顶条：标称地区";
        NodePrev.Visibility = NodeNext.Visibility = Show(visible.Length > NodePageSize);
        NodePrev.IsEnabled = offset > 0; NodeNext.IsEnabled = offset + count < visible.Length;
        bool inspect = grid && count > 0;
        // ResizeSurface has already set the rail track; the scroller may still have its old width.
        bool narrow = Surface.ActualWidth - RailTrack.Width.Value <= 1000;
        InspectorViewport.Visibility = Show(inspect);
        if (inspect && !visible.Skip(offset).Take(count).Any(n => n.Key == inventoryKey)) inventoryKey = visible[offset].Key;
        while (NodeCards.Children.Count > count) NodeCards.Children.RemoveAt(count);
        string? current = Groups.SelectedItem is Choice group ? (string?)sample?["groups"]?[group.Key]?["now"] : null;
        for (int i = 0; i < count; i++)
        {
            if (i == NodeCards.Children.Count)
            {
                var face = new Grid();
                face.Children.Add(new Border());
                face.Children.Add(new Microsoft.UI.Xaml.Shapes.Path { Stretch = Microsoft.UI.Xaml.Media.Stretch.Fill,
                    Opacity = 0.18, StrokeThickness = 1, IsHitTestVisible = false });
                var body = new StackPanel { Spacing = 4, Margin = new Thickness(8), VerticalAlignment = VerticalAlignment.Center };
                body.Children.Add(new TextBlock { TextWrapping = TextWrapping.Wrap });
                body.Children.Add(new Border { Padding = new Thickness(7, 0, 0, 0), BorderThickness = new Thickness(5, 0, 0, 0),
                    Child = new TextBlock { FontSize = 12, LineHeight = 18, TextWrapping = TextWrapping.Wrap } });
                body.Children.Add(new TextBlock { TextWrapping = TextWrapping.Wrap, LineHeight = 22,
                    FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["HubFont"] });
                body.Children.Add(new Border { HorizontalAlignment = HorizontalAlignment.Left, BorderThickness = new Thickness(6, 0, 0, 0),
                    Padding = new Thickness(6, 0, 0, 0), Child = new TextBlock { Text = "出口不符", FontSize = 13 } });
                face.Children.Add(body);
                var cell = new Button { Content = face, Padding = new Thickness(0), CornerRadius = new CornerRadius(0), UseSystemFocusVisuals = true,
                    HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch };
                cell.Click += PickNodeCard;
                NodeCards.Children.Add(cell);
            }
            var button = (Button)NodeCards.Children[i];
            var (key, data, exit) = visible[offset + i];
            button.Tag = key;
            string label = Alias(key, "Node");
            string chosen = current == key ? " / 当前" : "";
            bool selected = grid && inventoryKey == key;
            button.BorderThickness = new Thickness(0, grid ? 6 : 1, 0, 0);
            button.BorderBrush = SeriesBrush(exit.Slot(map));
            button.MinHeight = map ? 112 : !grid ? 0 : narrow ? 108 : 116;
            var surface = (Grid)button.Content;
            if (selected && surface.Children.Count == 3)
                surface.Children.Add((Grid)((DataTemplate)Application.Current.Resources["NodeSelection"]).LoadContent());
            if (surface.Children.Count > 3) surface.Children[3].Visibility = Show(selected);
            var background = (Border)surface.Children[0];
            background.Background = button.BorderBrush;
            background.Opacity = HighContrast ? 0 : map && exit.Measured != null ? (selected ? 0.24 : 0.14) : selected ? 0.10 : 0;
            var hatch = (Microsoft.UI.Xaml.Shapes.Path)surface.Children[1];
            bool unsampled = map ? exit.Measured == null : exit.Claim == null || MeasuredHealth(data) == null;
            hatch.Visibility = Show(grid && unsampled);
            hatch.Stroke = NodeCount.Foreground;
            if (grid && unsampled && hatch.Data == null) hatch.Data = CellHatching();
            var content = (StackPanel)surface.Children[2];
            var title = (TextBlock)content.Children[0];
            title.Text = label + chosen;
            title.FontSize = !grid ? 14 : narrow ? 12 : 13;
            var protocol = (Border)content.Children[1];
            protocol.BorderBrush = SeriesBrush(ProtocolColor((string?)data["protocol"]));
            string kind = ProtocolLabel(data["protocol"]);
            string metadata = grid ? $"{kind} │ {exit.ClaimLabel}" : kind;
            ((TextBlock)protocol.Child).Text = grid ? $"{kind}\n{exit.ClaimLabel}" : kind;
            string reading = !grid ? $"{ExitDetail(exit, data)}\n{NodeMetrics(data)}" : map ? $"{exit.Label}\n状态 {HealthLabel(data)}" :
                $"状态 {HealthLabel(data)}\n测速 {EndToEnd(data)}\n{exit.Label}";
            var metrics = (TextBlock)content.Children[2];
            metrics.Text = reading;
            metrics.FontSize = grid && narrow ? 12 : 14;
            metrics.TextAlignment = grid ? TextAlignment.Right : TextAlignment.Left;
            var flag = (Border)content.Children[3];
            bool alert = grid && exit.Mismatch == true;
            flag.Visibility = Show(alert);
            if (alert) flag.BorderBrush = SeriesBrush("orange");
            AutomationProperties.SetName(button, $"{label}{chosen}，{metadata}，{reading}{(alert ? "，出口不符" : "")}");
            AutomationProperties.SetItemStatus(button, selected ? "已选中，查看读数" : grid ? "查看读数" : "查看详情");
        }
        ArrangeInventory();
        if (inspect && inventoryKey is string selectedKey && sample?["nodes"]?[selectedKey] is JsonObject node)
        {
            // A new selection starts at its heading. A heartbeat must not interrupt reading.
            if (InventoryDetails.Tag as string != selectedKey && InspectorViewport.IsLoaded)
                InspectorViewport.ChangeView(null, 0, null, true);
            InventoryName.Text = $"{Alias(selectedKey, "Node")}　{ProtocolLabel(node["protocol"])}";
            SetReadout(InventoryRtt, EndToEnd(node));
            InventoryReading.Text = $"{NodeMetrics(node)}\n出口 │ {NodeExit(selectedKey, node)}\n路径 │ {PathReading(node["path"])}";
            PaintPath(InventoryPath, node["path"]);
            var memberships = sample["groups"]?.AsObject().Where(g => g.Value?["all"]?.AsArray().Any(v => (string?)v == selectedKey) == true)
                .Select(g => Alias(g.Key, "Group")) ?? Enumerable.Empty<string>();
            InventoryGroups.Text = "所在策略组 │ " + string.Join("、", memberships.DefaultIfEmpty("没有"));
            InventoryTest.Tag = InventoryDetails.Tag = selectedKey;
            InventoryTest.IsEnabled = !busy;
        }
    }

    private static Microsoft.UI.Xaml.Media.PathGeometry CellHatching()
    {
        var geometry = new Microsoft.UI.Xaml.Media.PathGeometry();
        for (int x = 8; x < 200; x += 8)
        {
            var line = new Microsoft.UI.Xaml.Media.PathFigure { StartPoint = new global::Windows.Foundation.Point(Math.Max(x - 100, 0), Math.Min(100, x)) };
            line.Segments.Add(new Microsoft.UI.Xaml.Media.LineSegment { Point = new global::Windows.Foundation.Point(Math.Min(100, x), Math.Max(x - 100, 0)) });
            geometry.Figures.Add(line);
        }
        return geometry;
    }

    private void PickNodeCard(object sender, RoutedEventArgs e)
    {
        if (currentPage != "nodes" || (GridViewTab.IsChecked != true && MapViewTab.IsChecked != true))
        {
            InspectNode(sender, e);
            return;
        }
        inventoryKey = (string)((Button)sender).Tag;
        PaintNodes();
        if (!splitContent) ScrollTo(InspectorViewport);
    }

    private async void TestSelectedNode(object sender, RoutedEventArgs e)
    {
        if (busy || quitting || InventoryTest.Tag is not string key || sample?["nodes"]?[key] == null) return;
        await Action(async () => { await runtime.Probe(key); await Refresh(); });
    }

    private async void InspectNode(object sender, RoutedEventArgs e)
    {
        var key = (string)((Button)sender).Tag;
        if (sample?["nodes"]?[key] is not JsonObject data) return;
        var session = runtime.SessionId;
        var selected = Groups.SelectedItem as Choice;
        bool canSelect = !busy && currentPage == "policies" && selected != null &&
            ((string?)sample["groups"]?[selected.Key]?["kind"] is "select" or "selector") && Members.Items.OfType<Choice>().Any(m => m.Key == key);
        string samples = HasOutcomes(data)
            ? $"{Number(data["success_count"])} / {Number(data["failure_count"])}" : Unsampled;
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = Alias(key, "Node"),
            Content = new ScrollViewer { Content = new TextBlock { TextWrapping = TextWrapping.Wrap, LineHeight = 24,
                Text = $"01　协议 │ {ProtocolLabel(data["protocol"])}\n02　延迟与稳定性\n{NodeMetrics(data)}\n" +
                       $"03　连接成功 / 失败 │ {samples}\n04　出口 │ {NodeExit(key, data)}\n" +
                       $"05　网络路径 │ {PathReading(data["path"], details: true)}" } },
            PrimaryButtonText = "测试", SecondaryButtonText = canSelect ? "临时选用" : "", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close
        };
        var result = await dialog.ShowAsync();
        if (busy || quitting || session != runtime.SessionId || sample?["nodes"]?[key] == null) return;
        if (result == ContentDialogResult.Primary)
            await Action(async () => { await runtime.Probe(key); await Refresh(); });
        else if (result == ContentDialogResult.Secondary && canSelect && Groups.SelectedItem is Choice group && group == selected &&
                 Members.Items.OfType<Choice>().Any(m => m.Key == key))
            await TrayMember(group.Key, key);
    }
}
