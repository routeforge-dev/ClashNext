using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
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
    }

    private static string Rtt(JsonNode? n) => n == null ? Unsampled : Number(n) + " ms";

    private static string PathReading(JsonNode? path, bool details = false)
    {
        if (path == null) return "未探测";
        var text = new StringBuilder($"{Number(path["hops"])} 跳");
        if (path["segments"] is JsonArray { Count: > 0 } segments)
            text.Append(" │ ").AppendJoin(" › ", segments.Select(s => $"AS{(uint?)s?["asn"]} × {Number(s?["hops"])}"));
        text.Append(" │ ").Append((string?)path["verdict"]?["kind"] switch
        {
            "optimized" => "优化线路", "ordinary" => "普通线路", "subscription" => "订阅标注", _ => "线路未确认"
        });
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

    private void NodeViewChanged(object sender, RoutedEventArgs e) => PaintNodes();

    private void PaintInventory()
    {
        bool inventory = currentPage == "nodes";
        bool map = inventory && MapViewTab.IsChecked == true;
        bool grid = inventory && (map || GridViewTab.IsChecked == true);
        var names = inventory ? AllNodeKeys() : GroupNodes();
        string query = Search.Text.Trim();
        var nodes = names.Select(k => (Key: k, Label: Alias(k, "Node"), Data: sample!["nodes"]![k]!))
            .Where(n => query.Length == 0 || (n.Label + " " + (string?)n.Data["protocol"] + " " + RegionName(RegionOf(n.Data))).Contains(query, StringComparison.OrdinalIgnoreCase));
        if (Sort.IsChecked == true) nodes = nodes.OrderBy(n => (ulong?)n.Data["probe_rtt_ms"] ?? ulong.MaxValue);
        var visible = nodes.Take(91).ToArray();
        int count = Math.Min(visible.Length, 90);
        NodeCount.Text = sample == null ? "导入配置并连接后，这里会列出节点和延迟。" : count == 0 ? "没有符合条件的节点。" :
            visible.Length > count ? "仅显示前 90 个节点，请搜索缩小范围。" : $"{count} 个节点";
        int columns = grid ? Math.Max(1, (int)((Surface.ActualWidth - RailTrack.ActualWidth - 86) / 160)) : 1;
        int rows = (count + columns - 1) / columns;
        if (columns != NodeCards.ColumnDefinitions.Count)
        {
            NodeCards.ColumnDefinitions.Clear();
            for (int i = 0; i < columns; i++) NodeCards.ColumnDefinitions.Add(new ColumnDefinition());
        }
        while (NodeCards.RowDefinitions.Count > rows) NodeCards.RowDefinitions.RemoveAt(rows);
        while (NodeCards.RowDefinitions.Count < rows) NodeCards.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        while (NodeCards.Children.Count > count) NodeCards.Children.RemoveAt(count);
        string? current = Groups.SelectedItem is Choice group ? (string?)sample?["groups"]?[group.Key]?["now"] : null;
        for (int i = 0; i < count; i++)
        {
            if (i == NodeCards.Children.Count)
            {
                var text = new TextBlock { TextWrapping = TextWrapping.Wrap, LineHeight = 23 };
                var cell = new Button { Content = text, Padding = new Thickness(10), CornerRadius = new CornerRadius(0),
                    HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch };
                cell.Click += InspectNode;
                NodeCards.Children.Add(cell);
            }
            var button = (Button)NodeCards.Children[i];
            var (key, label, data) = visible[i];
            Grid.SetColumn(button, i % columns); Grid.SetRow(button, i / columns);
            button.Tag = key;
            var state = ExitState(data);
            string region = state is Verification.Verified or Verification.Stale ? RegionOf(data) : "";
            string exit = region == "" ? ExitLabel(state) : $"{RegionName(region)} / {ExitLabel(state)}";
            string delay = Rtt(data["probe_rtt_ms"]);
            string chosen = current == key ? " / 当前" : "";
            button.BorderThickness = grid ? new Thickness(0, 5, 0, 0) : new Thickness(0, 1, 0, 0);
            button.BorderBrush = grid ? SeriesBrush(region) : NodeCount.Foreground;
            ((TextBlock)button.Content).Text = grid ? $"{label}{chosen}\n{data["protocol"]}\n{(map ? exit : delay)}" :
                $"{label}{chosen}　{data["protocol"]}　{exit}\n握手 {Rtt(data["handshake_rtt_ms"])} │ 端到端 {delay} │ EWMA RTT {Rtt(data["ewma_rtt_ms"])}";
        }
    }

    private async void InspectNode(object sender, RoutedEventArgs e)
    {
        var key = (string)((Button)sender).Tag;
        if (sample?["nodes"]?[key] is not JsonObject data) return;
        var session = runtime.SessionId;
        var selected = Groups.SelectedItem as Choice;
        bool canSelect = !busy && currentPage == "policies" && selected != null &&
            ((string?)sample["groups"]?[selected.Key]?["kind"] is "select" or "selector") && Members.Items.OfType<Choice>().Any(m => m.Key == key);
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = Alias(key, "Node"),
            Content = new ScrollViewer { Content = new TextBlock { TextWrapping = TextWrapping.Wrap, LineHeight = 24,
                Text = $"协议 │ {data["protocol"]}\n握手 RTT │ {Rtt(data["handshake_rtt_ms"])}\n端到端 RTT │ {Rtt(data["probe_rtt_ms"])}\nEWMA RTT │ {Rtt(data["ewma_rtt_ms"])}\n" +
                       $"成功 / 失败 │ {Number(data["success_count"])} / {Number(data["failure_count"])}\n出口 │ {ExitLabel(ExitState(data))}　{EndpointObservation(data)}\n" +
                       $"网络路径 │ {PathReading(data["path"], details: true)}" } },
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
