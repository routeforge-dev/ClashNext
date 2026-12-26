using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using global::Windows.Foundation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private static readonly (string Key, string Label, string Color)[] DnsRoutes =
        [("proxy", "代理", "magenta"), ("direct", "直连", "sand"), ("tailnet", "Tailnet", "mint")];
    private static readonly (string Key, string Label, string Color)[] DnsOutcomes =
        [("fake_ip", "Fake IP", "magenta"), ("cache", "缓存", "teal"), ("local", "本地记录", "steel"),
         ("upstream", "上游", "sand"), ("blocked", "规则拦截", "slate"), ("failed", "失败", "orange")];

    // The last row and column are marginal totals, not additional queries. Empty cells are inapplicable.
    private static decimal?[,] DnsCounts(JsonObject matrix)
    {
        int rows = DnsRoutes.Length, cols = DnsOutcomes.Length;
        var counts = new decimal?[rows + 1, cols + 1];
        for (int r = 0; r < rows; r++)
        {
            var route = matrix[DnsRoutes[r].Key];
            for (int c = 0; c < cols; c++)
            {
                if ((ulong?)route?[DnsOutcomes[c].Key] is not ulong value) continue;
                counts[r, c] = value;
                counts[r, cols] = (counts[r, cols] ?? 0) + value;
                counts[rows, c] = (counts[rows, c] ?? 0) + value;
                counts[rows, cols] = (counts[rows, cols] ?? 0) + value;
            }
        }
        return counts;
    }

    private void PaintDnsToday()
    {
        int rows = DnsRoutes.Length, cols = DnsOutcomes.Length;
        var counts = sample?["dns_today"] is JsonObject data ? DnsCounts(data) : null;
        decimal? total = counts?[rows, cols];
        SetWing("dns", total?.ToString("N0") ?? Unsampled);
        string window = (long?)sample?["sampled_unix_ms"] is long ms ? $"今日截至 {DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime():HH:mm:ss}" : "今日";
        HomeDnsBasis.Text = DnsBasis.Text = total == null ? "今日 DNS 查询未采样" :
            $"{window} │ 分母 {total:N0} 次查询 │ 只计最终结果，重试不重复计";
        DnsMatrix.Visibility = Show(total != null);
        var results = new List<Share>(cols);
        if (counts != null)
        {
            for (int c = 0; c < cols; c++)
                if (counts[rows, c] is decimal n and > 0) results.Add(new Share(DnsOutcomes[c].Label, n, DnsOutcomes[c].Color));
            for (int r = -1; r <= rows; r++)
            {
                string route = r < 0 ? "路由" : r == rows ? "合计" : DnsRoutes[r].Label;
                for (int c = -1; c <= cols; c++)
                {
                    int index = (r + 1) * (cols + 2) + c + 1;
                    if (index == DnsMatrix.Children.Count)
                    {
                        var text = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 13 };
                        if (r >= 0 && c >= 0)
                        {
                            text.FontFamily = (FontFamily)Application.Current.Resources["HubFont"];
                            if (r == rows || c == cols) text.FontWeight = Microsoft.UI.Text.FontWeights.Bold;
                        }
                        DnsMatrix.Children.Add(new Border { Padding = new Thickness(2, 5, 2, 4), Child = text });
                    }
                    string outcome = c < 0 ? "路由" : c == cols ? "合计" : DnsOutcomes[c].Label;
                    var cell = (Border)DnsMatrix.Children[index];
                    var label = (TextBlock)cell.Child;
                    label.Text = c < 0 ? route : r < 0 ? outcome : counts[r, c]?.ToString("N0") ?? "—";
                    cell.BorderThickness = new Thickness(0, r < 0 || c < 0 ? 3 : 1, 0, 0);
                    cell.BorderBrush = r < 0 && c >= 0 && c < cols ? SeriesBrush(DnsOutcomes[c].Color) :
                        c < 0 && r >= 0 && r < rows ? SeriesBrush(DnsRoutes[r].Color) : HubFoot.BorderBrush;
                    if (r >= 0 && c >= 0) AutomationProperties.SetName(label, $"{route}，{outcome}，{(label.Text == "—" ? "不适用" : label.Text + " 次")}");
                }
            }
            ArrangeMatrix(DnsMatrix.ActualWidth);
        }
        var cache = counts?[rows, Array.FindIndex(DnsOutcomes, o => o.Key == "cache")];
        CacheHit.Text = $"缓存条目 {ReadingOf(sample?["dns_cache_entries"])} │ 命中率 " +
            (total > 0 && cache != null ? $"{cache / total:P1}" : Unsampled) + "（缓存命中 ÷ 全部查询）";
        PaintDistribution(DnsRing, DnsLegend, results.ToArray(), total ?? 0, false);
        SyncLegend(HomeDnsLegend, results, total ?? 0, false, null);
    }

    private void ResizeMatrix(object sender, SizeChangedEventArgs e)
    {
        if (e.NewSize.Width != e.PreviousSize.Width) ArrangeMatrix(e.NewSize.Width);
    }

    private void ArrangeMatrix(double width)
    {
        int rows = DnsRoutes.Length + 2, cols = DnsOutcomes.Length + 2;
        if (DnsMatrix.Children.Count != rows * cols) return;
        bool transpose = width < 610;
        LayoutGrid(DnsMatrix, transpose ? rows : cols);
        for (int i = 0; i < DnsMatrix.Children.Count; i++)
        {
            var cell = (Border)DnsMatrix.Children[i];
            if (transpose) { Grid.SetColumn(cell, i / cols); Grid.SetRow(cell, i % cols); }
            ((TextBlock)cell.Child).TextAlignment = Grid.GetColumn(cell) == 0 ? TextAlignment.Left : TextAlignment.Right;
        }
    }

    private static PathGeometry Segment(decimal start, decimal share, double radius = 76)
    {
        double extent = (double)share * 360;
        double gap = Math.Min(2.2, extent / 2);
        double a = (double)start * 360 + gap / 2;
        var segment = new PathFigure { StartPoint = DialPoint(radius, a) };
        segment.Segments.Add(new ArcSegment { Point = DialPoint(radius, a + extent - gap), Size = new Size(radius, radius),
            IsLargeArc = extent - gap > 180, SweepDirection = SweepDirection.Clockwise });
        var shape = new PathGeometry();
        shape.Figures.Add(segment);
        return shape;
    }

    private sealed class DistributionRing
    {
        internal readonly Canvas Arcs = new() { Width = 200, Height = 200 };
        internal readonly Canvas Plates = new() { Width = 200, Height = 200 };
        private readonly TextBlock label = new() { FontSize = 12, HorizontalAlignment = HorizontalAlignment.Center };
        private readonly TextBlock amount = new() { Style = ConsoleStyle("HubNumber"), FontSize = 19, HorizontalAlignment = HorizontalAlignment.Center };
        private readonly TextBlock sub = new() { Style = ConsoleStyle("Caption"), FontSize = 11, HorizontalAlignment = HorizontalAlignment.Center };
        internal Share[] Items = [];
        internal decimal Total;
        internal readonly bool Traffic;
        internal int Hot = -1;
        internal DistributionRing(Grid host, bool traffic)
        {
            Traffic = traffic;
            var face = new Grid { Width = 200, Height = 200 };
            var center = new StackPanel { VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
            center.Children.Add(label); center.Children.Add(amount); center.Children.Add(sub);
            double orbit = traffic ? 198 : 177;
            face.Children.Add(new Ellipse { Width = orbit, Height = orbit, Stroke = sub.Foreground, Opacity = 0.48, StrokeDashArray = new DoubleCollection { 2, 5 } });
            if (traffic) face.Children.Add(Plates);
            else face.Children.Add(new Ellipse { Width = 129, Height = 129, Stroke = sub.Foreground, Opacity = 0.48 });
            face.Children.Add(Arcs);
            face.Children.Add(center);
            host.Children.Add(new Viewbox { Child = face, Width = traffic ? 280 : 210, MaxWidth = traffic ? 320 : 210 });
            host.Tag = this;
        }
        internal void Highlight(int index)
        {
            Hot = index < Items.Length ? index : -1;
            for (int i = 0; i < Arcs.Children.Count; i++) Arcs.Children[i].Opacity = Hot < 0 || Hot == i ? 1 : 0.25;
            for (int i = 0; i < Plates.Children.Count; i++) Plates.Children[i].Opacity = Hot < 0 || Hot == i ? 1 : 0.48;
            var item = Hot < 0 ? null : Items[Hot];
            label.Text = item?.Label ?? (Traffic ? "今日流量" : "DNS 查询");
            amount.Text = Traffic ? HumanBytes(item?.Value ?? Total) : $"{item?.Value ?? Total:N0} 次";
            sub.Text = item != null ? $"占 {item.Value / Total:P1}" : Traffic ? $"{Items.Length} 个策略" : "今日，按最终结果";
        }
    }

    // Equal-width selector plates are separate from the inner ring, whose angles encode bytes.
    private void PaintPolicyPlates(DistributionRing ring)
    {
        int count = ring.Items.Length;
        while (ring.Plates.Children.Count > count) ring.Plates.Children.RemoveAt(count);
        for (int i = 0; i < count; i++)
        {
            if (ring.Plates.Children.Count == i)
            {
                int index = i;
                var plate = new Canvas { Width = 200, Height = 200 };
                plate.Children.Add(new Path { StrokeThickness = 20 });
                plate.Children.Add(new Path { StrokeThickness = 3, IsHitTestVisible = false });
                plate.Children.Add(new TextBlock { Width = 40, FontSize = 8, FontWeight = Microsoft.UI.Text.FontWeights.Bold,
                    FontFamily = (FontFamily)Application.Current.Resources["HubFont"],
                    TextAlignment = TextAlignment.Center, IsHitTestVisible = false });
                plate.PointerEntered += (_, _) => ring.Highlight(index);
                plate.PointerExited += (_, _) => ring.Highlight(-1);
                plate.Tapped += (_, _) => { if (HasHistory) SelectPage("traffic"); };
                ring.Plates.Children.Add(plate);
            }
            var entry = ring.Items[i];
            var face = (Canvas)ring.Plates.Children[i];
            var rim = (Path)face.Children[0];
            var edge = (Path)face.Children[1];
            var label = (TextBlock)face.Children[2];
            if ((int?)face.Tag != count)
            {
                face.Tag = count;
                rim.Data = Segment((i - 0.5m) / count, 1m / count, 86);
                edge.Data = Segment((i - 0.5m) / count, 1m / count, 77);
                var mid = DialPoint(87, i * 360d / count);
                Canvas.SetLeft(label, mid.X - 20); Canvas.SetTop(label, mid.Y - 6);
            }
            rim.Stroke = Dock.Background;
            edge.Stroke = SeriesBrush(entry.Color);
            label.Foreground = QuickState.Foreground;
            label.Text = count <= 12 ? $"{i + 1:D2}" : "";
            ToolTipService.SetToolTip(face, $"{entry.Label} │ {HumanBytes(entry.Value)}");
        }
    }

    private void PaintDistribution(Grid host, StackPanel legend, Share[] entries, decimal total, bool traffic)
    {
        host.Visibility = Show(total > 0 && entries.Length > 0);
        if (host.Visibility != Visibility.Visible)
        {
            legend.Children.Clear(); host.Children.Clear(); host.Tag = null;
            return;
        }
        var ring = host.Tag as DistributionRing ?? new DistributionRing(host, traffic);
        bool changed = ring.Total != total || !ring.Items.SequenceEqual(entries);
        ring.Items = entries; ring.Total = total;
        while (ring.Arcs.Children.Count > entries.Length) ring.Arcs.Children.RemoveAt(entries.Length);
        decimal start = 0;
        for (int i = 0; i < entries.Length; i++)
        {
            if (i == ring.Arcs.Children.Count)
            {
                int index = i;
                var path = new Path { StrokeThickness = traffic ? 3 : 6 };
                path.PointerEntered += (_, _) => ring.Highlight(index);
                path.PointerExited += (_, _) => ring.Highlight(-1);
                if (traffic) path.Tapped += (_, _) => { if (HasHistory) SelectPage("traffic"); };
                ring.Arcs.Children.Add(path);
            }
            var arc = (Path)ring.Arcs.Children[i];
            decimal share = entries[i].Value / total;
            if (changed) arc.Data = Segment(start, share, traffic ? 65.67 : 76);
            arc.Stroke = SeriesBrush(entries[i].Color);
            start += share;
        }
        if (traffic) PaintPolicyPlates(ring);
        ring.Highlight(ring.Hot);
        SyncLegend(legend, entries, total, traffic, ring);
    }

    private void SyncLegend(StackPanel panel, IReadOnlyList<Share> entries, decimal total, bool traffic, DistributionRing? ring)
    {
        while (panel.Children.Count > entries.Count) panel.Children.RemoveAt(entries.Count);
        for (int i = 0; i < entries.Count; i++)
        {
            if (i == panel.Children.Count)
            {
                int index = i;
                var row = new Grid { ColumnSpacing = 8 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                row.ColumnDefinitions.Add(new ColumnDefinition());
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                row.Children.Add(new Border { Width = 9, Height = 9 });
                var name = new TextBlock { TextWrapping = TextWrapping.Wrap };
                Grid.SetColumn(name, 1); row.Children.Add(name);
                var value = new TextBlock { FontFamily = (FontFamily)Application.Current.Resources["HubFont"] };
                Grid.SetColumn(value, 2); row.Children.Add(value);
                var button = new Button { Style = ConsoleStyle("HubLink"), Content = row, HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch };
                button.PointerEntered += (_, _) => ring?.Highlight(index);
                button.PointerExited += (_, _) => ring?.Highlight(-1);
                button.GotFocus += (_, _) => ring?.Highlight(index);
                button.LostFocus += (_, _) => ring?.Highlight(-1);
                button.Click += (_, _) =>
                {
                    if (traffic && HasHistory) SelectPage("traffic");
                    else if (panel == HomeDnsLegend) SelectPage("dns");
                    else ring?.Highlight(index);
                };
                panel.Children.Add(button);
            }
            var entry = entries[i];
            var item = (Button)panel.Children[i];
            var line = (Grid)item.Content;
            ((Border)line.Children[0]).Background = SeriesBrush(entry.Color);
            ((TextBlock)line.Children[1]).Text = traffic && entries.Count <= 12 ? $"{i + 1:D2}　{entry.Label}" : entry.Label;
            string text = (traffic ? HumanBytes(entry.Value) : $"{entry.Value:N0} 次") + $"　{entry.Value / total:P1}";
            ((TextBlock)line.Children[2]).Text = text;
            AutomationProperties.SetName(item, $"{entry.Label}，{text}");
        }
    }

    private void PaintLeaders(StackPanel panel, Share[] rows, bool hits = false)
    {
        int count = hits ? rows.Length : Math.Min(5, rows.Length);
        while (panel.Children.Count > count) panel.Children.RemoveAt(count);
        for (int i = 0; i < count; i++)
        {
            if (panel.Children.Count == i)
            {
                var stack = new StackPanel { Spacing = 3 };
                stack.Children.Add(new TextBlock { Style = ConsoleStyle("Caption") });
                var track = new Grid { Height = 5 };
                track.ColumnDefinitions.Add(new ColumnDefinition()); track.ColumnDefinitions.Add(new ColumnDefinition());
                track.Children.Add(new Border()); stack.Children.Add(track);
                panel.Children.Add(stack);
            }
            var body = (StackPanel)panel.Children[i];
            var bar = (Grid)body.Children[1];
            ((TextBlock)body.Children[0]).Text = rows[i].Label + "　" + (hits ? $"{rows[i].Value:N0} 次" : HumanBytes(rows[i].Value));
            double fraction = (double)(rows[i].Value / rows[0].Value);
            bar.ColumnDefinitions[0].Width = new GridLength(fraction, GridUnitType.Star);
            bar.ColumnDefinitions[1].Width = new GridLength(1 - fraction, GridUnitType.Star);
            ((Border)bar.Children[0]).Background = SeriesBrush(rows[i].Color);
        }
    }
}
