using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using global::Windows.Foundation;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private const string Unsampled = "未采样";
    private static string ReadingOf(JsonNode? value) => value == null ? Unsampled : Number(value);
    private static string RateOf(JsonNode? value) => (ulong?)value is ulong bytes ? HumanBytes(bytes) + "/s" : Unsampled;
    private static string HumanBytes(decimal bytes) => bytes switch
    {
        >= 1_000_000_000_000 => $"{bytes / 1_000_000_000_000:0.00} TB",
        >= 1_000_000_000 => $"{bytes / 1_000_000_000:0.00} GB",
        >= 1_000_000 => $"{bytes / 1_000_000:0.00} MB",
        >= 1000 => $"{bytes / 1000:0.00} KB",
        _ => $"{bytes:0} B"
    };

    private static Point DialPoint(double radius, double degrees)
    {
        double angle = degrees * Math.PI / 180;
        return new Point(100 + radius * Math.Sin(angle), 100 - radius * Math.Cos(angle));
    }

    private void BuildDial()
    {
        var ticks = new PathGeometry();
        for (int i = 0; i < 40; i += 4)
        {
            if (i % 10 == 0) continue;
            var line = new PathFigure { StartPoint = DialPoint(88, i * 9) };
            line.Segments.Add(new LineSegment { Point = DialPoint(92, i * 9) });
            ticks.Figures.Add(line);
        }
        DialMarks.Data = ticks;
        Surface.ActualThemeChanged += (_, _) => ColorDial();
    }

    private enum Verification { None, Verified, Stale, Failed }
    private Verification ExitState(JsonNode? node)
    {
        var obs = node?["exit_observation"];
        if (node?["exit_error"] != null || (string?)node?["exit_status"] == "failed") return Verification.Failed;
        if (!IPAddress.TryParse((string?)obs?["exit_ip"], out _) || (long?)obs?["observed_unix_ms"] is not long observedAt)
            return Verification.None;
        long age = (long)sample!["sampled_unix_ms"]! - observedAt;
        if (age < 0) return Verification.None;
        return age >= 86_400_000 ? Verification.Stale : Verification.Verified;
    }

    private static string ExitLabel(Verification status) => status switch
    {
        Verification.Verified => "已核验", Verification.Stale => "已过期", Verification.Failed => "核验失败", _ => "未核验"
    };

    private static string RegionOf(JsonNode? node)
    {
        string? code = (string?)node?["exit_observation"]?["country_code"];
        return code is { Length: 2 } && code.All(char.IsAsciiLetter) ? code.ToUpperInvariant() : "";
    }

    private static string RegionName(string code) => code switch
    {
        "JP" => "日本", "HK" => "香港", "TW" => "台湾", "US" => "美国", "SG" => "新加坡", "KR" => "韩国",
        "CN" => "中国大陆", "" => "出口未确认", _ => code
    };

    // An explicit region in the subscription can disagree with a measurement. It is never
    // a source of a measured country, nor a reason to label a node as unreachable.
    private static string? RegionClaim(string name)
    {
        string? result = null;
        foreach (string code in KnownClaims)
        {
            if (!name.Contains(RegionName(code), StringComparison.Ordinal)) continue;
            if (result != null) return null;
            result = code;
        }
        return result;
    }
    private static readonly string[] KnownClaims = ["JP", "HK", "TW", "US", "SG", "KR", "CN"];

    private readonly Dictionary<string, decimal> distribution = new();
    private readonly List<(string Code, Path Arc, Button Legend, TextBlock Label)> slices = new();
    private decimal measuredBytes;
    private string verified = "";
    private string? highlighted;

    private readonly global::Windows.UI.ViewManagement.AccessibilitySettings contrast = new();
    private Brush SeriesBrush(string code)
    {
        if (contrast.HighContrast) return DialLabel.Foreground;
        var (light, dark) = code switch
        {
            "JP" => (0x8457F0, 0x9B6BFF), "HK" => (0xD9701A, 0xFF8A2A), "TW" => (0x1A9A9F, 0x2EC4C9),
            "US" => (0x3E7BFA, 0x5A8CFF), "SG" => (0x2E9E68, 0x5BD69A), "KR" => (0xD2367A, 0xE64A8C),
            "CN" => (0xA88540, 0xC9A86A), _ => (0x6E7A88, 0x7D8A99)
        };
        int color = Surface.ActualTheme == ElementTheme.Dark ? dark : light;
        return new SolidColorBrush(global::Windows.UI.Color.FromArgb(255, (byte)(color >> 16), (byte)(color >> 8), (byte)color));
    }

    private void ColorDial()
    {
        foreach (var (code, arc, legend, _) in slices)
        {
            arc.Stroke = SeriesBrush(code);
            ((Border)((StackPanel)legend.Content).Children[0]).Background = arc.Stroke;
        }
    }

    private void HighlightRegion(string? code)
    {
        highlighted = code;
        foreach (var slice in slices) slice.Arc.Opacity = code == null || slice.Code == code ? 1 : 0.25;
        if (code != null && distribution.TryGetValue(code, out decimal value))
        {
            DialLabel.Text = RegionName(code);
            DialValue.Text = HumanBytes(value);
            DialValue.FontSize = 16;
            DialUnit.Text = "";
            DialSub.Text = $"占 {value / measuredBytes:P1}";
            return;
        }
        DialLabel.Text = "实测出口";
        DialValue.Text = slices.Count == 0 ? Unsampled : slices.Count(x => x.Code != "").ToString();
        DialValue.FontSize = slices.Count == 0 ? 22 : 30;
        DialUnit.Text = slices.Count == 0 ? "" : "个地区";
        DialSub.Text = verified;
    }

    private void AddSlice(string code)
    {
        var arc = new Path { StrokeThickness = 15, Stroke = SeriesBrush(code) };
        var label = new TextBlock { FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        row.Children.Add(new Border { Width = 9, Height = 9, Background = arc.Stroke });
        row.Children.Add(label);
        var legend = new Button { Content = row, Style = ConsoleStyle("HubLink"), Padding = new Thickness(3), HorizontalAlignment = HorizontalAlignment.Center };
        arc.PointerEntered += (_, _) => HighlightRegion(code);
        arc.PointerExited += (_, _) => HighlightRegion(null);
        legend.PointerEntered += (_, _) => HighlightRegion(code);
        legend.PointerExited += (_, _) => HighlightRegion(null);
        legend.GotFocus += (_, _) => HighlightRegion(code);
        legend.LostFocus += (_, _) => HighlightRegion(null);
        legend.Click += (_, _) => SelectPage("trace");
        int index = slices.Count;
        if (index % 2 == 0) ExitLegend.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetRow(legend, index / 2);
        Grid.SetColumn(legend, index % 2);
        slices.Add((code, arc, legend, label));
        DialArcs.Children.Add(arc);
        ExitLegend.Children.Add(legend);
    }

    private void PaintDial()
    {
        // v2/v3 report bytes per *active* connection, not an all-day node ledger. Count
        // each connection once using its actual leaf. Never attribute closed bytes by today's selection.
        distribution.Clear();
        measuredBytes = 0;
        if (sample?["connections"] is JsonArray connections)
        {
            foreach (var connection in connections)
            {
                if ((ulong?)connection?["upload"] is not ulong up || (ulong?)connection?["download"] is not ulong down) continue;
                decimal amount = (decimal)up + down;
                if (amount == 0) continue;
                string? leaf = (string?)connection?["chains"]?.AsArray().FirstOrDefault();
                var node = leaf == null ? null : sample?["nodes"]?[leaf];
                string region = ExitState(node) is Verification.Verified or Verification.Stale ? RegionOf(node) : "";
                distribution[region] = distribution.GetValueOrDefault(region) + amount;
                measuredBytes += amount;
            }
        }
        if (distribution.Count == 1 && distribution.ContainsKey("")) distribution.Clear();
        if (slices.Count != distribution.Count || slices.Any(s => !distribution.ContainsKey(s.Code)))
        {
            highlighted = null;
            slices.Clear(); DialArcs.Children.Clear(); ExitLegend.Children.Clear(); ExitLegend.RowDefinitions.Clear();
            foreach (var item in distribution.OrderByDescending(p => p.Value)) AddSlice(item.Key);
        }
        ExitBasis.Text = slices.Count == 0 ? "活动连接 │ 尚无可按实测出口归属的流量" :
            $"活动连接 │ 分母 {HumanBytes(measuredBytes)} │ 上传与下载按字节计，含已过期观测";
        decimal start = 0;
        foreach (var (code, arc, legend, label) in slices)
        {
            decimal share = distribution[code] / measuredBytes;
            double extent = (double)share * 360;
            double gap = Math.Min(2.2, extent / 2);
            double a = (double)start * 360 + gap / 2;
            var segment = new PathFigure { StartPoint = DialPoint(76, a) };
            segment.Segments.Add(new ArcSegment { Point = DialPoint(76, a + extent - gap), Size = new Size(76, 76),
                IsLargeArc = extent - gap > 180, SweepDirection = SweepDirection.Clockwise });
            var shape = new PathGeometry();
            shape.Figures.Add(segment);
            arc.Data = shape;
            label.Text = $"{RegionName(code)}  {share:P1}";
            AutomationProperties.SetName(legend, $"{label.Text}，{HumanBytes(distribution[code])}，查看出口核验");
            start += share;
        }
        HighlightRegion(highlighted);
    }

    private void PaintHub()
    {
        UpdateDestinations();
        var nodes = sample?["nodes"] as JsonObject;
        int ok = 0, stale = 0, failed = 0, comparable = 0, mismatch = 0, healthy = 0, tested = 0, unhealthy = 0;
        var observed = new List<string>();
        if (nodes != null)
        {
            foreach (var (name, node) in nodes)
            {
                if (node?["probe_rtt_ms"] != null || (node?["last_sample_unix_ms"] != null && (bool?)node?["healthy"] == false))
                {
                    tested++;
                    if ((bool?)node?["healthy"] == false) unhealthy++;
                    else if (node?["probe_rtt_ms"] != null) healthy++;
                }
                var state = ExitState(node);
                if (state == Verification.None) continue;
                if (state == Verification.Verified) ok++;
                else if (state == Verification.Stale) stale++;
                else failed++;
                string region = RegionOf(node);
                bool differs = false;
                if (state == Verification.Verified && region.Length != 0 && RegionClaim(name) is string claimed)
                {
                    comparable++;
                    if (claimed != region) { mismatch++; differs = true; }
                }
                if (observed.Count < 8 || differs)
                    observed.Add($"{Alias(name, "Node")} │ {ExitLabel(state)}{(differs ? " / 出口不符" : "")}\n{RegionName(region)} │ {EndpointObservation(node)}");
            }
        }
        verified = nodes is { Count: > 0 } ? $"已核验 {ok} / {nodes.Count}" : "";
        ExitCounts.Text = nodes is { Count: > 0 } ? $"已核验 {ok} │ 已过期 {stale} │ 核验失败 {failed} │ 未核验 {nodes.Count - ok - stale - failed}" : "出口核验未采样";
        ExitList.Text = observed.Count > 0 ? string.Join("\n", observed) : "有出口观测后，这里会显示地区、IP 与 ASN。";
        SetWing("policies", sample?["group_order"]?.AsArray().Count.ToString("N0") ?? Unsampled);
        SetWing("requests", HeroConnections.Text);
        SetWing("rules", HeroRules.Text);
        // The host exposes DNS listener state and pool usage, not the DNS query counter.
        SetWing("dns", Unsampled);
        SetWing("nodes", tested > 0 ? $"{healthy}/{nodes!.Count}" : Unsampled);
        SetWing("trace", comparable > 0 ? mismatch.ToString("N0") : Unsampled);
        var traffic = sample?["traffic"];
        TotalBytes.Text = (ulong?)traffic?["bytes_uploaded"] is ulong up && (ulong?)traffic?["bytes_downloaded"] is ulong down
            ? HumanBytes((decimal)up + down) : Unsampled;
        var active = sample?["connections"] as JsonArray;
        bool complete = active != null && (ulong?)sample?["counts"]?["active_connections"] == (ulong)active.Count;
        TcpCount.Text = complete ? active!.Count(c => string.Equals((string?)c?["network"], "tcp", StringComparison.OrdinalIgnoreCase)).ToString("N0") : Unsampled;
        UdpCount.Text = complete ? active!.Count(c => string.Equals((string?)c?["network"], "udp", StringComparison.OrdinalIgnoreCase)).ToString("N0") : Unsampled;
        LiveRows.Text = active is { Count: > 0 } ? string.Join("\n", active.OfType<JsonObject>()
            .OrderByDescending(c => (ulong?)c["started_unix_ms"]).Take(8)
            .Select(c => $"#{Number(c["id"])}　{c["network"]} │ 规则 #{Number(c["rule_index"])} │ ↓ {Number(c["download"])} B"))
            : "有活动连接时，这里会按时间显示最近八条记录。";
        PaintDial();
        PaintBreakdown();
        int warnings = (unhealthy > 0 ? 1 : 0) + (failed > 0 ? 1 : 0);
        SetWing("diag", sample == null ? Unsampled : warnings.ToString());
        HealthReadings.Text = $"01　内核 │ {(runtime.Running ? "运行中" : "未连接")}\n02　节点 │ {(tested > 0 ? $"{tested} 个有样本，{unhealthy} 个异常" : "未测试")}\n03　出口 │ {ExitCounts.Text}\n04　规则 │ {HeroRules.Text}";
        EventTimeline.Text = sample?["events"] is JsonArray { Count: > 0 } events ? string.Join("\n", events.OfType<JsonObject>().Reverse().Take(12)
            .Select(item => $"{DateTimeOffset.FromUnixTimeMilliseconds((long)item["unix_ms"]!).ToLocalTime():HH:mm:ss} │ {EventName((string?)item["kind"])}")) : "还没有本次连接的事件。";
        if (sample == null)
        {
            TracePath.Text = "未探测";
            SessionSearch.Text = "";
            if (sessionRule != null) ClearRuleDrill(ClearRule, null!);
        }
        if (sample == null || currentPage is "rules" or "advanced") PaintRules();
    }

    private void PaintBreakdown()
    {
        var policies = new Dictionary<string, decimal>();
        var leaves = new Dictionary<string, decimal>();
        decimal total = 0;
        if (sample?["connections"] is JsonArray connections)
        {
            foreach (var connection in connections)
            {
                if ((ulong?)connection?["upload"] is not ulong up || (ulong?)connection?["download"] is not ulong down) continue;
                decimal bytes = (decimal)up + down;
                if (bytes == 0) continue;
                var chain = connection?["chains"] as JsonArray;
                string leaf = (string?)chain?.FirstOrDefault() ?? "";
                string policy = (string?)chain?.LastOrDefault() ?? "";
                policies[policy] = policies.GetValueOrDefault(policy) + bytes;
                leaves[leaf] = leaves.GetValueOrDefault(leaf) + bytes;
                total += bytes;
            }
        }
        void Ledger(Dictionary<string, decimal> source, TextBlock top, TextBlock all, string role)
        {
            if (total == 0) { top.Text = all.Text = Unsampled; return; }
            var records = source.OrderByDescending(entry => entry.Value).Select(entry =>
                $"{Alias(entry.Key, role)}　{HumanBytes(entry.Value)}　{entry.Value / total:P1}");
            top.Text = string.Join("\n", records.Take(5));
            if (currentPage == "traffic") all.Text = string.Join("\n", records) + $"\n合计　{HumanBytes(total)}";
        }
        Ledger(policies, PolicyLeaders, PolicyBytes, "Group");
        Ledger(leaves, NodeLeaders, NodeBytes, "Node");
    }
    private static string EventName(string? kind) => kind switch
    {
        "mode_changed" => "模式切换", "group_selected" => "策略切换", "profile_reloaded" => "重载配置",
        "rules_updated" => "规则更新", "node_failure" => "节点错误", "probe_completed" => "探测完成",
        "dns_error" => "DNS 错误", "memory_warning" => "内存提醒", _ => "内核运行事件"
    };

    private (ulong Index, int Count)[] ruleBuckets = [];
    private void PaintRules()
    {
        var next = sample?["connections"]?.AsArray().Where(c => c?["rule_index"] != null)
            .GroupBy(c => (ulong)c!["rule_index"]!).OrderBy(g => g.Key).Select(g => (g.Key, g.Count())).ToArray() ?? [];
        if (ruleBuckets.SequenceEqual(next)) return;
        ruleBuckets = next;
        RuleHits.Children.Clear();
        foreach (var (rule, count) in ruleBuckets)
        {
            var entry = new Button { Content = $"No.{rule} │ {count} 个活动连接　　 查看请求", Style = ConsoleStyle("HubLink") };
            entry.Click += (_, _) =>
            {
                SessionSearch.Text = "";
                sessionRule = rule;
                ClearRule.Content = $"清除规则 #{rule} ×";
                ClearRule.Visibility = Visibility.Visible;
                SessionTab.IsChecked = true;
                SelectPage("requests");
            };
            RuleHits.Children.Add(RecordRow(entry));
        }
    }
}
