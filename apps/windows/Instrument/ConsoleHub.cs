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
    // Keep status words in regular TangMeiRen instead of synthesizing bold Chinese in a numeric readout.
    internal static bool SetReadout(TextBlock value, string text)
    {
        if (value.Text == text) return false;
        bool numeric = text.Length > 0 && char.IsAsciiDigit(text[0]);
        value.Text = text;
        value.FontFamily = (FontFamily)Application.Current.Resources[numeric ? "HubFont" : "ContentControlThemeFontFamily"];
        value.FontWeight = numeric ? Microsoft.UI.Text.FontWeights.ExtraBold : Microsoft.UI.Text.FontWeights.Normal;
        return true;
    }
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
    }

    // Unpackaged WinUI windows have no CoreWindow for HighContrastChanged.
    // Windows broadcasts accessibility and system color changes through WM_SETTINGCHANGE.
    private void ContrastChanged(object sender, Microsoft.Win32.UserPreferenceChangedEventArgs args)
    {
        if (args.Category is Microsoft.Win32.UserPreferenceCategory.Accessibility or
            Microsoft.Win32.UserPreferenceCategory.Color or Microsoft.Win32.UserPreferenceCategory.VisualStyle)
            DispatcherQueue.TryEnqueue(RefreshPalette);
    }

    // Dynamic controls need the window's theme, not the application's system default.
    private ResourceDictionary Palette => (ResourceDictionary)Application.Current.Resources.ThemeDictionaries[
        HighContrast ? "HighContrast" : Surface.ActualTheme == ElementTheme.Dark ? "Default" : "Light"];

    private Brush DestinationInk(string id) => (Brush)Palette[id switch
    {
        "policies" => "PoliciesInk",
        "overview" or "requests" or "traffic" => "RequestsInk",
        "rules" or "advanced" or "modules" or "rewrite" => "RulesInk",
        "network" or "dns" or "mitm" => "DnsInk",
        "nodes" or "speed" => "NodesInk",
        "profiles" or "subscriptions" => "SubscriptionsInk",
        "trace" or "capture" => "TraceInk",
        "diag" or "settings" or "test" => "DiagnosticsInk",
        _ => throw new ArgumentOutOfRangeException(nameof(id))
    }];

    private void PaintDestination(RadioButton item) => item.Foreground = item.IsChecked == true
        ? (Brush)Palette["OnAccentBrush"] : DestinationInk((string)item.Tag);

    private void RefreshPalette()
    {
        seriesBrushes.Clear();
        foreach (var item in destinations.Values) PaintDestination(item);
        PaintDestination(ListViewTab);
        PaintDestination(GridViewTab);
        PaintDestination(MapViewTab);
        Heading.Foreground = PageLabel.Foreground = DestinationInk(currentPage);
        RateHeading.Foreground = DestinationInk(currentPage == "traffic" ? "traffic" : "policies");
        ColorSeries(); ColorDial(); PaintDaily(themeChanged: true); PaintDnsToday(); PaintNodes(); PaintGroupRows(); PaintLiveRows(); PaintSessions();
        if (currentPage is "rules" or "advanced") PaintRules();
        if (tray.AppWindow.IsVisible) PaintTray();
    }

    private enum Verification { None, Verified, Stale, Failed }
    private readonly record struct ExitEvidence(Verification State, string? Claim, string? Region)
    {
        public string? Measured => State == Verification.Verified ? Region : null;
        public bool? Mismatch => Claim != null && Measured is string actual ? actual != Claim : null;
        public string Slot(bool map) => (map ? Measured : Claim) ?? "slate";
        public string ClaimLabel => Claim == null ? "标称地区不明" : $"标称{RegionName(Claim)}";
        public string Label => State != Verification.Verified ? ExitLabel(State) :
            Measured is string code ? $"实测{RegionName(code)} / 已核验" : "已核验 / 地区未确认";
    }

    private ExitEvidence ExitFor(string name, JsonNode? node) => ReadExit(name, node, (long?)sample?["sampled_unix_ms"]);

    private static ExitEvidence ReadExit(string name, JsonNode? node, long? sampledAt)
    {
        string? claim = RegionClaim(name);
        var obs = node?["exit_observation"];
        long? observed = (long?)obs?["observed_unix_ms"];
        if (!(observed <= sampledAt) || !IPAddress.TryParse((string?)obs?["exit_ip"], out _)) observed = null;
        if ((long?)node?["exit_failed_unix_ms"] is long failed && failed <= sampledAt && (observed == null || failed >= observed))
            return new(Verification.Failed, claim, null);
        if (observed == null) return new(Verification.None, claim, null);
        var state = sampledAt - observed >= 86_400_000 ? Verification.Stale : Verification.Verified;
        string code = CountryCode(((string?)obs?["country_code"])?.Trim());
        return new(state, claim, code is "" or "XX" or "ZZ" ? null : code);
    }

    private static string ExitLabel(Verification status) => status switch
    {
        Verification.Verified => "已核验", Verification.Stale => "已过期", Verification.Failed => "核验失败", _ => "未核验"
    };

    private static string RegionOf(JsonNode? node) => CountryCode((string?)node?["exit_observation"]?["country_code"]);

    private static string RegionName(string code) => code switch
    {
        "JP" => "日本", "HK" => "香港", "TW" => "台湾", "US" => "美国", "SG" => "新加坡", "KR" => "韩国",
        "GB" => "英国", "DE" => "德国", "CN" => "中国大陆", "" => "出口未确认", _ => code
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
    private static readonly string[] KnownClaims = ["JP", "HK", "TW", "US", "SG", "KR", "CN", "GB", "DE"];

    private Dictionary<string, decimal> distribution = new();
    private readonly List<(string Code, Path Arc, Button Legend, TextBlock Label)> slices = new();
    private decimal measuredBytes;
    private string verified = "";
    private string? highlighted;

    private static bool HighContrast => System.Windows.Forms.SystemInformation.HighContrast;
    private readonly Dictionary<int, Brush> seriesBrushes = new();
    private Brush SeriesBrush(string code)
    {
        if (HighContrast) return (Brush)Palette["InkBrush"];
        var (light, dark) = code switch
        {
            "JP" or "violet" => (0x8457F0, 0x9B6BFF), "HK" or "orange" => (0xD9701A, 0xFF8A2A),
            "TW" or "teal" => (0x1A9A9F, 0x2EC4C9), "US" or "steel" => (0x3E7BFA, 0x5A8CFF),
            "SG" or "mint" => (0x2E9E68, 0x5BD69A), "KR" or "magenta" => (0xD2367A, 0xE64A8C),
            "CN" or "sand" => (0xA88540, 0xC9A86A), _ => (0x6E7A88, 0x7D8A99)
        };
        int color = Surface.ActualTheme == ElementTheme.Dark ? dark : light;
        if (!seriesBrushes.TryGetValue(color, out var brush))
            seriesBrushes[color] = brush = new SolidColorBrush(global::Windows.UI.Color.FromArgb(255, (byte)(color >> 16), (byte)(color >> 8), (byte)color));
        return brush;
    }

    private void ColorSeries()
    {
        Upload.Stroke = SeriesBrush("steel");
        DownloadArea.Fill = Download.Stroke = SeriesBrush("teal");
        foreach (var (id, pair) in wingValues) pair.Button.Foreground = DestinationInk(id);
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
            SetReadout(DialValue, HumanBytes(value));
            DialValue.FontSize = 16;
            DialUnit.Text = "";
            DialSub.Text = $"占 {value / measuredBytes:P1}";
            return;
        }
        DialLabel.Text = "实测出口";
        int confirmedRegions = slices.Count(x => x.Code != "");
        SetReadout(DialValue, confirmedRegions > 0 ? confirmedRegions.ToString() :
            daily == null ? Unsampled : measuredBytes == 0 ? "今日暂无流量" : "出口未确认");
        DialValue.FontSize = confirmedRegions > 0 ? 30 : 11;
        DialUnit.Text = confirmedRegions > 0 ? "个地区" : "";
        DialSub.Text = verified;
    }

    private void AddSlice(string code)
    {
        var arc = new Path { StrokeThickness = 15, Stroke = SeriesBrush(code) };
        if (code.Length == 0) arc.StrokeDashArray = new DoubleCollection { 0.2, 0.067 };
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
        measuredBytes = daily?.Total.Bytes ?? 0;
        DialEmpty.Visibility = Show(measuredBytes == 0);
        DialTrackRing.Visibility = Show(measuredBytes > 0);
        distribution = measuredBytes > 0 ? daily!.Exits : [];
        if (slices.Count != distribution.Count || slices.Any(s => !distribution.ContainsKey(s.Code)))
        {
            highlighted = null;
            slices.Clear(); DialArcs.Children.Clear(); ExitLegend.Children.Clear(); ExitLegend.RowDefinitions.Clear();
            foreach (var item in distribution.OrderByDescending(p => p.Value)) AddSlice(item.Key);
        }
        ExitBasis.Text = daily == null ? "今日实测出口流量未采样" :
            $"{daily.Window} │ 分母 {HumanBytes(measuredBytes)} │ 上传加下载，斜纹为出口未确认";
        decimal start = 0;
        foreach (var (code, arc, legend, label) in slices)
        {
            decimal share = distribution[code] / measuredBytes;
            arc.Data = Segment(start, share);
            label.Text = $"{RegionName(code)}  {share:P1}";
            AutomationProperties.SetName(legend, $"{label.Text}，{HumanBytes(distribution[code])}，查看出口核验");
            start += share;
        }
        HighlightRegion(highlighted);
    }

    private struct NodeAvailability
    {
        private int total, available;
        public int Unavailable { get; private set; }
        public readonly int Observed => available + Unavailable;
        public readonly string Reading => Observed == 0 ? Unsampled : $"{available}/{total}";
        public readonly string Summary => Observed == 0 ? $"共 {total} 个节点 │ 可用性未采样" :
            $"实测可用 {available} / 全部 {total} │ 不可用 {Unavailable} │ 未采样 {total - Observed}";

        public void Add(JsonNode? node)
        {
            total++;
            switch (MeasuredHealth(node))
            {
                case true: available++; break;
                case false: Unavailable++; break;
            }
        }
    }

    private struct ExitTotals
    {
        public int Verified, Stale, Failed, Located, Comparable;
        private int differences;
        public readonly int? Mismatches => Comparable == 0 ? null : differences;
        public readonly string Reading => Mismatches?.ToString("N0") ?? Unsampled;

        public void Add(ExitEvidence exit)
        {
            switch (exit.State)
            {
                case Verification.Verified: Verified++; break;
                case Verification.Failed: Failed++; return;
                case Verification.Stale: Stale++; return;
                default: return;
            }
            if (exit.Measured == null) return;
            Located++;
            if (exit.Mismatch is not bool differs) return;
            Comparable++;
            if (differs) differences++;
        }
    }

    private int? observedWarnings;

    private void PaintHub()
    {
        UpdateDestinations();
        var nodes = sample?["nodes"] as JsonObject;
        var exits = new ExitTotals();
        var availability = new NodeAvailability();
        var observed = new List<string>();
        int timeouts = 0, silent = 0;
        var lines = new Dictionary<string, int>();
        if (nodes != null)
        {
            foreach (var (name, node) in nodes)
            {
                availability.Add(node);
                if (TimedOut(node)) timeouts++;
                if (node?["path"] is JsonObject path)
                {
                    string line = LineLabel(path);
                    lines[line] = lines.GetValueOrDefault(line) + 1;
                    if (path["silent_tail_from"] != null) silent++;
                }
                var exit = ExitFor(name, node);
                exits.Add(exit);
                if (exit.State != Verification.None && (observed.Count < 8 || exit.Mismatch == true))
                    observed.Add($"{Alias(name, "Node")} │ {ExitDetail(exit, node!)}");
            }
        }
        verified = nodes is { Count: > 0 } ? $"已核验 {exits.Verified} / {nodes.Count}" : "";
        ExitCounts.Text = nodes is { Count: > 0 }
            ? $"已核验 {exits.Verified} │ 已过期 {exits.Stale} │ 核验失败 {exits.Failed} │ 未核验 {nodes.Count - exits.Verified - exits.Stale - exits.Failed}\n" +
              $"地区可比 {exits.Comparable} │ 出口不符 {exits.Reading}"
            : "出口核验未采样";
        ExitList.Text = observed.Count > 0 ? string.Join("\n", observed) : "有出口观测后，这里会显示地区、IP 与 ASN。";
        SetWing("policies", sample?["group_order"]?.AsArray().Count.ToString("N0") ?? Unsampled);
        SetWing("requests", HeroConnections.Text);
        SetWing("rules", HeroRules.Text);
        PaintDnsToday();
        LineCounts.Text = lines.Count == 0 ? "线路分布 │ 未探测" : "线路分布 │ " +
            string.Join("　", lines.Select(line => $"{line.Key} {line.Value}")) + $"\n路径末段无响应 {silent} 个，不等同于节点故障。";
        SetNodeFilters(nodes?.Count, timeouts, exits);
        SetWing("nodes", availability.Reading);
        string summary = nodes == null ? Unsampled : availability.Summary;
        if (NodeHealthSummary.Text != summary)
        {
            NodeHealthSummary.Text = summary;
            var button = wingValues["nodes"].Button;
            AutomationProperties.SetHelpText(button, summary);
            ToolTipService.SetToolTip(button, summary);
        }
        NodeHealthSummary.Visibility = Show(nodes is { Count: > 0 });
        SetWing("trace", exits.Reading);
        PaintDaily();
        var active = sample?["connections"] as JsonArray;
        bool complete = active != null && (ulong?)sample?["counts"]?["active_connections"] == (ulong)active.Count;
        SetReadout(TcpCount, complete ? active!.Count(c => string.Equals((string?)c?["network"], "tcp", StringComparison.OrdinalIgnoreCase)).ToString("N0") : Unsampled);
        SetReadout(UdpCount, complete ? active!.Count(c => string.Equals((string?)c?["network"], "udp", StringComparison.OrdinalIgnoreCase)).ToString("N0") : Unsampled);
        PaintLiveRows();
        int warnings = (availability.Unavailable > 0 ? 1 : 0) + (exits.Failed > 0 ? 1 : 0) + (exits.Mismatches > 0 ? 1 : 0);
        observedWarnings = availability.Observed == 0 && exits.Verified + exits.Stale + exits.Failed == 0 ? null : warnings;
        HealthReadings.Text = $"01　内核 │ {(runtime.Running ? "运行中" : "未连接")}\n02　节点 │ {summary}\n03　出口 │ {ExitCounts.Text}\n04　规则 │ {HeroRules.Text}";
        EventTimeline.Text = sample?["events"] is JsonArray { Count: > 0 } events ? string.Join("\n", events.OfType<JsonObject>().Reverse().Take(12)
            .Select(item => $"{DateTimeOffset.FromUnixTimeMilliseconds((long)item["unix_ms"]!).ToLocalTime():HH:mm:ss} │ {EventName((string?)item["kind"])}")) : "还没有本次连接的事件。";
        if (sample == null)
        {
            TracePath.Text = "未探测";
            PaintPath(TraceStrip, null);
            inventoryKey = null;
            rulePage = 0;
            SessionSearch.Text = "";
            SessionDestination.SelectedIndex = 0;
            if (sessionRule != null) ClearRuleDrill(ClearRule, null!);
        }
        if (sample == null || currentPage is "rules" or "advanced") PaintRules();
    }

    private static string EventName(string? kind) => kind switch
    {
        "mode_changed" => "模式切换", "group_selected" => "策略切换", "profile_reloaded" => "重载配置",
        "rules_updated" => "规则更新", "node_failure" => "节点错误", "probe_completed" => "探测完成",
        "dns_error" => "DNS 错误", "memory_warning" => "内存提醒", _ => "内核运行事件"
    };

}
