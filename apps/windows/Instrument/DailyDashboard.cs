using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private readonly record struct Volume(ulong Up, ulong Down)
    {
        public decimal Bytes => (decimal)Up + Down;
        public string Upload => $"↑ 上传 {HumanBytes(Up)}";
        public string Download => $"↓ 下载 {HumanBytes(Down)}";
        public static Volume? Read(JsonNode? row) => (ulong?)row?["uploaded"] is ulong up &&
            (ulong?)row?["downloaded"] is ulong down ? new Volume(up, down) : null;
    }

    private sealed record Share(string Label, decimal Value, string Color, string? Via = null);
    private sealed record DayReport(string Date, Volume Total, string Window, string Notice, int CoveredHours, int? LastHour,
        Dictionary<string, decimal> Exits, Share[] Policies, Share[] Nodes);

    private static (string Label, int Hours, int? Last) DayWindow(string date, long start, long end, TimeZoneInfo zone, int? observed = null)
    {
        var first = TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeMilliseconds(start), zone);
        var last = TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeMilliseconds(end), zone);
        bool valid = DateOnly.TryParseExact(date, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day);
        bool hasFirst = valid && DateOnly.FromDateTime(first.Date) == day;
        bool hasLast = valid && end >= start && DateOnly.FromDateTime(last.Date) == day;
        int hours = observed ?? 0;
        if (observed == null && hasFirst && hasLast)
        {
            hours = (2 << last.Hour) - (1 << first.Hour);
            // A skipped wall-clock hour is not a measured zero. Repeated hours
            // already share one bucket in the runtime's local-day counters.
            if (last.Offset > first.Offset)
            {
                for (int h = first.Hour + 1; h < last.Hour; h++)
                {
                    var hour = first.Date.AddHours(h);
                    if (zone.IsInvalidTime(hour) && zone.IsInvalidTime(hour.AddHours(1).AddTicks(-1))) hours &= ~(1 << h);
                }
            }
        }
        var from = hasFirst ? first.ToString("HH:mm:ss", CultureInfo.InvariantCulture) : Unsampled;
        var until = hasLast ? last.ToString("HH:mm:ss", CultureInfo.InvariantCulture) : Unsampled;
        return ($"{date}　{from}–{until}", hours, hasLast ? last.Hour : null);
    }

    private static string CountryCode(string? code) =>
        code is { Length: 2 } && code.All(char.IsAsciiLetter) ? code.ToUpperInvariant() : "";

    private static readonly string[] PolicyColors = ["teal", "magenta", "orange", "steel", "mint", "violet", "sand"];

    // Use the raw key, never the privacy alias. Each C# char is one UTF-16 code unit.
    private static string PolicyColor(string? key)
    {
        switch (key)
        {
            case "流媒体" or "Streaming": return "teal";
            case "AI 服务" or "AI": return "magenta";
            case "漏网之鱼" or "Final": return "orange";
            case "节点选择" or "代理" or "Proxy" or "PROXY" or "GLOBAL": return "steel";
            case "自动选择" or "Auto": return "violet";
            case "直连" or "DIRECT" or "Direct": return "sand";
            case null or "" or "Apple" or "REJECT" or "REJECT-DROP" or "其他" or "其他策略" or "策略未记录" or "策略未确认":
                return "slate";
        }
        int slot = 0;
        foreach (char unit in key) slot = (31 * slot + unit) % PolicyColors.Length;
        return PolicyColors[slot];
    }

    private static DayReport? SummarizeDay(JsonNode? day, JsonNode? sampled, bool? historyBound, DayReport? unchanged = null)
    {
        if (Volume.Read(day) is not Volume total || day?["routes"] is not JsonArray routes ||
            (string?)day["date"] is not string date || (long?)day["from_unix_ms"] is not long start || (long?)sampled is not long end)
            return null;
        var (window, covered, last) = DayWindow(date, start, end, TimeZoneInfo.Local, (int?)day["observed_hours"]);
        // A failed write can follow a successful restore. Only startup knows whether history was bound.
        string notice = (bool?)day["persisted"] switch
        {
            false when historyBound == false => "今日流量仅计本次连接",
            false => "最新流量未保存",
            _ => ""
        };
        if (notice.Length > 0) window += " │ " + notice;
        if (unchanged != null) return unchanged with { Window = window, Notice = notice, CoveredHours = covered, LastHour = last };
        var policies = new Dictionary<string, decimal>();
        var nodes = new Dictionary<string, decimal>();
        var exits = new Dictionary<string, decimal>();
        var via = new Dictionary<string, HashSet<string>>();
        var countries = new Dictionary<string, string>();
        foreach (var row in routes)
        {
            if (Volume.Read(row) is not Volume value || value.Bytes == 0) continue;
            string policy = (string?)row!["policy"] ?? "";
            string node = (string?)row["node"] ?? "";
            // Attribution is frozen by the core. Neither the current selection nor a name is a measurement.
            string code = CountryCode((string?)row["country_code"]);
            exits[code] = exits.GetValueOrDefault(code) + value.Bytes;
            policies[policy] = policies.GetValueOrDefault(policy) + value.Bytes;
            nodes[node] = nodes.GetValueOrDefault(node) + value.Bytes;
            if (!via.TryGetValue(node, out var sources)) via[node] = sources = [];
            sources.Add(policy);
            countries[node] = countries.TryGetValue(node, out var earlier) && earlier != code ? "" : code;
        }
        static string PolicyName(string key) => key.Length == 0 ? "策略未记录" : Alias(key, "Group");
        return new DayReport(date, total, window, notice, covered, last, exits,
            policies.OrderByDescending(p => p.Value).Select(p => new Share(PolicyName(p.Key), p.Value, PolicyColor(p.Key))).ToArray(),
            nodes.OrderByDescending(n => n.Value).Select(n => new Share(n.Key == "" ? "节点未确认" : Alias(n.Key, "Node"),
                n.Value, n.Key == "DIRECT" ? "sand" : countries[n.Key], string.Join("、", via[n.Key].Select(PolicyName)))).ToArray());
    }

    private DayReport? daily;
    private bool HasHistory => (bool?)sample?["capabilities"]?["traffic_history"] == true;
    private JsonNode? renderedDay;
    private void PaintDaily(bool themeChanged = false)
    {
        var raw = sample?["traffic"]?["daily"];
        // Keep a reference only to this snapshot (the private ring has already been detached).
        // Idle polling still advances the sampling window without rehashing names or rebuilding legends.
        bool same = daily != null && JsonNode.DeepEquals(renderedDay, raw);
        var previous = daily;
        renderedDay = raw;
        daily = SummarizeDay(raw, sample?["sampled_unix_ms"], runtime.TrafficHistoryBound, same ? previous : null);
        if (daily == null || !HasHistory || (daily.Date != previous?.Date && selectedPeriod?.Hour != null))
            selectedPeriod = null;
        SetReadout(TotalBytes, daily == null ? Unsampled : HumanBytes(daily.Total.Bytes));
        DailyDirections.Visibility = TrafficDirections.Visibility = Show(daily != null);
        DayUp.Text = TrafficUp.Text = daily?.Total.Upload ?? "";
        DayDown.Text = TrafficDown.Text = daily?.Total.Download ?? "";
        PaintDial();
        DailyBasis.Text = PolicyBasis.Text = daily == null ? "今日流量未采样" :
            $"{daily.Window} │ 分母 {TotalBytes.Text} │ 按上传与下载字节计，含已结束的连接";
        if (same && daily != null && !themeChanged)
        {
            if (currentPage == "traffic" && (previous?.CoveredHours != daily.CoveredHours || previous?.LastHour != daily.LastHour)) PaintBars();
            return;
        }
        PaintDistribution(PolicyRing, PolicyLeaders, daily?.Policies ?? [], daily?.Total.Bytes ?? 0, true);
        PaintLeaders(NodeLeaders, daily?.Nodes ?? []);
        if (currentPage == "traffic" || daily == null) PaintBreakdown();
    }

    private void PaintBreakdown()
    {
        var raw = sample?["traffic"]?["daily"];
        decimal total = daily?.Total.Bytes ?? 0;
        FlowBar.Visibility = Show(total > 0);
        if (daily != null && total > 0)
        {
            UpShare.Width = new GridLength((double)(daily.Total.Up / total), GridUnitType.Star);
            DownShare.Width = new GridLength((double)(daily.Total.Down / total), GridUnitType.Star);
            UpFill.Background = SeriesBrush("steel");
            DownFill.Background = SeriesBrush("teal");
        }
        string Ledger(Share[] rows) => total == 0 ? daily == null ? Unsampled : "今日暂无流量" :
            string.Join("\n", rows.Select(s => $"{s.Label}　{HumanBytes(s.Value)}　{s.Value / total:P1}" +
                (s.Via == null ? "" : $"\n来自 {s.Via}"))) + $"\n合计　{HumanBytes(total)}";
        PolicyBytes.Text = Ledger(daily?.Policies ?? []);
        NodeBytes.Text = Ledger(daily?.Nodes ?? []);
        PaintMix(PolicyMix, daily?.Policies ?? [], total);
        PaintMix(NodeMix, daily?.Nodes ?? [], total);
        var days = raw?["days"] as JsonArray;
        int count = daily == null ? 0 : days?.Count ?? 0;
        while (DateStrip.Children.Count > count) DateStrip.Children.RemoveAt(count);
        for (int i = 0; i < count; i++)
        {
            if (i == DateStrip.Children.Count)
            {
                var stack = new StackPanel { Spacing = 6 };
                stack.Children.Add(new TextBlock());
                stack.Children.Add(new TextBlock { FontSize = 16, TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Right });
                DateStrip.Children.Add(new Border { Padding = new Thickness(8), BorderThickness = new Thickness(0, 4, 0, 0), Child = stack });
            }
            var card = (Border)DateStrip.Children[i];
            var body = (StackPanel)card.Child;
            var date = (string)days![i]!["date"]!;
            bool today = date == daily!.Date;
            card.BorderBrush = today ? SeriesBrush("teal") : HubFoot.BorderBrush;
            card.Background = today ? Dock.Background : RulePanel.Background;
            var title = (TextBlock)body.Children[0];
            var amount = (TextBlock)body.Children[1];
            title.Foreground = amount.Foreground = today ? QuickState.Foreground : (Brush)Palette["InkBrush"];
            title.FontFamily = (FontFamily)Application.Current.Resources["HubFont"];
            title.Text = date[5..];
            SetReadout(amount, Volume.Read(days[i]) is Volume value ? HumanBytes(value.Bytes) : Unsampled);
            AutomationProperties.SetName(card, $"{date}，{amount.Text}");
        }
        LayoutGrid(DateStrip, Math.Clamp((int)(DateStrip.ActualWidth / 110), 1, 7));
        PeriodTools.Visibility = Show(daily != null && HasHistory);
        PaintBars();
    }

    private void PaintMix(Grid mix, Share[] rows, decimal total)
    {
        int count = total > 0 ? rows.Length : 0;
        mix.Visibility = Show(count > 0);
        while (mix.Children.Count > count)
        {
            mix.Children.RemoveAt(count);
            mix.ColumnDefinitions.RemoveAt(count);
        }
        for (int i = 0; i < count; i++)
        {
            if (mix.Children.Count == i)
            {
                var piece = new Border();
                Grid.SetColumn(piece, i);
                mix.ColumnDefinitions.Add(new ColumnDefinition());
                mix.Children.Add(piece);
            }
            var segment = (Border)mix.Children[i];
            var item = rows[i];
            decimal share = item.Value / total;
            mix.ColumnDefinitions[i].Width = new GridLength((double)share, GridUnitType.Star);
            segment.Background = SeriesBrush(item.Color);
            string hint = $"{item.Label} │ {HumanBytes(item.Value)} │ {share:P1}";
            ToolTipService.SetToolTip(segment, hint);
            AutomationProperties.SetName(segment, hint);
        }
    }

    private static void LayoutGrid(Grid grid, int columns)
    {
        int rows = (grid.Children.Count + columns - 1) / columns;
        while (grid.ColumnDefinitions.Count > columns) grid.ColumnDefinitions.RemoveAt(columns);
        while (grid.ColumnDefinitions.Count < columns) grid.ColumnDefinitions.Add(new ColumnDefinition());
        while (grid.RowDefinitions.Count > rows) grid.RowDefinitions.RemoveAt(rows);
        while (grid.RowDefinitions.Count < rows) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        for (int i = 0; i < grid.Children.Count; i++)
        {
            Grid.SetColumn((FrameworkElement)grid.Children[i], i % columns);
            Grid.SetRow((FrameworkElement)grid.Children[i], i / columns);
        }
    }

    private void ArrangeDailyTotals(object sender, SizeChangedEventArgs e)
    {
        if (e.NewSize.Width == e.PreviousSize.Width) return;
        bool narrow = e.NewSize.Width < 580;
        if (narrow != compactPlot)
        {
            compactPlot = narrow;
            PeriodBars.ColumnSpacing = narrow ? 2 : 4;
            PaintBars();
        }
        DirectionTrack.Width = narrow ? new GridLength(0) : GridLength.Auto;
        Grid.SetRow(TrafficDirections, narrow ? 1 : 0);
        Grid.SetColumn(TrafficDirections, narrow ? 0 : 2);
        Grid.SetColumnSpan(TrafficDirections, narrow ? 3 : 1);
    }

    private void ResizeDates(object sender, SizeChangedEventArgs e)
    {
        if (e.NewSize.Width != e.PreviousSize.Width) LayoutGrid((Grid)sender, Math.Clamp((int)(e.NewSize.Width / 110), 1, 7));
    }
    private bool compactPlot;
    // Restoring the ledger may prepend records or evict the first day. A
    // selection belongs to the measured date, not the button at its old index.
    private (string Date, int? Hour)? selectedPeriod;
    private void ChangePeriod(object sender, RoutedEventArgs e)
    {
        selectedPeriod = null;
        PaintBars();
    }

    private void PaintBars()
    {
        bool week = WeekRange.IsChecked == true;
        var rows = daily == null || !HasHistory ? null : sample?["traffic"]?["daily"]?[week ? "days" : "hourly"] as JsonArray;
        if (rows == null || (week ? rows.Count == 0 : rows.Count != 24))
        {
            selectedPeriod = null;
            PeriodBars.Children.Clear(); PeriodBars.ColumnDefinitions.Clear();
            PeriodSummary.Text = daily == null || !HasHistory ? "" : week ? "每日流量未采样" : "每小时流量未采样";
            PeriodAmount.Text = PeriodUp.Text = PeriodDown.Text = "";
            return;
        }
        if (PeriodBars.Children.Count != rows.Count)
        {
            PeriodBars.Children.Clear(); PeriodBars.ColumnDefinitions.Clear();
            for (int i = 0; i < rows.Count; i++)
            {
                var stack = new StackPanel { Spacing = 4 };
                var bar = new Grid();
                bar.Children.Add(new Border { VerticalAlignment = VerticalAlignment.Bottom }); // Download or measured zero
                bar.Children.Add(new Border { VerticalAlignment = VerticalAlignment.Bottom }); // Upload
                bar.Children.Add(new Rectangle { StrokeThickness = 1, StrokeDashArray = new DoubleCollection { 3, 4 } });
                bar.Children.Add(new Rectangle { StrokeThickness = 2 });
                bar.Children.Add(new Border { Height = 1, VerticalAlignment = VerticalAlignment.Bottom }); // Future
                stack.Children.Add(bar);
                stack.Children.Add(new Border { Child = new TextBlock { FontSize = 11, TextAlignment = TextAlignment.Center,
                    FontFamily = (FontFamily)Application.Current.Resources["HubFont"] } });
                var button = new Button { Style = ConsoleStyle("HubLink"), Content = stack, Padding = new Thickness(0), MinWidth = 0,
                    HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch };
                button.Click += (_, _) =>
                {
                    if (button.Tag is string date) selectedPeriod = (date, null);
                    else selectedPeriod = (daily!.Date, Grid.GetColumn(button));
                    PaintBars();
                };
                PeriodBars.Children.Add(button);
            }
            // Empty columns reserve width only. They have no date, value or focus target.
            LayoutGrid(PeriodBars, week ? 7 : 24);
        }
        decimal sum = 0, max = 0;
        var ink = (Brush)Palette["InkBrush"];
        int peak = -1, observed = 0, selected = -1, latest = -1;
        bool Covered(int hour) => week || (daily!.CoveredHours & (1 << hour)) != 0;
        for (int i = 0; i < rows.Count; i++)
        {
            if (Volume.Read(rows[i]) is not Volume value || (value.Bytes == 0 && !Covered(i))) continue;
            observed++;
            sum += value.Bytes;
            if (week || daily!.LastHour == i) latest = i;
            if (selectedPeriod is { } pick && (week ? pick.Date == (string?)rows[i]!["date"] : pick.Hour == i)) selected = i;
            if (value.Bytes > max) { max = value.Bytes; peak = i; }
        }
        PeriodSummary.Text = week ? $"每天 │ 已记录 {observed} 天 │ 合计 {(observed == 0 ? Unsampled : HumanBytes(sum))}" :
            $"每小时 │ {(observed == 0 ? Unsampled : max == 0 ? "尚无流量" : $"最高 {peak:00} 时 {HumanBytes(max)}")} │ 虚线框为未采样，短横线为未到，实心底线为实测零。";
        if (selected < 0)
        {
            selectedPeriod = null;
            selected = latest >= 0 ? latest : peak;
        }
        if (selected < 0)
        {
            PeriodAmount.Text = Unsampled;
            PeriodUp.Text = PeriodDown.Text = "";
        }
        var upload = SeriesBrush("steel");
        var download = SeriesBrush("teal");
        // Leave the tick labels and the full directional readout above the
        // two-row command bar, without shrinking the type or removing hours.
        int plotHeight = compactPlot ? 54 : 118;
        for (int i = 0; i < rows.Count; i++)
        {
            var button = (Button)PeriodBars.Children[i];
            var stack = (StackPanel)button.Content;
            var grid = (Grid)stack.Children[0];
            grid.Height = plotHeight;
            var down = (Border)grid.Children[0];
            var up = (Border)grid.Children[1];
            var outline = (Rectangle)grid.Children[2];
            var marker = (Rectangle)grid.Children[3];
            var upcoming = (Border)grid.Children[4];
            var value = Volume.Read(rows[i]);
            string time = week ? (string)rows[i]!["date"]! : $"{i:00} 时";
            bool current = week ? time == daily!.Date : daily!.LastHour == i;
            button.Tag = week ? time : null;
            // A clock adjustment can put a measured bucket outside the current local range.
            bool blank = !value.HasValue || (value.Value.Bytes == 0 && !Covered(i));
            bool future = blank && !week && daily!.LastHour is int last && i > last;
            bool zero = !blank && value!.Value.Bytes == 0;
            // Keep the selection outline off the data. Give a nonempty direction
            // a one-pixel minimum without changing the total height of the stack.
            var volume = value.GetValueOrDefault();
            bool both = volume.Up > 0 && volume.Down > 0;
            double height = blank ? 0 : zero ? 3 : Math.Max(2, (double)((plotHeight - 4) * volume.Bytes / max));
            // XAML stores Height at float precision. Subtracting its rounded
            // readback can give an upload-only bar a negative download height.
            double upHeight = volume.Up == 0 ? 0 : !both ? height : Math.Clamp(height * (double)(volume.Up / volume.Bytes), 1, height - 1);
            double downHeight = height - upHeight;
            up.Height = upHeight;
            down.Height = downHeight;
            up.Margin = new Thickness(0, 0, 0, downHeight + 2);
            down.Margin = new Thickness(0, 0, 0, 2);
            up.Background = upload;
            down.Background = zero ? ink : download;
            grid.Background = blank ? null : (Brush)Palette["ChipBrush"];
            outline.Stroke = upcoming.Background = (Brush)Palette["MutedBrush"];
            outline.Visibility = Show(blank && !future);
            upcoming.Visibility = Show(future);
            marker.Stroke = ink;
            marker.Visibility = Show(selected == i);
            button.IsEnabled = !blank;
            AutomationProperties.SetItemStatus(button, selected == i ? "当前查看" : "");
            var axis = (Border)stack.Children[1];
            var label = (TextBlock)axis.Child;
            axis.Background = current ? (Brush)Palette["AccentBrush"] : null;
            label.Foreground = current ? (Brush)Palette["OnAccentBrush"] : ink;
            label.Text = week ? time[5..] : current || i % 3 == 0 ? $"{i:00}" : "";
            string amount = $"{time} │ " + (future ? "未到" : blank ? Unsampled : HumanBytes(volume.Bytes));
            string uploadText = blank ? "" : " │ " + volume.Upload;
            string downloadText = blank ? "" : "　" + volume.Download;
            string detail = amount + uploadText + downloadText + (current ? " │ 快照所在时段" : "");
            ToolTipService.SetToolTip(button, detail);
            AutomationProperties.SetName(button, detail);
            if (selected == i)
            {
                PeriodAmount.Text = amount;
                PeriodUp.Text = uploadText;
                PeriodDown.Text = downloadText;
            }
        }
    }
}
