using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private const int RulePageSize = 32;
    private int rulePage;
    private sealed record RuleReading(ulong Index, ulong Count, string Kind, string Target);

    private void PaintRules()
    {
        bool sampled = sample?["rule_hits"] is JsonObject;
        var hits = new List<RuleReading>();
        if (sample?["rule_hits"] is JsonObject map)
        {
            foreach (var (key, value) in map)
            {
                if (!ulong.TryParse(key, NumberStyles.None, CultureInfo.InvariantCulture, out ulong index) ||
                    (ulong?)value is not ulong count || count == 0) continue;
                string kind = (string?)sample["rule_kinds"]?[key] ?? "";
                string target = (string?)sample["rule_targets"]?[key] ?? "";
                hits.Add(new RuleReading(index, count, kind, target));
            }
        }
        else if (sample?["connections"] is JsonArray active)
        {
            // Old snapshots have no counters. Preserve their live-only drill-down, not an inferred hit count.
            foreach (var group in active.Where(c => c?["rule_index"] != null).GroupBy(c => (ulong)c!["rule_index"]!))
                hits.Add(new RuleReading(group.Key, (ulong)group.Count(), "", ""));
        }
        hits.Sort((a, b) => a.Index.CompareTo(b.Index));
        RuleBasis.Text = sampled ? $"当前规则集命中 {hits.Sum(h => (decimal)h.Count):N0} 次 │ 编号即规则比对顺序，从 1 开始。" :
            hits.Count == 0 ? "规则命中未采样" : "规则命中未采样，仅列出当前活动连接。";
        bool wide = splitContent && currentPage == "rules";
        RuleRankings.Visibility = Show(sampled && hits.Count > 0);
        Grid.SetRow(RulePolicySummary, wide ? 0 : 1);
        Grid.SetColumn(RulePolicySummary, wide ? 1 : 0);
        Grid.SetColumnSpan(RulePolicySummary, wide ? 1 : 2);
        Grid.SetColumnSpan(RuleTop, wide ? 1 : 2);
        var top = sampled ? hits.OrderByDescending(h => h.Count).Take(6).ToArray() : [];
        PaintLeaders(RuleTopBars, top.Select(h => new Share($"No.{h.Index + 1:D2}　{h.Kind}", h.Count, PolicyColor(h.Target))).ToArray(), true);
        var groups = hits.GroupBy(h => h.Target).Select(g => new Share(TargetName(g.Key), g.Sum(h => (decimal)h.Count), PolicyColor(g.Key)))
            .OrderByDescending(g => g.Value).ToArray();
        PaintLeaders(RulePolicyBars, groups, true);
        int pages = (hits.Count + RulePageSize - 1) / RulePageSize;
        rulePage = Math.Clamp(rulePage, 0, Math.Max(0, pages - 1));
        RulePaging.Visibility = Show(pages > 1);
        PreviousRules.IsEnabled = rulePage > 0;
        NextRules.IsEnabled = rulePage + 1 < pages;
        RulePageNumber.Text = pages > 0 ? $"{rulePage + 1} / {pages}" : "";
        int offset = rulePage * RulePageSize;
        int visible = Math.Min(hits.Count - offset, RulePageSize);
        while (RuleHits.Children.Count > visible) RuleHits.Children.RemoveAt(visible);
        for (int i = 0; i < visible; i++)
        {
            if (i == RuleHits.Children.Count)
            {
                var button = new Button { Style = ConsoleStyle("HubLink"), HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Left, Content = new TextBlock { TextWrapping = TextWrapping.Wrap } };
                button.Click += DrillRule;
                RuleHits.Children.Add(RecordRow(button));
            }
            var hit = hits[offset + i];
            var entry = (Button)((Border)RuleHits.Children[i]).Child;
            entry.Tag = hit.Index;
            entry.BorderThickness = new Thickness(4, 0, 0, 0);
            entry.BorderBrush = SeriesBrush(PolicyColor(hit.Target));
            string rule = $"No.{hit.Index + 1:D2}　{hit.Kind}" + (hit.Target.Length > 0 ? $" › {TargetName(hit.Target)}" : "");
            string count = sampled ? $"命中 {hit.Count:N0} 次" : $"{hit.Count:N0} 个活动连接";
            ((TextBlock)entry.Content).Text = $"{rule}\n{count}　　 查看请求";
            AutomationProperties.SetName(entry, $"{rule}，{count}，查看请求");
        }
        LayoutGrid(RuleHits, wide ? 2 : 1);
    }

    private string TargetName(string key) => key == "" ? "策略未确认" : Alias(key, sample?["nodes"]?[key] == null ? "Group" : "Node");

    private void TurnRules(object sender, RoutedEventArgs args)
    {
        rulePage += sender == NextRules ? 1 : -1;
        PaintRules();
        ScrollTo(RuleHits);
    }

    private void DrillRule(object sender, RoutedEventArgs args)
    {
        if (sample == null) return;
        sessionRule = (ulong)((Button)sender).Tag;
        SessionSearch.Text = "";
        SessionDestination.SelectedIndex = 0;
        bool authorized = CaptureReading == true && requestGrant == runtime.SessionId && runtime.Running;
        if (authorized)
        {
            ProtocolFilter.SelectedIndex = StatusFilter.SelectedIndex = 0;
            PaintRequests();
        }
        bool hasSummary = authorized && recentRequests.Any(r => r.RuleIndex == sessionRule);
        if (hasSummary) RequestTab.IsChecked = true;
        else SessionTab.IsChecked = true;
        PaintRuleChip();
        SelectPage("requests");
    }

    private void PaintRuleChip()
    {
        if (sessionRule == null) return;
        string window = RequestTab.IsChecked == true ? "本次授权 / 最近 64 条" : "当前活动连接";
        ClearRule.Content = $"规则 No.{sessionRule + 1:D2} │ {window} ×";
        ClearRule.Visibility = Visibility.Visible;
    }
}
