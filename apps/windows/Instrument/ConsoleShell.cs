using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    // The six original indices are also used by tray commands and keyboard smoke flows.
    private static readonly string[] LegacyPages = ["overview", "policies", "requests", "profiles", "advanced", "settings"];
    private static readonly string[] PageGroups = ["连接与观测", "路由", "配置与订阅", "网络增强", "工具", "偏好"];
    private readonly List<TextBlock> navGroups = new();
    private static readonly (string Id, string Title, string English, int Group)[] Pages =
    [
        ("overview", "总览", "OVERVIEW", 0), ("requests", "请求", "REQUESTS", 0), ("traffic", "流量", "TRAFFIC", 0),
        ("policies", "策略", "POLICIES", 1), ("rules", "规则", "RULES", 1), ("nodes", "节点", "NODES", 1),
        ("profiles", "配置文件", "PROFILES", 2), ("subscriptions", "订阅", "SUBSCRIPTIONS", 2),
        ("network", "网络增强", "NETWORK ENHANCEMENTS", 3),
        ("dns", "DNS", "DNS", 3), ("modules", "模块", "MODULES", 3), ("rewrite", "改写", "REWRITE", 3),
        ("mitm", "MITM", "MITM", 3), ("advanced", "高级功能", "ADVANCED", 3),
        ("test", "测试", "TEST", 4), ("capture", "抓包", "CAPTURE", 4), ("diag", "诊断", "DIAGNOSTICS", 4),
        ("trace", "追踪", "TRACE", 4), ("speed", "测速", "SPEED TEST", 4), ("settings", "设置", "SETTINGS", 5)
    ];
    private readonly Dictionary<string, RadioButton> destinations = new();
    private readonly Dictionary<string, (TextBlock Value, Button Button)> wingValues = new();
    private string currentPage = "overview";
    private bool? verticalRail;
    private ulong? sessionRule;

    private static Visibility Show(bool visible) => visible ? Visibility.Visible : Visibility.Collapsed;
    private static Style ConsoleStyle(string key) => (Style)Application.Current.Resources[key];
    private static Binding ForegroundOf(DependencyObject source) =>
        new() { Source = source, Path = new PropertyPath("Foreground"), Mode = BindingMode.OneWay };

    private static Viewbox IconFor(string id, int size, RadioButton? destination = null)
    {
        var path = (Path)((DataTemplate)Application.Current.Resources["icon-" + id]).LoadContent();
        // The rail uses one explicit brush for text and icon, including when
        // the theme changes without the current radio button being rechecked.
        if (destination != null) path.SetBinding(Shape.StrokeProperty, ForegroundOf(destination));
        else path.Loaded += (_, _) =>
        {
            DependencyObject parent = path;
            while (parent is not ContentPresenter)
                parent = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(parent);
            path.SetBinding(Shape.StrokeProperty, ForegroundOf(parent));
        };
        var frame = new Canvas { Width = 24, Height = 24, IsHitTestVisible = false };
        frame.Children.Add(path);
        var icon = new Viewbox { Width = size, Height = size, Child = frame, VerticalAlignment = VerticalAlignment.Center };
        return icon;
    }

    private void BuildConsole()
    {
        // Focus and automation bring requests bubble asynchronously. A visible
        // button can still belong to a page that has since been collapsed.
        PageBody.BringIntoViewRequested += (_, request) =>
        {
            for (DependencyObject target = request.TargetElement; target != null && target != PageBody;
                 target = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(target))
            {
                if (target is not UIElement { Visibility: Visibility.Collapsed }) continue;
                request.Handled = true;
                break;
            }
        };
        // A focus change during tray → console activation can precede the
        // viewport update. Only reveal the still-focused shortcut, never a
        // pointer target or a control left behind by navigation.
        CommandHub.GotFocus += (_, args) =>
        {
            if (args.OriginalSource is not Control { FocusState: FocusState.Keyboard } target) return;
            DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () =>
            {
                if (currentPage != "overview" || !target.IsLoaded || target.FocusState != FocusState.Keyboard) return;
                double y = target.TransformToVisual(Scroller).TransformPoint(default).Y;
                if (y < 0 || y + target.ActualHeight > Scroller.ViewportHeight)
                    target.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false });
            });
        };
        Notice.RegisterPropertyChangedCallback(TextBlock.TextProperty, (_, _) => Notice.Visibility = Show(Notice.Text.Length != 0));
        foreach (var (id, title, english, group) in Pages)
        {
            if (navGroups.Count == group)
            {
                var heading = new TextBlock { Text = PageGroups[group], Style = ConsoleStyle("Caption"),
                    FontSize = 12, Margin = new Thickness(11, 9, 2, 2) };
                navGroups.Add(heading);
                Nav.Children.Add(heading);
            }
            var label = new TextBlock { Text = title, VerticalAlignment = VerticalAlignment.Center };
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            var item = new RadioButton { Content = row, GroupName = "Destination", Tag = id, Style = ConsoleStyle("RailItem") };
            label.SetBinding(TextBlock.ForegroundProperty, ForegroundOf(item));
            row.Children.Add(IconFor(id, 20, item));
            row.Children.Add(label);
            AutomationProperties.SetName(item, id switch { "overview" => "首页", "requests" => "连接", "profiles" => "配置", _ => title });
            AutomationProperties.SetAutomationId(item, id);
            AutomationProperties.SetHelpText(item, PageGroups[group]);
            ToolTipService.SetToolTip(item, PageGroups[group] + " / " + title + " / " + english);
            item.Checked += (_, _) => PaintDestination(item);
            item.Unchecked += (_, _) => PaintDestination(item);
            item.Checked += Navigate;
            destinations.Add(id, item);
            Nav.Children.Add(item);
        }
        foreach (string id in new[] { "trace", "speed", "diag", "dns" })
        {
            string title = Pages.Single(p => p.Id == id).Title;
            var face = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
            var glyph = new TextBlock { Text = title[..1], HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            var frame = new Border { Width = 24, Height = 24, BorderThickness = new Thickness(1), Child = glyph };
            var label = new TextBlock { Text = title, FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
            face.Children.Add(frame);
            face.Children.Add(label);
            var tool = new Button { Tag = id, Content = face, Style = ConsoleStyle("DockAction"), Padding = new Thickness(4) };
            frame.SetBinding(Border.BorderBrushProperty, ForegroundOf(tool));
            glyph.SetBinding(TextBlock.ForegroundProperty, ForegroundOf(tool));
            label.SetBinding(TextBlock.ForegroundProperty, ForegroundOf(tool));
            AutomationProperties.SetName(tool, title);
            ToolTipService.SetToolTip(tool, title);
            tool.Click += Jump;
            DockTools.Children.Add(tool);
        }
        AddWing(West, "policies", "策略组");
        AddWing(West, "requests", "活动请求");
        AddWing(West, "rules", "规则");
        AddWing(West, "dns", "DNS 查询");
        AddWing(East, "nodes", "可用节点");
        AddWing(East, "subscriptions", "订阅");
        AddWing(East, "trace", "出口不符");
        AddWing(East, "diag", "诊断提醒");
        // Match the original node view tabs: rules, overview and DNS glyphs.
        foreach (var (tab, glyph) in new[] { (ListViewTab, "rules"), (GridViewTab, "overview"), (MapViewTab, "dns") })
        {
            var stack = new StackPanel { Spacing = 4 };
            var label = new TextBlock { Text = AutomationProperties.GetName(tab), FontSize = 12 };
            var icon = IconFor(glyph, 20, tab);
            icon.HorizontalAlignment = HorizontalAlignment.Center;
            stack.Children.Add(icon);
            label.SetBinding(TextBlock.ForegroundProperty, ForegroundOf(tab));
            stack.Children.Add(label);
            tab.Tag = glyph;
            tab.Checked += (_, _) => PaintDestination(tab);
            tab.Unchecked += (_, _) => PaintDestination(tab);
            PaintDestination(tab);
            tab.HorizontalContentAlignment = HorizontalAlignment.Center;
            tab.Padding = new Thickness(12, 8, 12, 8);
            // Measure the caption without the active rail's decorative path,
            // whose intrinsic width must not shift adjacent targets on selection.
            void SizeTab()
            {
                label.Measure(new global::Windows.Foundation.Size(double.PositiveInfinity, double.PositiveInfinity));
                tab.Width = Math.Max(52, Math.Ceiling(label.DesiredSize.Width) + 28);
            }
            tab.Loaded += (_, _) => SizeTab();
            label.SizeChanged += (_, _) => SizeTab();
            tab.Content = stack;
        }
        GridViewTab.IsChecked = true;
        TodayRange.IsChecked = true;
        BuildDial();
        UpdateDestinations();
    }

    private void AddWing(StackPanel bank, string id, string caption)
    {
        var face = new Grid { ColumnSpacing = 10 };
        face.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        face.ColumnDefinitions.Add(new ColumnDefinition());
        var captionText = new TextBlock { Text = caption, FontSize = 14, TextWrapping = TextWrapping.Wrap };
        face.Children.Add(IconFor(id, 28));
        var labels = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        labels.Children.Add(captionText);
        labels.Children.Add(new TextBlock { Text = Pages.Single(p => p.Id == id).English, FontSize = 11, TextWrapping = TextWrapping.Wrap,
            CharacterSpacing = 40, FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["HubFont"] });
        Grid.SetColumn(labels, 1);
        face.Children.Add(labels);
        var value = new TextBlock { VerticalAlignment = VerticalAlignment.Center,
            FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["HubFont"] };
        // Mirror only the plate. The two presenters retain their LTR order and independent ink.
        var button = new Button { Content = face, Tag = value, Style = ConsoleStyle("Wing"),
            FlowDirection = (bank == West) != (bank.Children.Count < 2) ? FlowDirection.RightToLeft : FlowDirection.LeftToRight };
        AutomationProperties.SetAutomationId(button, "hub-" + id);
        AutomationProperties.SetName(button, caption);
        button.Click += (_, _) =>
        {
            if (id == "requests") SessionTab.IsChecked = true;
            SelectPage(id);
        };
        bank.Children.Add(button);
        wingValues.Add(id, (value, button));
    }

    private void SetWing(string id, string text)
    {
        var (value, button) = wingValues[id];
        if (!SetReadout(value, text)) return;
        value.FontSize = WingTypeSize(text, Scroller.ActualWidth > 1100);
        AutomationProperties.SetItemStatus(button, text);
    }

    private static double WingTypeSize(string text, bool roomy) => text == Unsampled ? 14 : roomy ? 23 : 17;

    private void ResizeViewport(object sender, SizeChangedEventArgs e)
    {
        // Use the viewport left by the wrapped navigation and dock, not the outer window.
        if (ExitDial != null) FitDial(e.NewSize.Width, e.NewSize.Height);
        FitInventory();
    }

    private void FitDial(double width, double height)
    {
        if (width > 940)
        {
            ExitDial.MaxWidth = Math.Clamp(height - 196, 160, 480);
            return;
        }
        // In a stacked hub the dial is square. Subtract the measured non-dial
        // content in page coordinates so scrolling cannot change its size.
        if (!HubCore.IsLoaded || HubCore.ActualHeight <= 0 || Grid.GetColumn(HubCore) != 0) return;
        double top = HubCore.TransformToVisual(PageBody).TransformPoint(default).Y;
        double controls = HubCore.ActualHeight - ExitDial.ActualHeight;
        double diameter = Math.Clamp(Math.Floor(height - top - controls - Hub.RowSpacing), 144, 368);
        if (ExitDial.MaxWidth != diameter) ExitDial.MaxWidth = diameter;
    }

    private void ArrangeHub(double width)
    {
        bool banks = width > 940;
        bool single = width <= 580;
        bool roomy = width > 1100;
        var half = new GridLength(1, GridUnitType.Star);
        WestTrack.Width = banks ? new GridLength(3, GridUnitType.Star) : half;
        DialTrack.Width = banks ? new GridLength(4, GridUnitType.Star) : new GridLength(0);
        EastTrack.Width = single ? new GridLength(0) : WestTrack.Width;
        Hub.ColumnSpacing = banks ? (roomy ? 20 : 12) : 0;
        Grid.SetColumn(HubCore, banks ? 1 : 0);
        Grid.SetColumnSpan(HubCore, banks ? 1 : 3);
        HubCore.Margin = new Thickness(0, banks ? (roomy ? -58 : -36) : 0, 0, 0);
        Grid.SetRow(West, banks ? 0 : 1);
        Grid.SetRow(East, banks ? 0 : single ? 2 : 1);
        Grid.SetColumn(East, single ? 0 : 2);
        RatePills.Orientation = single ? Orientation.Vertical : Orientation.Horizontal;
        Wordmark.MaxHeight = single ? 84 : 98;
        foreach (StackPanel bank in new[] { West, East })
        {
            bank.Margin = new Thickness(0, 0, 0, banks ? 104 : 0);
            for (int i = 0; i < 4; i++)
            {
                var button = (Button)bank.Children[i];
                var row = (Grid)button.Content;
                int inset = banks && i is 0 or 3 ? (roomy ? 35 : 18) : 0;
                button.Margin = bank == West ? new Thickness(inset, 0, -inset, 0) : new Thickness(-inset, 0, inset, 0);
                button.MinHeight = roomy ? 76 : 60;
                button.Padding = new Thickness(roomy ? 24 : 16, 8, roomy ? 24 : 16, 8);
                row.ColumnSpacing = roomy ? 14 : 7;
                ((Viewbox)row.Children[0]).Width = ((Viewbox)row.Children[0]).Height = roomy ? 32 : 24;
                var value = (TextBlock)button.Tag;
                value.FontSize = WingTypeSize(value.Text, roomy);
            }
        }
        Grid.SetRow(HubProfile, banks ? 0 : 1);
        Grid.SetRow(HubTotal, banks ? 0 : single ? 2 : 1);
        Grid.SetColumn(HubTotal, single ? 0 : 2);
        Grid.SetColumnSpan(HubTotal, single ? 3 : 1);
        Grid.SetColumnSpan(HubProfile, single ? 3 : 1);
        HubTotal.HorizontalAlignment = single ? HorizontalAlignment.Stretch : HorizontalAlignment.Right;
        HubProfile.HorizontalAlignment = single ? HorizontalAlignment.Stretch : HorizontalAlignment.Left;
        Grid.SetColumn(HubKey, banks ? 1 : 0);
        Grid.SetColumnSpan(HubKey, banks ? 1 : 3);
        ProfileTrack.Width = TotalTrack.Width = banks ? GridLength.Auto : half;
        LegendTrack.Width = banks ? half : new GridLength(0);
        FitDial(width, Scroller.ActualHeight);
    }

    private void ArrangeNavigation(bool vertical)
    {
        // Keep all twenty destinations within four rows at the compact breakpoint.
        // The label keeps its normal type size; only icon and gutter get tighter.
        int columns = vertical ? 1 : Math.Max(1, (int)((Surface.ActualWidth - 70) / 82));
        Rail.MaxHeight = vertical ? double.PositiveInfinity : Math.Max(80, Surface.ActualHeight * 0.28);
        if (verticalRail == vertical && Nav.ColumnDefinitions.Count == columns) return;
        verticalRail = vertical;
        Grid.SetRowSpan(Rail, vertical ? 3 : 1);
        Grid.SetColumnSpan(Rail, vertical ? 1 : 2);
        Rail.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
        Rail.HorizontalScrollMode = ScrollMode.Disabled;
        Rail.VerticalScrollMode = ScrollMode.Enabled;
        Rail.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        BrandTrack.Width = new GridLength(vertical ? 0 : 68);
        Grid.SetColumn(RailBrand, vertical ? 1 : 0);
        Grid.SetColumn(TrayAction, vertical ? 1 : 0);
        Grid.SetRow(TrayAction, vertical ? 2 : 1);
        Grid.SetRow(Nav, vertical ? 1 : 0);
        Grid.SetRowSpan(Nav, vertical ? 1 : 2);
        BrandName.Visibility = Show(vertical);
        RailBrand.Margin = vertical ? new Thickness(0, 12, 0, 6) : new Thickness(0, 8, 0, 0);
        Nav.RowDefinitions.Clear(); Nav.ColumnDefinitions.Clear();
        for (int i = 0; i < columns; i++) Nav.ColumnDefinitions.Add(new ColumnDefinition());
        foreach (var heading in navGroups) heading.Visibility = Show(vertical);
        int group = -1, position = 0;
        foreach (var (id, _, _, section) in Pages)
        {
            var item = destinations[id];
            if (item.Visibility != Visibility.Visible) continue;
            if (vertical && section != group)
            {
                Nav.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                Grid.SetRow(navGroups[section], position++);
            }
            group = section;
            if (position % columns == 0) Nav.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            Grid.SetRow(item, position / columns);
            Grid.SetColumn(item, position % columns);
            position++;
            var row = (StackPanel)item.Content;
            var glyph = (Viewbox)row.Children[0];
            row.Spacing = vertical ? 8 : 4;
            glyph.Width = glyph.Height = vertical ? 20 : 16;
            item.Padding = vertical ? new Thickness(11, 5, 11, 5) : new Thickness(2, 4, 2, 4);
            item.BorderThickness = new Thickness(0);
        }
    }

    private void UpdateDestinations()
    {
        bool changed = false;
        // requests is also the live connection viewer and hosts the opt-in control. A false
        // capture flag hides the private results, not the button needed to request consent.
        HubTotal.IsEnabled = HasHistory;
        TrafficArrow.Visibility = RateChart.Visibility = ChartLegend.Visibility = Show(HasHistory);
        TrafficDetails.Visibility = Show(HasHistory && currentPage != "traffic");
        foreach (string id in new[] { "modules", "rewrite", "mitm", "traffic" })
        {
            var item = destinations[id];
            var visible = Show(id == "traffic" ? HasHistory : (bool?)sample?["capabilities"]?[id] == true);
            if (item.Visibility == visible) continue;
            item.Visibility = visible;
            changed = true;
        }
        if (!changed) return;
        verticalRail = null;
        ArrangeNavigation(Surface.ActualWidth > 720);
        if (destinations[currentPage].Visibility == Visibility.Collapsed) SelectPage(currentPage);
    }

    internal void OpenPage(int index)
    {
        SelectPage(LegacyPages[index]);
        AppWindow.Show(); Activate();
    }

    private void Jump(object sender, RoutedEventArgs e)
    {
        string id = (string)((Button)sender).Tag;
        if (id == "requests") SessionTab.IsChecked = true;
        SelectPage(id);
    }

    private void SelectPage(string id)
    {
        bool fallback = !destinations.TryGetValue(id, out var destination) || destination.Visibility != Visibility.Visible;
        var item = fallback ? destinations["overview"] : destination!;
        if (item.IsChecked == true) Navigate(item, null!);
        else item.IsChecked = true;
        Unavailable.IsOpen = fallback;
    }

    private void Navigate(object sender, RoutedEventArgs e)
    {
        var destination = (RadioButton)sender;
        // A collapsed shortcut can transfer focus to a control far down the
        // replacement page. Move it outside the shared scroller before hiding it.
        if (PageBody.IsLoaded && destination.FocusState == FocusState.Unfocused)
            destination.Focus(FocusState.Programmatic);
        if (currentPage != (string)destination.Tag)
        {
            nodePage = 0;
            CloseNodeConversion();
            CloseDocumentReview();
            CloseProfileReview();
            CloseDnsLab();
            LeaveTunCapture();
            if (currentPage == "test") HideMeasurementSecrets();
            if (currentPage == "profiles") ClearSyncSecrets();
            if (currentPage is "settings" or "mitm") ResetCertificateReview();
        }
        currentPage = (string)destination.Tag;
        var page = Pages.Single(p => p.Id == currentPage);
        Unavailable.IsOpen = false;
        CommandHub.Visibility = Show(currentPage == "overview");
        Home.Visibility = Show(currentPage is "overview" or "traffic");
        Policy.Visibility = Show(currentPage is "policies" or "nodes" or "speed");
        ConnectionsPage.Visibility = Show(currentPage == "requests");
        TrafficSummary.Visibility = Show(currentPage == "traffic");
        HomeDaily.Visibility = Show(currentPage != "traffic");
        TrafficDetails.Visibility = Show(HasHistory && currentPage != "traffic");
        RateHeading.Text = currentPage == "traffic" ? "本次连接累计" : "今日按策略";
        RateHeading.Foreground = DestinationInk(currentPage == "traffic" ? "traffic" : "policies");
        Config.Visibility = Show(currentPage is "profiles" or "subscriptions" or "modules" or "rewrite");
        ProfilePanel.Visibility = Show(currentPage != "subscriptions");
        SubscriptionPanel.Visibility = Show(currentPage is "profiles" or "subscriptions");
        SyncPanel.Visibility = Show(currentPage == "profiles");
        Advanced.Visibility = Show(currentPage is "advanced" or "trace" or "dns" or "rules" or "diag");
        TracePanel.Visibility = Show(currentPage is "advanced" or "trace");
        RulePanel.Visibility = Show(currentPage is "advanced" or "rules");
        DnsPanel.Visibility = Show(currentPage is "advanced" or "dns");
        DoctorPanel.Visibility = Show(currentPage is "advanced" or "diag");
        SettingsPage.Visibility = Show(currentPage is "settings" or "mitm");
        NetworkPage.Visibility = Show(currentPage == "network");
        NetworkSettings.Visibility = Show(currentPage is "network" or "settings" or "mitm");
        TestPage.Visibility = Show(currentPage == "test");
        PaintMeasurements();
        TunCapturePage.Visibility = Show(currentPage == "capture");
        PaintTunCapture();
        PageHeading.Visibility = Show(currentPage != "overview");
        ArrangePageInsets(Surface.ActualWidth - RailTrack.ActualWidth);
        Heading.Text = page.Title;
        Heading.FontFamily = (FontFamily)Application.Current.Resources[page.Title == page.English ? "HubFont" : "ContentControlThemeFontFamily"];
        PageLabel.Text = page.English == page.Title ? "" : page.English;
        PageLabel.Visibility = Show(PageLabel.Text.Length != 0);
        Heading.Foreground = PageLabel.Foreground = DestinationInk(currentPage);
        if (currentPage is "policies" or "settings" or "network") ReopenDns();
        foreach (Button tool in DockTools.Children)
            tool.Style = ConsoleStyle((string)tool.Tag == currentPage ? "DockCurrent" : "DockAction");
        ArrangeCards(Math.Max(288, Surface.ActualHeight - 180));
        ArrangePolicy();
        UpdateProbeButton();
        PaintNodes(); PaintSessions();
        if (currentPage is "rules" or "advanced") PaintRules();
        if (currentPage == "traffic") PaintBreakdown();
        if (!PageBody.IsLoaded) return;
        switch (currentPage)
        {
            case "mitm": ScrollTo(CertificatePanel); break;
            case "rewrite": ScrollTo(RewriteState); break;
            case "modules": ScrollTo(LocalModules); break;
            default:
                // Use the same layout queue as the outgoing focus scroll. A
                // synchronous ChangeView(0) is a no-op if the old request has
                // been accepted but the viewport still reports offset zero.
                PageBody.StartBringIntoView(new BringIntoViewOptions {
                    TargetRect = new global::Windows.Foundation.Rect(0, 0, 1, 1),
                    VerticalAlignmentRatio = 0, AnimationDesired = false
                });
                break;
        }
    }

    private static void ScrollTo(FrameworkElement target) => target.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false, VerticalAlignmentRatio = 0 });
    private void SettingsSection(object sender, RoutedEventArgs e)
    {
        string section = (string)((Button)sender).Tag;
        if (section == "periodic")
        {
            SelectPage("test");
            ScrollTo(PeriodicPanel);
            return;
        }
        if (section is "sniffer.enable" or "tun.mtu")
        {
            if (DnsField.IsEnabled)
                DnsField.SelectedItem = DnsField.Items.OfType<ComboBoxItem>().Single(item => (string)item.Tag == section);
            section = "overrides";
        }
        FrameworkElement target = section switch
        {
            "takeover" => TakeoverChoice, "appearance" => ThemeChoice, "overrides" => DnsField, _ => DnsEnable
        };
        if (target is Control { IsEnabled: true } input) input.Focus(FocusState.Keyboard);
        ScrollTo(section switch
        {
            "takeover" => TakeoverHeader, "appearance" => AppearancePanel, "overrides" => OverridePanel, _ => LocalHeader
        });
    }

    private void FilterSessions(object sender, TextChangedEventArgs e) => PaintSessions();
    private void ClearRuleDrill(object sender, RoutedEventArgs e)
    {
        sessionRule = null;
        ClearRule.Visibility = Visibility.Collapsed;
        PaintSessions();
        if (requestGrant != null) PaintRequests();
    }
}
