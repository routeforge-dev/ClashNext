using System;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Windowing;
using global::Windows.Graphics;
using Forms = System.Windows.Forms;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class TrayWindow : Window
{
    private readonly MainWindow owner;
    private string? displayedMode, displayedGroup;
    private ContentDialog? confirmation;
    private bool restoringOrigin;
    internal FrameworkElement Root => Surface;
    internal TrayWindow(MainWindow owner)
    {
        InitializeComponent(); this.owner = owner;
        var presenter = (OverlappedPresenter)AppWindow.Presenter;
        presenter.SetBorderAndTitleBar(true, false); presenter.IsResizable = false;
        presenter.IsAlwaysOnTop = true;
        AppWindow.IsShownInSwitchers = false;
        AppWindow.Closing += (_, e) => { e.Cancel = true; HideTray(); };
        Activated += (_, e) => { if (e.WindowActivationState == WindowActivationState.Deactivated) HideTray(); };
        PageExpander.Expanding += (_, _) => owner.PaintTrayPages(PageSections);
        QuickStats.SizeChanged += (_, e) => owner.ArrangeTrayStats(QuickStats, e.NewSize.Width);
        // A descendant's queued alignment can arrive *after* the header has
        // taken focus. Discard it only while restoring the previous viewport.
        QuickContent.BringIntoViewRequested += (_, request) =>
        {
            if (!restoringOrigin) return;
            if (!ReferenceEquals(request.OriginalSource, QuickContent)) request.Handled = true;
            else QuickContent.DispatcherQueue.TryEnqueue(FinishRestore);
        };
        QuickContent.GettingFocus += (_, _) => restoringOrigin = false;
        QuickScroll.PointerPressed += (_, _) => restoringOrigin = false;
        QuickScroll.PointerWheelChanged += (_, _) => restoringOrigin = false;
    }

    private void FinishRestore()
    {
        if (!restoringOrigin || !AppWindow.IsVisible) return;
        restoringOrigin = false;
        QuickScroll.ChangeView(null, 0, null, true);
    }

    private void HideTray()
    {
        confirmation?.Hide();
        owner.DismissTrayRecovery(Surface.XamlRoot);
        DismissButton.Focus(FocusState.Programmatic);
        restoringOrigin = true;
        AppWindow.Hide();
    }

    private void Dismiss(object sender, RoutedEventArgs args) => HideTray();
    private void TrayKeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (args.Key != global::Windows.System.VirtualKey.Escape || confirmation != null) return;
        args.Handled = true;
        HideTray();
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "GetDpiForWindow")]
    private static extern uint SystemDpi(IntPtr window);
    internal void ShowAtTray()
    {
        var area = Forms.Screen.FromPoint(Forms.Cursor.Position).WorkingArea;
        var scale = (double)SystemDpi(WinRT.Interop.WindowNative.GetWindowHandle(this)) / 96;
        int width = Math.Min(area.Width - 16, (int)(432 * scale));
        int height = Math.Min(area.Height - 16, (int)(664 * scale));
        AppWindow.MoveAndResize(new RectInt32(area.Right - width - 8, area.Bottom - height - 8, width, height));
        owner.ExpireKernelBlock();
        owner.PaintTray();
        AppWindow.Show(); Activate();
        DismissButton.Focus(FocusState.Programmatic);
        restoringOrigin = true;
        QuickScroll.ChangeView(null, 0, null, true);
        QuickContent.StartBringIntoView(new BringIntoViewOptions {
            TargetRect = new global::Windows.Foundation.Rect(0, 0, 1, 1),
            VerticalAlignmentRatio = 0, AnimationDesired = false
        });
    }

    internal void Connection(string phase, string profile, string reading, string integration, object action, bool enabled)
    {
        if (PhaseReading.Text != phase) PhaseReading.Text = phase;
        ProfileTitle.Text = profile;
        Reading.Text = reading;
        Takeover.Text = integration;
        RuntimeButton.Content = action;
        RuntimeButton.IsEnabled = enabled;
        AutomationProperties.SetName(RuntimeButton, action is "断开连接" ? "断开" : (string)action);
        AutomationProperties.SetItemStatus(RuntimeButton, phase);
        RecoverProxy.Visibility = owner.RecoveryVisibility;
        RecoverProxy.IsEnabled = owner.CanRecoverProxy;
        ProxyButton.Visibility = RecoverProxy.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
        ProxyButton.Content = owner.QuickTakeoverTitle;
        ProxyButton.IsEnabled = owner.CanToggleProxy;
        TunButton.Content = owner.TunTitle;
        TunButton.IsEnabled = owner.CanToggleTun;
        if (PageExpander.IsExpanded) owner.PaintTrayPages(PageSections);
    }

    internal void Traffic(string up, string down, Brush upColor, Brush downColor, string total, string dayUp, string dayDown, decimal? uploadShare)
    {
        UpKey.Background = upColor;
        DownKey.Background = downColor;
        MainWindow.SetReadout(UploadRate, up);
        MainWindow.SetReadout(DownloadRate, down);
        DayReading.Text = "今日流量 │ " + total;
        DayUp.Text = dayUp;
        DayDown.Text = dayDown;
        DailyFigures.Visibility = dayUp.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        DailyBar.Visibility = uploadShare == null ? Visibility.Collapsed : Visibility.Visible;
        if (uploadShare is decimal fraction)
        {
            UpPart.Width = new GridLength((double)fraction, GridUnitType.Star);
            DownPart.Width = new GridLength((double)(1 - fraction), GridUnitType.Star);
        }
    }

    internal void Stat(int index, string id, string title, string value, Brush ink, string? detail = null)
    {
        if (index == QuickStats.Children.Count)
        {
            var face = new StackPanel { Spacing = 2 };
            face.Children.Add(new TextBlock { Text = title, Style = (Style)Application.Current.Resources["Caption"], FontSize = 12 });
            face.Children.Add(new TextBlock { Style = (Style)Application.Current.Resources["HubNumber"], FontSize = 17, TextWrapping = TextWrapping.Wrap });
            face.Children.Add(new Border { Height = 3, Width = 32, HorizontalAlignment = HorizontalAlignment.Left });
            var item = new Button { Tag = id, Content = face, HorizontalAlignment = HorizontalAlignment.Stretch,
                Style = (Style)Application.Current.Resources["HubLink"], UseSystemFocusVisuals = true, Padding = new Thickness(4) };
            AutomationProperties.SetAutomationId(item, "tray-stat-" + id);
            item.Click += PageClick;
            QuickStats.Children.Add(item);
        }
        var button = (Button)QuickStats.Children[index];
        var row = (StackPanel)button.Content;
        ((TextBlock)row.Children[0]).Foreground = ink;
        ((Border)row.Children[2]).Background = ink;
        if (detail != null && AutomationProperties.GetHelpText(button) != detail)
        {
            AutomationProperties.SetHelpText(button, detail);
            ToolTipService.SetToolTip(button, detail);
        }
        var number = (TextBlock)row.Children[1];
        if (MainWindow.SetReadout(number, value)) AutomationProperties.SetName(button, $"{title}，{value}");
    }

    internal void Routing(string? mode, string status, bool enabled)
    {
        SaveCurrent.IsEnabled = owner.CanSaveCurrentMode;
        ModeState.Text = status;
        ModeFeedback.Text = owner.ModeMessage;
        ModeFeedback.Visibility = owner.ModeMessage.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        foreach (Button button in ModeButtons.Children)
        {
            button.IsEnabled = enabled;
            if (mode == displayedMode) continue;
            string id = (string)button.Tag;
            bool current = id == mode;
            button.Style = (Style)Application.Current.Resources[current ? "DockCurrent" : "DockAction"];
            button.Content = (current ? "✓ " : "") + MainWindow.ModeLabel(id);
            AutomationProperties.SetItemStatus(button, current ? "当前模式" : "");
        }
        displayedMode = mode;
    }

    internal void Group(string? key, string reading, Brush? color, int count)
    {
        if (GroupReading.Text != reading) GroupReading.Text = reading;
        GroupKey.Background = color;
        if (key != displayedGroup)
        {
            displayedGroup = key;
            Choices.Children.Clear();
            MemberFeedback.Visibility = Visibility.Collapsed;
        }
        int shown = Math.Min(count, 8);
        while (Choices.Children.Count > shown) Choices.Children.RemoveAt(shown);
        MemberExpander.Visibility = shown == 0 ? Visibility.Collapsed : Visibility.Visible;
        AllMembers.Visibility = count > shown ? Visibility.Visible : Visibility.Collapsed;
    }

    internal void Member(int index, string key, string label, bool selected, bool enabled)
    {
        // Keep the same button focused when a periodic snapshot briefly disables actions.
        if (index == Choices.Children.Count)
        {
            var item = new Button { AllowFocusWhenDisabled = true, HorizontalAlignment = HorizontalAlignment.Stretch };
            item.Click += MemberClick;
            Choices.Children.Add(item);
        }
        var button = (Button)Choices.Children[index];
        button.IsEnabled = enabled;
        var style = (Style)Application.Current.Resources[selected ? "PrimaryButton" : "CutButton"];
        if (button.Tag as string == key && button.Style == style) return;
        button.Tag = key;
        button.Style = style;
        button.Content = selected ? "✓ " + label : label;
        AutomationProperties.SetName(button, label);
        AutomationProperties.SetItemStatus(button, selected ? "当前成员" : "");
    }

    private async void MemberClick(object sender, RoutedEventArgs args)
    {
        if (displayedGroup is not string group || sender is not Button button || !Choices.Children.Contains(button)) return;
        string key = (string)button.Tag;
        MemberFeedback.Visibility = Visibility.Collapsed;
        await owner.TrayMember(group, key);
        if (group != displayedGroup) return;
        MemberFeedback.Text = owner.TraySelected(group, key) ? "已核对当前成员，仅本次连接生效。" : "切换未确认，请打开策略页核对后重试。";
        MemberFeedback.Visibility = Visibility.Visible;
    }

    private async void ModeClick(object sender, RoutedEventArgs args) => await owner.SwitchMode((string)((Button)sender).Tag);
    private void SaveModeClick(object sender, RoutedEventArgs args) => owner.SaveCurrentMode(sender, args);
    internal void PageClick(object sender, RoutedEventArgs args)
    {
        HideTray();
        owner.OpenTrayPage((string)((Button)sender).Tag);
    }
    private async void ExitClick(object sender, RoutedEventArgs args) { OpenConsole(); await owner.Quit(); }
    internal void OpenConsole() { HideTray(); owner.AppWindow.Show(); owner.Activate(); }
    private void Toggle(object sender, RoutedEventArgs args) => owner.ToggleFromTray(sender, args);
    private void ReviewProxyRecovery(object sender, RoutedEventArgs args) => owner.ReviewProxyRecovery(sender, args);
    private void SystemToggle(object sender, RoutedEventArgs args) { OpenConsole(); owner.ToggleSystem(sender, args); }
    private void TunToggle(object sender, RoutedEventArgs args) { OpenConsole(); owner.ToggleTun(sender, args); }

    internal async Task<bool> ConfirmDisconnect()
    {
        if (confirmation != null) return false;
        confirmation = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "是否断开连接？",
            Content = "断开后，流量不再经过 ClashNext。", PrimaryButtonText = "断开连接", CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Close
        };
        try { return await confirmation.ShowAsync() == ContentDialogResult.Primary; }
        finally { confirmation = null; }
    }
}

// The notification icon is owned by Windows. Project only the console's reviewed readings
// and public navigation into the WinUI window; never mirror request details or raw names.
public sealed partial class MainWindow
{
    private void PaintTrayTraffic()
    {
        string day = daily == null ? Unsampled : $"{TotalBytes.Text}\n{daily.Window}";
        tray.Traffic(UpRate.Text, DownRate.Text, SeriesBrush("steel"), SeriesBrush("teal"), day,
            DayUp.Text, DayDown.Text, daily != null && daily.Total.Bytes > 0 ? daily.Total.Up / daily.Total.Bytes : null);
    }

    internal Visibility RecoveryVisibility => RecoverProxy.Visibility;
    internal bool CanRecoverProxy => RecoverProxy.IsEnabled;

    internal void PaintTray()
    {
        string integration = !hadRuntime && !guard.Active ? $"{TakeoverReading.Text}\n{Integration.Text}" : Integration.Text;
        tray.Connection(CoreState.Text, ActiveProfile.Text, $"{identity}\n{Status.Text}", integration, Run.Content, Run.IsEnabled);
        PaintTrayTraffic();
        tray.Stat(0, "requests", "活动连接", HeroConnections.Text, DestinationInk("requests"));
        tray.Stat(1, "rules", "规则", HeroRules.Text, DestinationInk("rules"));
        tray.Stat(2, "dns", "今日 DNS", wingValues["dns"].Value.Text, DestinationInk("dns"));
        tray.Stat(3, "nodes", "可用节点", wingValues["nodes"].Value.Text, DestinationInk("nodes"), NodeHealthSummary.Text);
        tray.Routing((string?)sample?["mode"], ModeReading.Text, !busy && sample != null);
        string? key = SummaryGroups(sample).FirstOrDefault();
        if (key == null)
        {
            bool direct = (string?)sample?["mode"] == "direct";
            tray.Group(null, direct ? "当前选择 │ 直连 → DIRECT" : "当前策略 │ 未采样",
                direct ? SeriesBrush(PolicyColor("DIRECT")) : null, 0);
            return;
        }
        var data = sample?["groups"]?[key];
        bool manual = (string?)data?["kind"] is "select" or "selector";
        string? current = (string?)data?["now"];
        var members = manual ? data?["all"] as JsonArray : null;
        string reading = $"{(manual ? "当前选择" : "自动组 / 只读")} │ {Alias(key, "Group")} → {MemberLabel(current)}";
        tray.Group(key, reading, SeriesBrush(PolicyColor(key)), members?.Count ?? 0);
        if (members == null) return;
        for (int i = 0; i < Math.Min(members.Count, 8); i++)
        {
            string member = (string)members[i]!;
            tray.Member(i, member, MemberLabel(member), member == current, !busy);
        }
    }

    internal bool TraySelected(string group, string key) => (string?)sample?["groups"]?[group]?["now"] == key;
    internal void ArrangeTrayStats(Grid stats, double width) => LayoutGrid(stats, width < 340 ? 2 : 4);

    internal async void ToggleFromTray(object sender, RoutedEventArgs args)
    {
        if (!Run.IsEnabled) return;
        if (hadRuntime)
        {
            var session = runtime.SessionId;
            if (!await tray.ConfirmDisconnect() || !hadRuntime || runtime.SessionId != session || !Run.IsEnabled) return;
        }
        // The WinINet consent dialog belongs to the main window, which may be hidden.
        else if (SystemProxyTakeover && !smoke) tray.OpenConsole();
        ToggleRuntime(sender, args);
    }

    internal void OpenTrayPage(string id)
    {
        AppWindow.Show(); Activate();
        if (id == "requests") SessionTab.IsChecked = true;
        SelectPage(id);
    }

    internal void PaintTrayPages(StackPanel host)
    {
        if (host.Children.Count == 0)
        {
            int lastGroup = -1;
            foreach (var (id, title, english, group) in Pages)
            {
                if (group != lastGroup)
                {
                    var section = new Grid { ColumnSpacing = 6, RowSpacing = 4 };
                    section.ColumnDefinitions.Add(new ColumnDefinition());
                    section.ColumnDefinitions.Add(new ColumnDefinition());
                    var heading = new TextBlock { Text = PageGroups[group], Style = ConsoleStyle("Caption") };
                    Grid.SetColumnSpan(heading, 2);
                    section.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                    section.Children.Add(heading);
                    host.Children.Add(section);
                    lastGroup = group;
                }
                var label = new TextBlock { Text = title, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
                var face = new Grid { ColumnSpacing = 6 };
                face.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                face.ColumnDefinitions.Add(new ColumnDefinition());
                face.Children.Add(IconFor(id, 20));
                Grid.SetColumn(label, 1);
                face.Children.Add(label);
                var item = new Button { Tag = id, Content = face, HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch };
                AutomationProperties.SetName(item, AutomationProperties.GetName(destinations[id]));
                AutomationProperties.SetAutomationId(item, "tray-" + id);
                ToolTipService.SetToolTip(item, title + " / " + english);
                item.Click += tray.PageClick;
                ((Grid)host.Children[host.Children.Count - 1]).Children.Add(item);
            }
        }
        foreach (Grid section in host.Children)
        {
            int index = 0;
            foreach (var child in section.Children)
            {
                if (child is not Button item) continue;
                string id = (string)item.Tag;
                item.Visibility = destinations[id].Visibility;
                if (item.Visibility == Visibility.Collapsed) continue;
                var style = ConsoleStyle(id == currentPage ? "PrimaryButton" : "CutButton");
                if (id == currentPage) item.ClearValue(Control.ForegroundProperty);
                else item.Foreground = DestinationInk(id);
                if (item.Style != style)
                {
                    item.Style = style;
                    AutomationProperties.SetItemStatus(item, id == currentPage ? "当前页面" : "");
                }
                if (1 + index / 2 == section.RowDefinitions.Count) section.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                Grid.SetRow(item, 1 + index / 2);
                Grid.SetColumn(item, index % 2);
                index++;
            }
            while (section.RowDefinitions.Count > 1 + (index + 1) / 2) section.RowDefinitions.RemoveAt(section.RowDefinitions.Count - 1);
            section.Visibility = Show(index > 0);
        }
    }
}
