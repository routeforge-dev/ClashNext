using System;
using System.Linq;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml;
using Microsoft.UI.Windowing;
using global::Windows.Graphics;
using Forms = System.Windows.Forms;

namespace ClashNext.Instrument;

public sealed partial class TrayWindow : Window
{
    private readonly MainWindow owner;
    private string? displayedMode, displayedGroup;
    private (string Key, string Label)[] displayedMembers = [];
    internal FrameworkElement Root => Surface;
    internal TrayWindow(MainWindow owner)
    {
        InitializeComponent(); this.owner = owner;
        var presenter = (OverlappedPresenter)AppWindow.Presenter;
        presenter.SetBorderAndTitleBar(true, false); presenter.IsResizable = false;
        presenter.IsAlwaysOnTop = true;
        AppWindow.IsShownInSwitchers = false;
        AppWindow.Closing += (_, e) => { e.Cancel = true; AppWindow.Hide(); };
        Activated += (_, e) => { if (e.WindowActivationState == WindowActivationState.Deactivated) AppWindow.Hide(); };
    }
    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "GetDpiForWindow")]
    private static extern uint SystemDpi(IntPtr window);
    internal void ShowAtTray()
    {
        var area = Forms.Screen.FromPoint(Forms.Cursor.Position).WorkingArea;
        var scale = (double)SystemDpi(WinRT.Interop.WindowNative.GetWindowHandle(this)) / 96;
        int width = Math.Min(area.Width - 16, (int)(400 * scale));
        int height = Math.Min(area.Height - 16, (int)(540 * scale));
        AppWindow.MoveAndResize(new RectInt32(area.Right - width - 8, area.Bottom - height - 8, width, height));
        AppWindow.Show(); Activate();
    }
    internal void Update(string summary, bool live, string phase, bool busy, bool chosen)
    {
        Reading.Text = summary;
        PhaseReading.Text = phase;
        RuntimeButton.Content = live ? "断开" : "连接";
        RuntimeButton.IsEnabled = chosen && !busy;
        ProxyButton.Content = owner.QuickTakeoverTitle;
        ProxyButton.IsEnabled = owner.CanToggleProxy;
        TunButton.Content = owner.TunTitle;
        TunButton.IsEnabled = owner.CanToggleTun;
    }
    internal void Routing(string? mode, string? group, (string Key, string Label)[] members, bool enabled)
    {
        SaveCurrent.IsEnabled = owner.CanSaveCurrentMode;
        ModeFeedback.Text = owner.ModeMessage;
        foreach (Button button in ModeButtons.Children.OfType<Button>())
        {
            var current = (string)button.Tag == mode;
            button.IsEnabled = enabled;
            if (mode == displayedMode) continue;
            button.Style = (Style)Application.Current.Resources[current ? "PrimaryButton" : "CutButton"];
            button.Content = (current ? "✓ " : "") + ((string)button.Tag switch { "rule" => "规则", "global" => "全局", _ => "直连" });
        }
        displayedMode = mode;
        // Refresh also runs while this window is hidden. Don't tear down a measured
        // Expander (or its focused button) when only the live counters changed.
        if (displayedGroup == group && displayedMembers.SequenceEqual(members))
        {
            foreach (Button button in Choices.Children) button.IsEnabled = enabled;
            return;
        }
        displayedGroup = group;
        displayedMembers = members;
        Choices.Children.Clear();
        if (group == null) return;
        foreach (var member in members)
        {
            // The periodic snapshot temporarily disables actions while the controller is busy.
            var button = new Button { Content = member.Label, IsEnabled = enabled, AllowFocusWhenDisabled = true,
                Style = (Style)Application.Current.Resources["CutButton"] };
            button.Click += async (_, _) => await owner.TrayMember(group, member.Key);
            Choices.Children.Add(button);
        }
    }
    private async void ModeClick(object sender, RoutedEventArgs args) => await owner.SwitchMode((string)((Button)sender).Tag);
    private void SaveModeClick(object sender, RoutedEventArgs args) => owner.SaveCurrentMode(sender, args);
    private void PageClick(object sender, RoutedEventArgs args) { AppWindow.Hide(); owner.OpenPage(int.Parse((string)((Button)sender).Tag)); }
    private async void ExitClick(object sender, RoutedEventArgs args) { OpenConsole(sender, args); await owner.Quit(); }
    private void OpenConsole(object sender, RoutedEventArgs args) { AppWindow.Hide(); owner.AppWindow.Show(); owner.Activate(); }
    private void Toggle(object sender, RoutedEventArgs args) => owner.ToggleRuntime(sender, args);
    private void SystemToggle(object sender, RoutedEventArgs args) { OpenConsole(sender, args); owner.ToggleSystem(sender, args); }
    private void TunToggle(object sender, RoutedEventArgs args) { OpenConsole(sender, args); owner.ToggleTun(sender, args); }
}
