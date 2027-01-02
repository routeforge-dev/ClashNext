using System;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Forms = System.Windows.Forms;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private ContentDialog? documentDialog;
    private ReviewedDocument? documentReview;
    private bool pickingDocument;

    private static Button? DialogButton(DependencyObject root, string text)
    {
        if (root is Button button && Equals(button.Content, text)) return button;
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
            if (DialogButton(VisualTreeHelper.GetChild(root, i), text) is { } match) return match;
        return null;
    }

    // The default command uses AccentButtonStyle instead of CloseButtonStyle.
    // Scope the replacement to this dialog before WinUI materializes its buttons.
    private void StyleReviewActions(ContentDialog dialog)
    {
        dialog.PrimaryButtonStyle = ConsoleStyle("PrimaryButton");
        dialog.CloseButtonStyle = ConsoleStyle("CutButton");
        if (!string.IsNullOrEmpty(dialog.SecondaryButtonText)) dialog.SecondaryButtonStyle = ConsoleStyle("CutButton");
        var resources = dialog.Resources;
        resources["AccentButtonStyle"] = dialog.CloseButtonStyle;
        resources["AccentButtonForeground"] = Palette["InkBrush"];
        resources["AccentButtonBackground"] = Palette["ChipBrush"];
        resources["AccentButtonForegroundPointerOver"] = Palette["InkBrush"];
        resources["AccentButtonBackgroundPointerOver"] = Palette["ChipBrush"];
        resources["AccentButtonForegroundPressed"] = Palette["InkBrush"];
        resources["AccentButtonBackgroundPressed"] = Palette["ChipBrush"];
    }

    private void CloseDocumentReview()
    {
        documentReview?.Invalidate();
        documentReview = null;
        documentDialog?.Hide();
    }

    // The desktop dialogs also work elevated. Select a path only; never let the shell
    // test-create, replace or add a private file to Recent Items.
    private string? PickDocument(bool template, string? extension)
    {
        if (smoke) return smokeDocumentPicker?.Invoke(extension);
        using Forms.FileDialog picker = extension == null ? new Forms.OpenFileDialog
        {
            Title = template ? "选择本机 JSON 模板" : "选择本机完整配置",
            Filter = template ? "JSON 模板|*.json" : "配置文件|*.yaml;*.yml;*.json;*.conf|所有文件|*.*"
        } : new Forms.SaveFileDialog
        {
            Title = "选择本机私有目录并输入新文件名，不覆盖已有文件",
            Filter = $"转换结果 (*{extension})|*{extension}", DefaultExt = extension[1..],
            CheckWriteAccess = false, OverwritePrompt = false
        };
        picker.DereferenceLinks = false;
        picker.AddToRecent = false;
        picker.RestoreDirectory = true;
        var owner = new PickerOwner(WinRT.Interop.WindowNative.GetWindowHandle(this));
        pickingDocument = true;
        try { return picker.ShowDialog(owner) == Forms.DialogResult.OK ? picker.FileName : null; }
        finally { pickingDocument = false; }
    }

    private async void OpenTemplateReview(object sender, RoutedEventArgs e) => await ReviewDocument((Button)sender, template: true);
    private async void OpenProfileReview(object sender, RoutedEventArgs e) => await ReviewDocument((Button)sender, template: false);

    private async Task ReviewDocument(Button entry, bool template)
    {
        if (documentDialog != null || nodeDialog != null || quitting) return;
        var session = new ReviewedDocument();
        var body = new StackPanel { Spacing = 10 };
        body.Children.Add(new TextBlock { Text = template ? "// LOCAL TEMPLATE" : "// FULL PROFILE",
            Foreground = DestinationInk("subscriptions"), Style = ConsoleStyle("Eyebrow"), TextWrapping = TextWrapping.Wrap });
        void Guide(string text) => body.Children.Add(new TextBlock { Text = text, Style = ConsoleStyle("Caption") });
        ComboBox? from = null, to = null;
        if (template)
        {
            Guide("选择一份 UTF-8 JSON 模板（version: 1，最多 16 MiB）。由 artifact.kind 指定产物。\n" +
                  "规则集 rule-set：behavior 指定规则类型，format 选 text 或 json，rules 不带策略。\n" +
                  "模块 module：提供 name 和带策略的 rules，可附 hosts。\n" +
                  "订阅 subscription：提供策略组名 selector、本地列表 nodes（to: clash）和有序 rules，输出 Clash 配置。");
        }
        else
        {
            Guide("选择一份独立的 UTF-8 配置（最多 8 MiB）。逐项核对节点、策略组、规则、DNS 等设置。有损时不导出。");
            from = RecipeChoice("来源格式", ["Clash YAML", "Surge CONF", "sing-box JSON"]);
            to = RecipeChoice("目标格式", ["Clash YAML", "sing-box JSON"], 1);
            body.Children.Add(from);
            body.Children.Add(to);
        }
        Guide("只在本机处理，不联网、不应用。请在 5 分钟内确认并另存到非同步目录。");
        var choose = NodeCommand(template ? "选择模板并预览…" : "选择配置并预览…");
        body.Children.Add(choose);
        var report = new TextBlock { Style = ConsoleStyle("Reading") };
        AutomationProperties.SetLiveSetting(report, AutomationLiveSetting.Polite);
        body.Children.Add(report);
        const string permission = "我已核对结果，确认将可能含明文凭据的内容另存为本机私有新文件。";
        var consent = new CheckBox { Content = new TextBlock { Text = permission, TextWrapping = TextWrapping.Wrap },
            HorizontalAlignment = HorizontalAlignment.Stretch };
        AutomationProperties.SetName(consent, permission);
        body.Children.Add(consent);
        var dialog = new ContentDialog
        {
            Title = template ? "模板产物" : "完整配置转换", XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Content = new ScrollViewer { Content = body, HorizontalScrollMode = ScrollMode.Disabled },
            PrimaryButtonText = "另存…", CloseButtonText = "关闭", DefaultButton = ContentDialogButton.Close
        };
        StyleReviewActions(dialog);
        var expiry = new DispatcherTimer { Interval = ReviewedDocument.Lifetime };
        bool working = false;
        int generation = 0;
        bool Active() => documentReview == session;
        void Update()
        {
            if (from != null && to != null) from.IsEnabled = to.IsEnabled = !working;
            choose.IsEnabled = !working;
            consent.Visibility = Show(session.Preview != null);
            consent.IsEnabled = !working && session.Preview != null;
            dialog.IsPrimaryButtonEnabled = consent.IsEnabled && consent.IsChecked == true;
        }
        void Reset(string message = "")
        {
            expiry.Stop();
            generation++;
            session.Invalidate();
            consent.IsChecked = false;
            report.Text = message;
            Update();
        }
        expiry.Tick += (_, _) => Reset("审阅已过期，请重新选择文件并预览。");
        if (from != null && to != null)
        {
            from.SelectionChanged += (_, _) => Reset();
            to.SelectionChanged += (_, _) => Reset();
        }
        consent.Checked += (_, _) => Update();
        consent.Unchecked += (_, _) => { if (session.Preview != null) Reset("已取消确认，请重新预览。"); };
        async Task Run(bool save)
        {
            if (working || !Active()) return;
            var reviewed = session.Preview;
            if (save && (reviewed == null || consent.IsChecked != true)) return;
            working = true;
            if (!save) Reset();
            Update();
            int ticket = generation;
            bool Current() => Active() && generation == ticket;
            try
            {
                // Leave the button callback before the native picker starts its modal message loop.
                await Task.Yield();
                if (!Current()) return;
                var path = PickDocument(template, save ? reviewed!.Extension : null);
                if (!Current()) return;
                if (path == null) { Reset("已取消，请重新选择文件并预览。"); return; }
                if (save)
                {
                    report.Text = "正在核对并另存…";
                    await session.ExportAsync(consent.IsChecked == true, path);
                    if (Current()) Reset("已另存为私有新文件，未应用到当前配置。");
                }
                else
                {
                    report.Text = "正在本机核对…";
                    if (template) await session.PreviewTemplateAsync(path);
                    else
                    {
                        string source = from!.SelectedIndex switch { 0 => "clash", 1 => "surge", 2 => "singbox", _ => throw new InvalidOperationException() };
                        string target = to!.SelectedIndex switch { 0 => "clash", 1 => "singbox", _ => throw new InvalidOperationException() };
                        await session.PreviewProfileAsync(path, source, target);
                    }
                    if (!Current()) return;
                    report.Text = session.Preview!.ToString();
                    expiry.Start();
                }
            }
            catch (ReviewedDocument.Refusal error) { if (Current()) Reset(error.Message); }
            catch (OperationCanceledException) { if (Current()) Reset("操作已取消或超时，请重新预览。"); }
            catch (Exception error) when (BackupFailure(error) || error is System.Runtime.InteropServices.COMException or FormatException or OverflowException or NotSupportedException)
            { if (Current()) Reset("未能完成，请检查本机文件、目录权限和转换工具后重试。"); }
            finally
            {
                working = false;
                if (Active())
                {
                    Update();
                    if (consent.IsEnabled) consent.Focus(FocusState.Programmatic);
                    report.StartBringIntoView();
                }
            }
        }
        choose.Click += async (_, _) => await Run(save: false);
        dialog.PrimaryButtonClick += async (_, args) => { args.Cancel = true; await Run(save: true); };
        void Discard()
        {
            expiry.Stop();
            if (!Active()) return;
            documentReview = null;
            session.Invalidate();
        }
        dialog.Closing += (_, _) => Discard();
        documentReview = session;
        documentDialog = dialog;
        Update();
        try { await dialog.ShowAsync(); }
        catch (System.Runtime.InteropServices.COMException) { SubscriptionNotice.Text = "请先关闭其他对话框，再打开离线转换。"; }
        finally
        {
            Discard();
            documentDialog = null;
            if (entry.IsLoaded && AppWindow.IsVisible && !quitting && currentPage is "profiles" or "subscriptions")
                entry.Focus(FocusState.Programmatic);
        }
    }
}
