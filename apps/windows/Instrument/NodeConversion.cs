using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using global::Windows.Storage.Pickers;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private ContentDialog? nodeDialog;
    private NodeListConversion? nodeConversion;

    private void CloseNodeConversion()
    {
        nodeConversion?.Clear();
        nodeConversion = null;
        nodeDialog?.Hide();
    }

    private async void OpenNodeConversion(object sender, RoutedEventArgs e)
    {
        if (nodeDialog != null || quitting) return;
        var conversion = new NodeListConversion();
        var window = WinRT.Interop.WindowNative.GetWindowHandle(this);
        var from = RecipeChoice("来源格式", ["URI 列表（含 Base64）", "Clash YAML", "Surge 节点列表", "sing-box JSON",
            "逐文件自动识别", "Quantumult X", "Loon"]);
        var to = new ComboBox { Header = "目标格式", HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[] { "Clash YAML", "sing-box JSON", "URI 列表", "Surge 列表", "Surge Mac", "Loon",
                "Quantumult X", "Surfboard", "Egern", "Shadowrocket", "Stash", "Clash.Meta / Mihomo", "JSON", "V2Ray / Base64" }, SelectedIndex = 0 };
        var sources = new ComboBox { Header = "来源顺序", HorizontalAlignment = HorizontalAlignment.Stretch };
        var add = NodeCommand("添加列表…");
        var clear = NodeCommand("清空");
        var up = NodeCommand("上移");
        var down = NodeCommand("下移");
        var remove = NodeCommand("移除");
        var filter = NodeField("只包含名称（可选正则）");
        var exclude = NodeField("排除名称（可选正则）");
        var recipePanel = new StackPanel { Spacing = 8 };
        var sort = new CheckBox { Content = "按节点名称排序" };
        var deduplicate = new CheckBox { Content = "去除完全相同的节点" };
        var options = new StackPanel { Spacing = 8, Children = {
            new TextBlock { Text = "// LOCAL FILES", Style = ConsoleStyle("Eyebrow"), Foreground = DestinationInk("subscriptions") },
            new TextBlock { Text = "仅在本机转换 UTF-8 节点列表，不联网、不应用。可多次添加，合计最多 8 MiB。", Style = ConsoleStyle("Caption") },
            from, NodeRow(add, clear), sources, NodeRow(up, down, remove), recipePanel, to, filter, exclude, sort, deduplicate
        } };
        var report = new TextBlock { Style = ConsoleStyle("Reading") };
        AutomationProperties.SetLiveSetting(report, AutomationLiveSetting.Polite);
        var name = NodeField("新文件名");
        name.Text = "ClashNext-Nodes";
        var consent = new CheckBox { Content = new TextBlock { Text = "我了解文件包含明文凭据，确认导出到本机新文件。", TextWrapping = TextWrapping.Wrap } };
        AutomationProperties.SetName(consent, "我了解文件包含明文凭据，确认导出到本机新文件。");
        var approval = new StackPanel { Spacing = 8, Children = { name, consent }, Visibility = Visibility.Collapsed };
        var content = new StackPanel { Spacing = 10, Children = { options, report, approval } };
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "节点转换",
            Content = new ScrollViewer { Content = content, HorizontalScrollMode = ScrollMode.Disabled },
            PrimaryButtonText = "预览", SecondaryButtonText = "导出…", CloseButtonText = "关闭",
            DefaultButton = ContentDialogButton.Close, PrimaryButtonStyle = ConsoleStyle("PrimaryButton"),
            SecondaryButtonStyle = ConsoleStyle("CutButton"), CloseButtonStyle = ConsoleStyle("CutButton")
        };
        Control[] fields = [from, to, add, sources, filter, exclude, deduplicate, name, consent];
        bool working = false;
        Action<bool>? updateRecipe = null;
        bool Active() => nodeConversion == conversion;
        void Update()
        {
            int index = sources.SelectedIndex;
            clear.IsEnabled = !working && conversion.Count > 0;
            remove.IsEnabled = !working && index >= 0;
            up.IsEnabled = !working && index > 0;
            down.IsEnabled = !working && index >= 0 && index + 1 < conversion.Count;
            foreach (var control in fields) control.IsEnabled = !working;
            sort.IsEnabled = !working && !conversion.RecipeEnabled;
            sort.Visibility = Show(!conversion.RecipeEnabled);
            updateRecipe?.Invoke(working);
            dialog.IsPrimaryButtonEnabled = !working && conversion.Count > 0;
            dialog.IsSecondaryButtonEnabled = !working && conversion.Preview != null && consent.IsChecked == true && !string.IsNullOrWhiteSpace(name.Text);
        }
        void Reset(string message = "")
        {
            conversion.Invalidate();
            consent.IsChecked = false;
            approval.Visibility = Visibility.Collapsed;
            report.Text = message;
            Update();
        }
        void ListSources(int selected)
        {
            sources.ItemsSource = Enumerable.Range(0, conversion.Count).Select(i => $"来源 {i + 1}  /  {conversion.SourceBytes(i)} 字节").ToArray();
            sources.SelectedIndex = Math.Min(selected, conversion.Count - 1);
            sources.Visibility = Show(conversion.Count > 0);
            Update();
        }
        async Task Run(string message, Func<Task> action)
        {
            if (working || !Active()) return;
            working = true;
            report.Text = message;
            Update();
            try { await action(); }
            catch (NodeListConversion.Refusal error) { Reset(error.Message); }
            catch (OperationCanceledException) { Reset("操作已取消或超时，请重新预览。"); }
            catch (Exception error) when (BackupFailure(error) || error is System.Runtime.InteropServices.COMException or FormatException or OverflowException)
            { Reset("操作未完成，请检查本机文件、目录权限和转换工具后重试。"); }
            finally
            {
                working = false;
                if (Active())
                {
                    Update();
                    if (conversion.Preview == null) report.StartBringIntoView();
                    else consent.StartBringIntoView();
                }
            }
        }
        updateRecipe = BuildRecipeEditor(recipePanel, conversion, window, Reset, Run);
        from.SelectionChanged += (_, _) => Reset();
        to.SelectionChanged += (_, _) => Reset();
        filter.TextChanging += (_, _) => Reset();
        exclude.TextChanging += (_, _) => Reset();
        sort.Checked += (_, _) => Reset();
        sort.Unchecked += (_, _) => Reset();
        deduplicate.Checked += (_, _) => Reset();
        deduplicate.Unchecked += (_, _) => Reset();
        consent.Checked += (_, _) => Update();
        consent.Unchecked += (_, _) => { if (conversion.Preview != null) Reset("已取消确认，请重新预览。"); };
        name.TextChanging += (_, _) => Update();
        sources.SelectionChanged += (_, _) => Update();
        clear.Click += (_, _) => { conversion.ClearSources(); Reset(); ListSources(-1); };
        remove.Click += (_, _) =>
        {
            int index = sources.SelectedIndex;
            conversion.Remove(index);
            Reset(); ListSources(index);
        };
        void Move(int offset)
        {
            int index = sources.SelectedIndex;
            conversion.Move(index, index + offset);
            Reset(); ListSources(index + offset);
        }
        up.Click += (_, _) => Move(-1);
        down.Click += (_, _) => Move(1);
        add.Click += async (_, _) => await Run("正在选择本地文件…", async () =>
        {
            Reset("请选择 UTF-8 节点列表。");
            IEnumerable<string> paths;
            if (smoke) paths = smokeNodeFiles;
            else
            {
                var picker = new FileOpenPicker();
                WinRT.Interop.InitializeWithWindow.Initialize(picker, window);
                picker.FileTypeFilter.Add("*");
                var files = await picker.PickMultipleFilesAsync();
                if (!Active()) return;
                paths = files.Select(file => file.Path);
            }
            int before = conversion.Count;
            try
            {
                foreach (var path in paths) await conversion.AppendAsync(path);
                int added = conversion.Count - before;
                if (added == 0) { Reset("已取消添加，请重新预览。"); return; }
                report.Text = $"已添加 {added} 份列表。请核对顺序后预览。";
            }
            finally { if (Active() && conversion.Count != before) ListSources(conversion.Count - 1); }
        });
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            await Run("正在本机预览…", async () =>
            {
                Reset("正在本机预览…");
                string source = from.SelectedIndex switch
                {
                    0 => "uri-list", 1 => "clash", 2 => "surge-list", 3 => "singbox", 4 => "auto", 5 => "qx", 6 => "loon",
                    _ => throw new InvalidOperationException()
                };
                var target = to.SelectedIndex switch
                {
                    0 => "clash", 1 => "singbox", 2 => "uri-list", 3 => "surge-list", 4 => "surge-mac", 5 => "loon",
                    6 => "qx", 7 => "surfboard", 8 => "egern", 9 => "shadowrocket", 10 => "stash", 11 => "mihomo",
                    12 => "json", 13 => "v2ray", _ => throw new InvalidOperationException()
                };
                await conversion.PreviewAsync(source, target, filter.Text, exclude.Text,
                    sort.IsChecked == true, deduplicate.IsChecked == true);
                report.Text = conversion.Preview!.ToString();
                name.Header = $"新文件名（自动添加 {NodeListConversion.Suffix(target)}）";
                approval.Visibility = Visibility.Visible;
            });
        };
        dialog.SecondaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            if (consent.IsChecked != true || conversion.Preview == null) return;
            await Run("请选择本机保存目录…", async () =>
            {
                var picker = new FolderPicker();
                WinRT.Interop.InitializeWithWindow.Initialize(picker, window);
                picker.FileTypeFilter.Add("*");
                var folder = await picker.PickSingleFolderAsync();
                if (!Active()) return;
                report.Text = "正在核对并导出…";
                await conversion.ExportAsync(consent.IsChecked == true, folder?.Path, name.Text);
                Reset(folder == null ? "已取消导出，请重新预览。" : "已新建节点文件，未应用到当前配置。");
            });
        };
        void Discard()
        {
            if (!Active()) return;
            nodeConversion = null;
            conversion.Clear();
            updateRecipe = null;
            recipePanel.Children.Clear();
            filter.Text = exclude.Text = "";
        }
        dialog.Closing += (_, _) => Discard();
        nodeConversion = conversion;
        nodeDialog = dialog;
        ListSources(-1);
        try { await dialog.ShowAsync(); }
        catch (System.Runtime.InteropServices.COMException) { SubscriptionNotice.Text = "请先关闭其他对话框，再打开节点转换。"; }
        finally { Discard(); nodeDialog = null; }
    }
}
