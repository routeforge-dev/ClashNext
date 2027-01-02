using System;
using System.Linq;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using global::Windows.Storage.Pickers;
using Step = ClashNext.Windows.NodeListConversion.Step;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private static TextBox NodeField(string label) => new()
    { Header = label, IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };

    private static Button NodeCommand(string text) => new() { Content = text, Style = ConsoleStyle("CutButton") };

    private static StackPanel NodeRow(params FrameworkElement[] items)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        foreach (var item in items) row.Children.Add(item);
        return row;
    }

    private static ComboBox RecipeChoice(string label, string[] items, int selected = 0) => new()
    {
        Header = label, HorizontalAlignment = HorizontalAlignment.Stretch, ItemsSource = items, SelectedIndex = selected
    };

    // Build only the selected step's fields. The session retains unfinished values across reordering.
    private static void ShowStep(StackPanel fields, Step step, Action<Step> changed)
    {
        void Edit(Step next)
        {
            if (next == step) return;
            step = next;
            changed(next);
        }
        void Text(string label, string value, Func<string, Step> edit, bool lines = false)
        {
            var box = NodeField(label);
            box.AcceptsReturn = lines;
            if (lines) { box.MinHeight = 84; box.MaxHeight = 180; }
            box.Text = value;
            box.TextChanging += (_, _) => Edit(edit(box.Text));
            fields.Children.Add(box);
        }
        void Choice(string label, string[] items, int selected, Func<int, Step> edit)
        {
            var box = RecipeChoice(label, items, selected);
            box.SelectionChanged += (_, _) => { if (box.SelectedIndex >= 0) Edit(edit(box.SelectedIndex)); };
            fields.Children.Add(box);
        }
        void Hint(string text) => fields.Children.Add(new TextBlock { Text = text, Style = ConsoleStyle("Caption") });
        void Flag(string label, bool? value, Func<bool?, Step> edit, bool setting = false) =>
            Choice(label, setting ? ["不更改", "开启", "关闭"] : ["不限", "是", "否"],
                value switch { true => 1, false => 2, _ => 0 }, index => edit(index == 0 ? null : index == 1));

        switch (step.Op)
        {
            case "keep": case "remove": case "set":
                Hint("至少选一个条件。填写的条件须同时满足。");
                Text("名称正则", step.Name, v => step with { Name = v });
                Text("协议标记（英文逗号分隔，如 SS,SOCKS5）", step.Protocols, v => step with { Protocols = v });
                Text("地区代码（英文逗号分隔）", step.Regions, v => step with { Regions = v });
                Hint($"{Step.RegionCodes}（不分大小写）\n仅匹配名称中唯一可辨的地区，不代表实际出口。");
                Flag("端点格式有效", step.EndpointValid, v => step with { EndpointValid = v });
                Hint("只检查 IP 地址或主机名和端口格式，不联网测试可达性。");
                Text("最小端口（含）", step.MinPort, v => step with { MinPort = v });
                Text("最大端口（含）", step.MaxPort, v => step with { MaxPort = v });
                Text("来源序号（从 1 开始）", step.Source, v => step with { Source = v });
                Flag("地址是 IPv6 字面量", step.Ipv6, v => step with { Ipv6 = v });
                Flag("匹配 TLS 已开启", step.Tls, v => step with { Tls = v });
                Flag("匹配 UDP 已开启", step.Udp, v => step with { Udp = v });
                if (step.Op == "set")
                {
                    Flag("设置 UDP", step.SetUdp, v => step with { SetUdp = v }, true);
                    Flag("设置 TFO", step.SetTfo, v => step with { SetTfo = v }, true);
                }
                break;
            case "flag":
                Choice("名称开头的旗帜", ["添加", "移除"], step.Remove ? 1 : 0, i => step with { Remove = i == 1 });
                Hint("仅按名称中唯一可辨的地区处理，不重复添加，也不测量实际出口。");
                break;
            case "deduplicate":
                Choice("保留节点", ["首个", "末个"], step.KeepLast ? 1 : 0, i => step with { KeepLast = i == 1 });
                Hint("仅合并除名称外配置完全相同的节点。凭据、TLS 或前置代理不同的节点分别保留。");
                break;
            case "prefix": case "suffix":
                Text(step.Op == "prefix" ? "前缀文本" : "后缀文本", step.Text, v => step with { Text = v });
                break;
            case "rename":
                Text("查找名称（正则）", step.Pattern, v => step with { Pattern = v });
                Text("替换为（原样替换，留空即删除匹配文本）", step.Replacement, v => step with { Replacement = v });
                break;
            case "priority":
                Text("优先匹配名称（每行一个正则，首行最优先，最多 16 行）", step.Patterns, v => step with { Patterns = v }, true);
                break;
            case "sort":
                string[] keys = ["name", "protocol", "port", "source"];
                Choice("排序字段", ["节点名称", "协议标记", "端口", "来源顺序"], Array.IndexOf(keys, step.By), i => step with { By = keys[i] });
                Choice("顺序", ["升序", "降序"], step.Descending ? 1 : 0, i => step with { Descending = i == 1 });
                break;
        }
    }

    private Action<bool> BuildRecipeEditor(StackPanel panel, NodeListConversion session, IntPtr window,
        Action<string> reset, Func<string, Func<Task>, Task> run)
    {
        var toggle = NodeCommand("处理链");
        var status = new TextBlock { Style = ConsoleStyle("Reading"), VerticalAlignment = VerticalAlignment.Center };
        var enabled = new CheckBox { Content = "启用处理链" };
        var operations = Step.Operations.Keys.ToArray();
        var operation = RecipeChoice("内置操作", operations.Select(op => Step.Operations[op]).ToArray());
        var add = NodeCommand("添加步骤");
        var clear = NodeCommand("清空处理链");
        var order = new ComboBox { Header = "步骤顺序（选择编辑）", HorizontalAlignment = HorizontalAlignment.Stretch };
        var up = NodeCommand("向上移");
        var down = NodeCommand("向下移");
        var remove = NodeCommand("删除步骤");
        var fields = new StackPanel { Spacing = 8 };
        var selected = new StackPanel { Spacing = 8, Children = { order, NodeRow(up, down, remove), fields } };
        var fileName = NodeField("处理链新文件名（自动添加 .json）");
        fileName.Text = "ClashNext-Steps";
        var save = NodeCommand("另存处理链…");
        var load = NodeCommand("加载处理链…");
        var body = new StackPanel { Visibility = Visibility.Collapsed, Spacing = 8, Children = {
            new TextBlock { Text = "// LOCAL STEPS", Style = ConsoleStyle("Eyebrow"), Foreground = DestinationInk("subscriptions") },
            new TextBlock { Style = ConsoleStyle("Caption"), Text = "合并筛选后依次执行，最多 32 步。启用时只按链内步骤排序。正则与执行结果在预览时检查。" },
            enabled, operation, NodeRow(add, clear), selected,
            new TextBlock { Style = ConsoleStyle("Caption"), Text = "仅保存步骤和条件，限 64 KiB。请选择本机私有目录，勿填写凭据。加载会替换并启用当前处理链。" },
            fileName, NodeRow(save, load)
        } };
        panel.Children.Add(NodeRow(toggle, status));
        panel.Children.Add(body);
        bool refreshing = false;
        bool busy = false;
        void Update(bool working)
        {
            busy = working;
            int index = order.SelectedIndex, count = session.StepCount;
            toggle.IsEnabled = operation.IsEnabled = order.IsEnabled = fileName.IsEnabled = load.IsEnabled = !working;
            enabled.IsEnabled = clear.IsEnabled = !working && count > 0;
            save.IsEnabled = !working && count > 0 && !string.IsNullOrWhiteSpace(fileName.Text);
            add.IsEnabled = !working && count < NodeListConversion.StepLimit && operation.SelectedIndex >= 0;
            up.IsEnabled = !working && index > 0;
            down.IsEnabled = !working && index >= 0 && index + 1 < count;
            remove.IsEnabled = !working && index >= 0;
            foreach (var control in fields.Children.OfType<Control>()) control.IsEnabled = !working;
        }
        void Status()
        {
            status.Text = session.StepCount == 0 ? "未添加" : $"{(session.RecipeEnabled ? "启用" : "停用")} / {session.StepCount} 步";
            AutomationProperties.SetHelpText(toggle, status.Text + (body.Visibility == Visibility.Visible ? "，收起编辑区" : "，展开编辑区"));
        }
        void Select()
        {
            fields.Children.Clear();
            int index = order.SelectedIndex;
            if (index >= 0) ShowStep(fields, session.StepAt(index), step =>
            {
                session.EditStep(index, step);
                reset("");
            });
            Update(busy);
        }
        void Refresh(int index)
        {
            refreshing = true;
            enabled.IsChecked = session.RecipeEnabled;
            selected.Visibility = Show(session.StepCount > 0);
            order.ItemsSource = Enumerable.Range(0, session.StepCount).Select(i => $"{i + 1:00}  /  {session.StepAt(i)}").ToArray();
            order.SelectedIndex = Math.Min(index, session.StepCount - 1);
            refreshing = false;
            Select();
            Status();
            reset("");
        }
        toggle.Click += (_, _) => { body.Visibility = Show(body.Visibility != Visibility.Visible); Status(); };
        void Enable(object sender, RoutedEventArgs args)
        {
            if (refreshing) return;
            session.EnableRecipe(enabled.IsChecked == true);
            Status();
            reset("");
        }
        enabled.Checked += Enable;
        enabled.Unchecked += Enable;
        order.SelectionChanged += (_, _) => { if (!refreshing) Select(); };
        operation.SelectionChanged += (_, _) => Update(busy);
        fileName.TextChanging += (_, _) => Update(busy);
        add.Click += (_, _) => { session.AddStep(operations[operation.SelectedIndex]); Refresh(session.StepCount - 1); };
        clear.Click += (_, _) => { session.ClearRecipe(); Refresh(-1); };
        remove.Click += (_, _) => { int index = order.SelectedIndex; session.RemoveStep(index); Refresh(index); };
        void Move(int offset)
        {
            int index = order.SelectedIndex;
            session.MoveStep(index, index + offset);
            Refresh(index + offset);
        }
        up.Click += (_, _) => Move(-1);
        down.Click += (_, _) => Move(1);
        save.Click += async (_, _) => await run("正在选择处理链目录…", async () =>
        {
            reset("请选择本机私有目录。");
            var picker = new FolderPicker();
            WinRT.Interop.InitializeWithWindow.Initialize(picker, window);
            picker.FileTypeFilter.Add("*");
            var folder = await picker.PickSingleFolderAsync();
            if (nodeConversion != session) return;
            if (folder == null) { reset("已取消保存处理链。"); return; }
            await session.SaveRecipeAsync(folder.Path, fileName.Text);
            reset("处理链已另存为当前用户的本机新文件。请预览后再导出节点。");
        });
        load.Click += async (_, _) => await run("正在选择处理链…", async () =>
        {
            reset("请选择本机处理链文件。");
            var picker = new FileOpenPicker();
            WinRT.Interop.InitializeWithWindow.Initialize(picker, window);
            picker.FileTypeFilter.Add(".json");
            var file = await picker.PickSingleFileAsync();
            if (nodeConversion != session) return;
            if (file == null) { reset("已取消加载处理链。"); return; }
            await session.LoadRecipeAsync(file.Path);
            if (nodeConversion != session) return;
            Refresh(0);
            reset($"已加载并启用 {session.StepCount} 步。请核对顺序并预览。");
        });
        selected.Visibility = Visibility.Collapsed;
        Status();
        return Update;
    }
}
