using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    // Only the shell picker is substituted during --ci-capture. The buttons, review,
    // private pipe and filesystem are the same ones used by an interactive session.
    private Func<string?, string?>? smokeDocumentPicker;

    private async Task ExerciseDocumentReviews(string theme, string commit, string output)
    {
        var folder = Directory.CreateTempSubdirectory();
        static void Check(bool valid)
        {
            if (!valid) throw new InvalidDataException("Unsafe document review or publication");
        }
        static async Task Until(Func<bool> ready)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            while (!ready()) await Task.Delay(16, deadline.Token);
        }
        async Task CheckAction(Button button, string foreground, string background)
        {
            AssertInk(button.Foreground, (Brush)Palette[foreground], "document command text");
            AssertInk(button.Background, (Brush)Palette[background], "document command fill");
            var ink = ((SolidColorBrush)button.Foreground).Color;
            var fill = ((SolidColorBrush)button.Background).Color;
            var frame = new RenderTargetBitmap();
            await frame.RenderAsync(button);
            var pixels = (await frame.GetPixelsAsync()).ToArray();
            // Ignore the cut, border and hatching: only glyphs can paint ink in this band.
            int w = frame.PixelWidth, h = frame.PixelHeight, rows = 0, painted = 0;
            for (int y = h / 4; y < 3 * h / 4; y++)
            {
                bool glyph = false;
                for (int x = w / 6; x < 5 * w / 6; x++)
                {
                    int i = 4 * (y * w + x);
                    if (pixels[i + 3] < 200) continue;
                    if (Math.Abs(pixels[i] - ink.B) < 55 && Math.Abs(pixels[i + 1] - ink.G) < 55 && Math.Abs(pixels[i + 2] - ink.R) < 55) glyph = true;
                    if (Math.Abs(pixels[i] - fill.B) < 40 && Math.Abs(pixels[i + 1] - fill.G) < 40 && Math.Abs(pixels[i + 2] - fill.R) < 40) painted++;
                }
                if (glyph) rows++;
            }
            Check(rows >= 5 * button.XamlRoot.RasterizationScale && painted > w * h / 6);
        }
        async Task Exercise(bool template)
        {
            string title = template ? "模板产物" : "完整配置转换";
            string source = Path.Combine(folder.FullName, template ? "hidden-input.json" : "hidden-input.yaml");
            string suffix = template ? ".yaml" : ".json";
            string target = Path.Combine(folder.FullName, "hidden-output" + suffix);
            await File.WriteAllTextAsync(source, template
                ? """{"version":1,"artifact":{"kind":"subscription","selector":"PrivateGroup","nodes":{"from":"uri-list","to":"clash","inputs":["socks5://reader:private-key@offline.test:1080#One"]},"rules":["MATCH,PrivateGroup"]}}"""
                : "proxies: [{name: One, type: socks5, server: offline.test, port: 1080, username: reader, password: private-key}]\nproxy-groups: [{name: PrivateGroup, type: select, proxies: [One]}]\nrules: ['MATCH,PrivateGroup']\n");
            var entry = DialogButton(SubscriptionPanel, title + "…") ?? throw new InvalidDataException("Missing document review entry");
            await ActivateReading(entry);
            var dialog = documentDialog ?? throw new InvalidDataException("Missing document review");
            await WaitForLayout(dialog);
            Button Command(string label) => DialogButton(dialog, label) ?? throw new InvalidDataException("Missing document command");
            var choose = Command(template ? "选择模板并预览…" : "选择配置并预览…");
            var save = Command("另存…");
            var close = Command("关闭");
            await WaitForLayout(choose);
            await WaitForLayout(save);
            var scroll = (ScrollViewer)dialog.Content;
            var form = (StackPanel)scroll.Content;
            var consent = form.Children.OfType<CheckBox>().Single();
            var report = form.Children.OfType<TextBlock>().Single(t => AutomationProperties.GetLiveSetting(t) == AutomationLiveSetting.Polite);
            var formats = form.Children.OfType<ComboBox>().ToArray();
            Check(Equals(dialog.Title, title) && dialog.ActualTheme == Surface.ActualTheme && dialog.DefaultButton == ContentDialogButton.Close &&
                documentReview is { Preview: null } && choose.IsEnabled && !save.IsEnabled && consent.Visibility == Visibility.Collapsed &&
                (template ? formats.Length == 0 : formats.Length == 2 && formats[0].Items.Contains("Surge CONF") &&
                    formats[0].Items.Contains("sing-box JSON") && formats[1].Items.Count == 2));
            string other = Path.Combine(folder.FullName, "alternate.json");
            smokeDocumentPicker = _ => other;
            if (template)
            {
                foreach (var (spec, label) in new[]
                {
                    ("""{"version":1,"artifact":{"kind":"rule-set","behavior":"domain","format":"json","rules":["offline.test"]}}""", "规则集"),
                    ("""{"version":1,"artifact":{"kind":"module","name":"PrivateGroup","rules":["DOMAIN,offline.test,REJECT"]}}""", "模块")
                })
                {
                    await File.WriteAllTextAsync(other, spec);
                    await InvokeReading(choose);
                    await Until(() => choose.IsEnabled);
                    Check(report.Text.StartsWith(label, StringComparison.Ordinal) && !save.IsEnabled && !report.Text.Contains("offline.test"));
                }
            }
            else
            {
                await File.WriteAllTextAsync(other, "mode: global\nrules: ['DOMAIN,offline.test,REJECT', 'MATCH,DIRECT']\n");
                await InvokeReading(choose);
                await Until(() => choose.IsEnabled);
                Check(report.Text.Contains("无法无损转换") && !report.Text.Contains("offline.test") && !save.IsEnabled && !consent.IsEnabled);
            }
            async Task Review()
            {
                smokeDocumentPicker = ext => ext == null ? source : throw new InvalidDataException("Unexpected output picker");
                await InvokeReading(choose);
                await Until(() => choose.IsEnabled);
                Check(documentReview?.Preview is { Rules: 1, Nodes: > 0 } preview && preview.Extension == suffix &&
                    (!template ? preview.Groups == 1 : preview.Type.Contains("订阅")) && report.Text == preview.ToString() &&
                    consent.Visibility == Visibility.Visible && consent.IsChecked == false && !save.IsEnabled && !File.Exists(target));
                Check(!new[] { "offline.test", "reader", "private-key", "PrivateGroup", "hidden-input", "hidden-output", folder.FullName, "revision" }
                    .Any(report.Text.Contains) && !System.Text.RegularExpressions.Regex.IsMatch(report.Text, "[a-f0-9]{64}"));
                await WaitForLayout(consent);
                Check(!report.IsTextTrimmed && report.ActualHeight > 0 && scroll.ScrollableWidth < 1);
                ((IToggleProvider)new CheckBoxAutomationPeer(consent)).Toggle();
                await Until(() => consent.IsChecked == true && save.IsEnabled);
                Check(!File.Exists(target));
            }
            await Review();
            await Capture(dialog, template ? "template-review" : "profile-conversion-review", theme, commit, output);
            Check(dialog.DefaultButton == ContentDialogButton.Close && close.IsEnabled && save.IsEnabled && dialog.IsPrimaryButtonEnabled);
            await CheckAction(save, "OnAccentBrush", "AccentBrush");
            await CheckAction(close, "InkBrush", "ChipBrush");
            Console.WriteLine($"document-action/{theme}: PASS {(template ? "artifact" : "profile")} consent, safe default and rendered command contrast");
            if (template)
            {
                smokeDocumentPicker = _ => null;
                await InvokeReading(save);
                await Until(() => choose.IsEnabled);
            }
            else
            {
                formats[1].SelectedIndex = 0;
                await Until(() => !save.IsEnabled);
                formats[1].SelectedIndex = 1;
            }
            Check(documentReview?.Preview == null && !save.IsEnabled && consent.IsChecked == false && !File.Exists(target));
            await Review();
            smokeDocumentPicker = ext => ext == suffix ? target : throw new InvalidDataException("Wrong output type");
            await InvokeReading(save);
            await Until(() => choose.IsEnabled);
            Check(documentReview?.Preview == null && !save.IsEnabled && !consent.IsEnabled && report.Text.Contains("已另存") &&
                File.Exists(target) && (await File.ReadAllTextAsync(target)).Contains("private-key"));
            File.Delete(target);
            await Review();
            if (template)
            {
                await InvokeReading(close);
            }
            else
            {
                // A late picker result after navigation must not publish the previously approved file.
                smokeDocumentPicker = _ => { SelectPage("overview"); return target; };
                await InvokeReading(save);
                await Until(() => documentDialog == null);
                Check(currentPage == "overview" && !File.Exists(target));
                SelectPage("subscriptions");
                await WaitForLayout(entry);
            }
            await Until(() => documentDialog == null);
            Check(documentReview == null && !File.Exists(target) && profilePath == null && subscriptions.Count == 0 &&
                currentPage == "subscriptions" && !runtime.Running && !guard.Active && entry.IsEnabled);
            Console.WriteLine((template ? "template-review/" : "profile-conversion-review/") + theme + ": PASS private review, revocation, one-shot export and return");
        }
        var original = AppWindow.Size;
        try
        {
            if (theme == "dark") await ResizeCaptureWindow(900, 760);
            await Exercise(template: true);
            await Exercise(template: false);
        }
        finally
        {
            smokeDocumentPicker = null;
            folder.Delete(recursive: true);
            if (theme == "dark") await ResizeCaptureWindow(original.Width, original.Height);
        }
    }
}
