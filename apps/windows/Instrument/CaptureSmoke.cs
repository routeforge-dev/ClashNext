using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using global::Windows.Graphics.Imaging;
using global::Windows.Storage.Streams;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private async Task CaptureSmoke()
    {
        var args = Environment.GetCommandLineArgs();
        try
        {
            var (theme, commit, output) = (args[3], args[4], args[5]);
            if (!Regex.IsMatch(commit, "^[0-9a-f]{40}$")) throw new ArgumentException();
            Surface.RequestedTheme = tray.Root.RequestedTheme = theme switch
            {
                "light" => ElementTheme.Light, "dark" => ElementTheme.Dark, _ => throw new ArgumentException()
            };
            await PickProfile(args[2]);
            await ExerciseSourceEdit(args[2]);
            await ExerciseSubscriptionSelections(args[2]);
            await ExerciseManagedCopy(args[2]);
            await ExerciseManagedSelections();
            var original = await ReadSource();
            await ExerciseDnsSettings();
            var check = await ComposeDns(ManagedPath, dns.Encode());
            if (dns.Ipv6 != false || DnsDirty || await ReadSource() != original || check.Revision == managedBase)
                throw new InvalidDataException("DNS override changed the reviewed source or was ignored");
            await ExerciseDnsQueries();
            if (DnsSave.IsEnabled || DnsUpstream.IsEnabled || DnsClear.IsEnabled || DnsExcludeSimple.IsEnabled ||
                !DnsStatus.Text.Contains("已生效") || dnsSummary != check.Summary)
                throw new InvalidDataException("Live DNS editing allowed or revision mismatch");
            await SwitchMode("direct");
            if (HeroMode.Text != "DIRECT" || !QuickSaveMode.IsEnabled || dns.Mode != null ||
                (string?)Modes.SelectedItem != "direct") throw new InvalidDataException("Temporary shortcut state mismatch");
            await SwitchMode("direct", persist: true);
            await SwitchMode("rule");
            if (HeroMode.Text != "RULE" || dns.Mode != "direct" || dns.Ipv6 != false || DnsDirty ||
                !ModeReading.Text.Contains("direct") || !QuickState.Text.Contains("direct"))
                throw new InvalidDataException("Saved and live modes must remain distinct");
            var versions = await Tool("profile", "revisions", "--state-dir", ManagedDirectory);
            if ((string?)versions["last_applied"] != managedBase || managedBase == null)
                throw new InvalidDataException("Missing managed startup checkpoint");
            try { await ReadSource(); throw new InvalidDataException("Live editing allowed"); }
            catch (InvalidOperationException) { }
            if (!WinRT.Interop.WindowNative.GetWindowHandle(this).Equals(IntPtr.Zero) && sample != null)
            {
                Target.Text = "localhost";
                Route.Text = ClashNext.Windows.Presentation.Trace(await runtime.Trace(Target.Text));
                if (!Route.Text.Contains("direct") || !Status.Text.Contains("监听中")) throw new InvalidDataException();
                await SampleLoopbackTraffic();
                await Capture(Surface, "console", theme, commit, output);
                tray.ShowAtTray();
                await Capture(tray.Root, "flyout", theme, commit, output);
                tray.AppWindow.Hide();
                AppWindow.Resize(new global::Windows.Graphics.SizeInt32(500, 720));
                for (int i = 0; i < 30 && Grid.GetRow(ExitCard) != 3; i++) await Task.Delay(100);
                if (Grid.GetRow(ExitCard) != 3) throw new InvalidDataException("Compact dashboard did not reflow");
                await Capture(Surface, "compact", theme, commit, output);
            }
            else throw new InvalidOperationException();
        }
        catch (Exception error) { Console.Error.WriteLine(error); Environment.ExitCode = 1; }
        finally { runtime.Dispose(); ClearSubscription(); DisposeTrayIcon(); quitting = true; Application.Current.Exit(); }
    }

    private async Task StartSelectionFixture()
    {
        await StartVerified(true);
        // GLOBAL precedes profile groups. MATCH in this fixture targets Local.
        Groups.SelectedItem = Groups.Items.OfType<Choice>().Single(group => group.Key == "Local");
    }

    private async Task ExpectMember(string key)
    {
        if (!SaveMemberButton.IsEnabled || ClearMembersButton.IsEnabled)
            throw new InvalidDataException("Unexpected online selection controls");
        if (Groups.SelectedItem is not Choice { Key: "Local" } || Members.SelectedItem is not Choice member || member.Key != key)
            throw new InvalidDataException($"Local group did not display {key}");
        if ((string?)(await runtime.Trace("localhost"))["final_action"] != key.ToLowerInvariant())
            throw new InvalidDataException($"Live rule did not route to {key}");
    }

    private async Task PinMember(string key)
    {
        Members.SelectedItem = Members.Items.OfType<Choice>().Single(member => member.Key == key);
        await SaveSelectedMember();
        if (!SelectionNote.Text.Contains("已保存")) throw new InvalidDataException("Selection not confirmed");
        await ExpectMember(key);
    }

    private async Task ExerciseSubscriptionSelections(string fixture)
    {
        OpenPage(1);
        string source = await ReadSource();
        async Task Import(string account, string body)
        {
            var cache = CachePath("yaml");
            await File.WriteAllTextAsync(cache, body, StrictUtf8);
            var address = new Uri("https://subscription.invalid/profile?account=" + account);
            if (!await Preview(cache, owned: true, confirm: _ => Task.FromResult(true), subscription: address))
                throw new InvalidDataException("Subscription not adopted");
        }
        await Import("first", source);
        await StartSelectionFixture();
        await PinMember("REJECT");
        var file = Directory.EnumerateFiles(smokeDirectory, "selection-*.json").Single();
        var saved = await File.ReadAllBytesAsync(file);
        await File.WriteAllTextAsync(file, "{");
        Members.SelectedItem = Members.Items.OfType<Choice>().Single(member => member.Key == "DIRECT");
        await SaveSelectedMember();
        if (!SelectionNote.Text.Contains("未能确认") || SelectionNote.Text.Contains("已保存") ||
            await File.ReadAllTextAsync(file) != "{") throw new InvalidDataException("Failed save reported success or replaced broken data");
        await File.WriteAllBytesAsync(file, saved);
        await ExpectMember("REJECT");
        await TrayMember("Local", "DIRECT");
        await ExpectMember("DIRECT");
        await StopConnection();

        if (!await PreviewEdit(source, source + "\n# edit\n", _ => Task.FromResult(true)))
            throw new InvalidDataException("Subscription edit not adopted");
        await StartSelectionFixture();
        await ExpectMember("DIRECT");
        await PinMember("DIRECT");
        await StopConnection();
        var refreshed = source + "\n# refresh\n";
        await Import("first", refreshed);
        await StartSelectionFixture();
        await ExpectMember("REJECT");
        await StopConnection();
        await Import("second", refreshed);
        await StartSelectionFixture();
        await ExpectMember("DIRECT");
        await StopConnection();
        await Import("first", refreshed.Replace("DIRECT, REJECT", "DIRECT"));
        try { await StartVerified(true); throw new InvalidDataException("Unavailable saved member silently ignored"); }
        catch (EndOfStreamException) { }
        await ClearSelectedMembers(() => Task.FromResult(true));
        if (!SelectionNote.Text.Contains("已清除")) throw new InvalidDataException("Could not clear unavailable member offline");
        await StartSelectionFixture();
        await ExpectMember("DIRECT");
        await StopConnection();
        if (!await Preview(fixture, confirm: _ => Task.FromResult(true))) throw new InvalidDataException("Fixture not restored");
    }

    private async Task ExerciseManagedSelections()
    {
        var original = await ReadSource();
        await StartSelectionFixture();
        await PinMember("REJECT");
        await StopConnection();
        if (!ClearMembersButton.IsEnabled || SaveMemberButton.IsEnabled) throw new InvalidDataException("Offline selection controls");

        // Change the profile between the offline review and the destructive action.
        await ClearSelectedMembers(async () =>
        {
            await File.WriteAllTextAsync(ManagedPath, original + "\n# different source\n", StrictUtf8);
            return true;
        });
        if (!SelectionNote.Text.Contains("未确认")) throw new InvalidDataException("Cleared across profile replacement");
        bool prompted = false;
        await ClearSelectedMembers(() => Task.FromResult(prompted = true));
        if (prompted || !SelectionNote.Text.Contains("配置已变化")) throw new InvalidDataException("Unreviewed source reached confirmation");
        if (!await Preview(ManagedPath, confirm: _ => Task.FromResult(true))) throw new InvalidDataException();
        await StartSelectionFixture();
        await ExpectMember("DIRECT");
        await StopConnection();
        await File.WriteAllTextAsync(ManagedPath, original, StrictUtf8);
        if (!await Preview(ManagedPath, confirm: _ => Task.FromResult(true))) throw new InvalidDataException();

        // Seed a committed updater slot in the isolated store and exercise --rule-state-dir.
        var rules = Directory.CreateDirectory(Path.Combine(smokeDirectory, "Rules")).FullName;
        await Tool("rules", "compile", "--profile", ManagedPath, "--output", Path.Combine(rules, "slot-a.cnrb"));
        await File.WriteAllTextAsync(Path.Combine(rules, "active-slot"), "A", StrictUtf8);
        File.Create(Path.Combine(rules, "update.lock")).Dispose();
        ruleStore = rules;
        await StartSelectionFixture();
        await ExpectMember("REJECT");
        await PinMember("DIRECT");
        await StopConnection();
        await ClearSelectedMembers(async () =>
        {
            using var writer = new ClashNext.Windows.Runtime();
            await writer.Start(ManagedPath, sandbox: true, port: 0, settingsFile: DnsFile, selections: selections);
            await writer.Select("Local", "REJECT", persist: true);
            return true;
        });
        if (!SelectionNote.Text.Contains("未确认")) throw new InvalidDataException("Concurrent selection lost");
        await ClearSelectedMembers(() => Task.FromResult(false));
        await StartSelectionFixture();
        await ExpectMember("REJECT");
        await StopConnection();
        await ClearSelectedMembers(() => Task.FromResult(true));
        if (!SelectionNote.Text.Contains("已清除") || !await Preview(ManagedPath, confirm: _ => Task.FromResult(true)))
            throw new InvalidDataException("Explicit clear not confirmed");
        await StartSelectionFixture();
        await ExpectMember("DIRECT");
        await StopConnection();
    }
    private async Task ExerciseDnsSettings()
    {
        OpenPage(5);
        PaintControls();
        if (SettingsPage.Visibility != Visibility.Visible || !DnsField.IsEnabled || DnsListen.IsChecked == true)
            throw new InvalidDataException("DNS settings not ready");
        await CommitDns("dns.ipv6", "false");
        await CommitDns("dns.x-clashnext-exclude-simple-hostnames", "false");
        await CommitDns("dns.enhanced-mode", "fake-ip");
        LoadDns();
        PaintControls();
        if (DnsIpv6.SelectedIndex != 2 || NodeIpv6.SelectedIndex != 0 || DnsExcludeSimple.SelectedIndex != 2 ||
            DnsEnhanced.SelectedIndex != 1 || DnsEnable.SelectedIndex != 0)
            throw new InvalidDataException("DNS choices lost provenance");

        void Select(string key) => DnsField.SelectedItem = DnsField.Items.OfType<ComboBoxItem>().Single(item => (string)item.Tag == key);
        foreach (var (key, value) in new[]
        {
            ("dns.nameserver", "127.0.0.1:5353"), ("dns.direct-nameserver", "127.0.0.1:5354"),
            ("dns.default-nameserver", "127.0.0.1:5355"), ("dns.nameserver-policy", "{\"policy.test\":\"127.0.0.1:5356\"}"),
            ("hosts", "{\"override.test\":\"192.0.2.45\"}"), ("dns.fake-ip-range", "198.18.0.0/16"),
            ("dns.fake-ip-range6", "fd00::/64"), ("dns.fake-ip-filter", "*.example.org"), ("dns.listen", "[::1]:1053")
        })
        {
            Select(key);
            if (!DnsOrigin.Text.Contains("跟随订阅") || DnsClear.IsEnabled || DnsUpstream.Text.Length != 0)
                throw new InvalidDataException("Inherited DNS field prefilled");
            DnsUpstream.Text = value;
            if (!DnsSave.IsEnabled || DnsEnable.IsEnabled || DnsField.IsEnabled || Run.IsEnabled)
                throw new InvalidDataException("DNS draft not isolated");
            await CommitDns(DnsKey, DnsUpstream.Text);
            if (DnsDirty || !DnsClear.IsEnabled || DnsUpstream.Text != value || !DnsNote.Text.Contains("待重连") ||
                DnsListen.IsChecked == true || runtime.Running || !dns.Matches(DnsFile))
                throw new InvalidDataException($"DNS setting not confirmed: {key}");
        }
        await CommitDns(DnsKey, null);
        if (DnsClear.IsEnabled || DnsUpstream.Text != "" || !DnsOrigin.Text.Contains("跟随订阅") ||
            dns.Contains("dns.listen") || dns.Ipv6 != false || dns.Read("dns.direct-nameserver") != "127.0.0.1:5354")
            throw new InvalidDataException("Inheriting listener changed unrelated keys");
        var preserved = await File.ReadAllBytesAsync(DnsFile);
        foreach (var (key, invalid) in new[]
        {
            ("dns.listen", "0.0.0.0:1053"), ("dns.fake-ip-range6", "198.18.0.0/16"),
            ("hosts", "{\"a.test\":\"192.0.2.1\",\"a.test\":\"192.0.2.2\"}"), ("dns.direct-nameserver", "bad://127.0.0.1")
        })
        {
            Select(key);
            DnsUpstream.Text = invalid;
            await CommitDns(DnsKey, DnsUpstream.Text);
            if (!DnsDirty || Run.IsEnabled || !preserved.SequenceEqual(await File.ReadAllBytesAsync(DnsFile)))
                throw new InvalidDataException("Invalid DNS draft committed");
            LoadDns();
            PaintControls();
        }
        Select("dns.fake-ip-filter");
        DnsUpstream.Text = "*.changed.test";
        var external = dns.Edit("dns.x-clashnext-exclude-simple-hostnames", null);
        await File.WriteAllBytesAsync(DnsFile, external.Encode());
        await CommitDns(DnsKey, DnsUpstream.Text);
        if (!DnsNote.Text.Contains("冲突") || !DnsDirty || !external.Matches(DnsFile))
            throw new InvalidDataException("Stale DNS edit replaced external settings");
        LoadDns();
        PaintControls();
        if (DnsExcludeSimple.SelectedIndex != 0 || DnsUpstream.Text != "*.example.org" || !Run.IsEnabled)
            throw new InvalidDataException("External DNS changes not reread");
    }

    private async Task ExerciseDnsQueries()
    {
        OpenPage(4);
        DnsName.Text = "cached.example";
        if (Advanced.Visibility != Visibility.Visible || DnsQueryButton.IsEnabled || !DnsAnswer.Text.Contains("未启动"))
            throw new InvalidDataException("Offline DNS state missing");
        await StartVerified(true);
        if (DnsQueryButton.IsEnabled || !DnsAnswer.Text.Contains("DNS 不可用") || !DnsStatus.Text.Contains("未启用 DNS"))
            throw new InvalidDataException("Missing resolver confused with stopped runtime");
        await StopConnection();
        if (!DnsListen.IsEnabled) throw new InvalidDataException("Cannot opt into DNS while disconnected");
        DnsListen.IsChecked = true;
        await StartVerified(true);
        if (!DnsQueryButton.IsEnabled || DnsListen.IsEnabled) throw new InvalidDataException("Live DNS controls unavailable");
        DnsName.Text = "override.test";
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("192.0.2.45") || !DnsAnswer.Text.Contains("本地记录"))
            throw new InvalidDataException("Saved host override not applied on connection");
        DnsName.Text = "cached.example";
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("192.0.2.44") || !DnsAnswer.Text.Contains("本地记录") || !DnsAnswer.Text.Contains("TTL —"))
            throw new InvalidDataException("Local DNS result missing");
        DnsKind.SelectedIndex = 1;
        if (DnsAnswer.Text.Contains("192.0.2.44")) throw new InvalidDataException("Stale DNS family result");
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("禁用 AAAA")) throw new InvalidDataException("DNS IPv6 preference ignored");
        DnsKind.SelectedIndex = 2;
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("查询无效")) throw new InvalidDataException("Invalid Fake-IP accepted");
        DnsName.Text = "198.18.0.42";
        await RunDnsQuery();
        if (!DnsAnswer.Text.Contains("没有此映射")) throw new InvalidDataException("Reverse miss not reported");
        OpenPage(0);
    }

    private async Task ExerciseManagedCopy(string fixture)
    {
        var source = await ReadSource();
        if (await SaveManagedCopy(_ => Task.FromResult(false)) || File.Exists(ManagedPath))
            throw new InvalidDataException("Cancelled save created a profile");
        if (!await SaveManagedCopy(_ => Task.FromResult(true)) || profilePath != ManagedPath || await ReadSource() != source)
            throw new InvalidDataException("Missing managed copy");
        if (!await PreviewEdit(source, source + "\n# local\n", _ => Task.FromResult(true)))
            throw new InvalidDataException("Missing managed edit");
        var staged = profilePath;
        var external = source + "\n# external\n";
        await File.WriteAllTextAsync(ManagedPath, external, StrictUtf8);
        try
        {
            await SaveManagedCopy(_ => Task.FromResult(true));
            throw new InvalidOperationException("Stale update accepted");
        }
        catch (InvalidDataException) { }
        if (profilePath != staged || await File.ReadAllTextAsync(ManagedPath) != external ||
            await File.ReadAllTextAsync(fixture) != source || !await Preview(ManagedPath, confirm: _ => Task.FromResult(true)))
            throw new InvalidDataException("Managed conflict damaged source or selection");
        if (!await PreviewEdit(external, source, _ => Task.FromResult(true)) || !await SaveManagedCopy(_ => Task.FromResult(true)))
            throw new InvalidDataException("Managed retry failed");
    }

    private async Task ExerciseSourceEdit(string fixture)
    {
        var bytes = await File.ReadAllBytesAsync(fixture);
        var original = await ReadSource();
        var annotated = "# 示例\r\n" + original;
        const string ruleDraft = "# 示例\r\nrules:\r\n  - MATCH,DIRECT # keep";
        var listing = await WithDraft(ruleDraft, (path, _) => Tool("profile", "fields", "--profile", path));
        if ((string?)listing["fields"]?[0]?["path"] != "rule.0" || FieldTitle("rule.0") != "规则 1")
            throw new InvalidDataException("Missing rule selector");
        var rule = await PatchDraft(ruleDraft, "rule.0", "MATCH,REJECT");
        if (rule != ruleDraft.Replace("MATCH,DIRECT", "MATCH,REJECT") || await ReadSource() != original)
            throw new InvalidDataException("Unexpected rule edit");
        var structured = await PatchDraft(annotated, "mode", "global");
        if (structured != annotated.Replace("mode: rule", "mode: global"))
            throw new InvalidDataException("Unexpected structured edit");
        bool reviewed = false;
        if (await PreviewEdit(original, structured, summary => {
            reviewed = summary.Contains("rule → global");
            return Task.FromResult(false);
        }) || !reviewed || await ReadSource() != original) throw new InvalidDataException("Structured review changed profile");
        var changed = original + "\n# reviewed copy\n";
        foreach (var invalid in new[] { original, "", "rules: [", new string('界', EditLimit / 3 + 1) })
        {
            try
            {
                await PreviewEdit(original, invalid, _ => throw new InvalidOperationException("Invalid draft reached confirmation"));
                throw new InvalidOperationException("Accepted invalid draft");
            }
            catch (InvalidDataException) { }
        }
        if (await PreviewEdit(original, changed, _ => Task.FromResult(false)) || profilePath != fixture || subscriptionCache != null)
            throw new InvalidDataException("Cancelled draft replaced profile");
        if (!await PreviewEdit(original, changed, summary => Task.FromResult(summary.Contains("规则"))) ||
            subscriptionCache == null || profilePath != subscriptionCache || await ReadSource() != changed)
            throw new InvalidDataException("Confirmed copy missing");

        var prior = subscriptionCache;
        var hash = reviewedHash;
        ruleStore = "smoke-only";
        try
        {
            await PreviewEdit(changed, original, _ => { hadRuntime = true; return Task.FromResult(true); });
            throw new InvalidDataException("Published after connection state changed");
        }
        catch (InvalidOperationException) when (hadRuntime) { }
        finally { hadRuntime = false; }
        if (profilePath != prior || subscriptionCache != prior || reviewedHash != hash || ruleStore != "smoke-only" || await ReadSource() != changed)
            throw new InvalidDataException("Failed switch damaged previous profile");
        if (!await Preview(fixture, confirm: _ => Task.FromResult(true)) || File.Exists(prior) ||
            ruleStore != null || subscriptionCache != null || profilePath != fixture || !bytes.SequenceEqual(await File.ReadAllBytesAsync(fixture)))
            throw new InvalidDataException("Profile ownership mismatch");
    }
    // Exercise the actual proxy so the captured chart contains measured transfer rates.
    private async Task SampleLoopbackTraffic()
    {
        using var origin = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        origin.Start();
        using var deadline = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(25));
        var token = deadline.Token;
        var proxy = System.Net.IPEndPoint.Parse(runtime.Listener!);
        var block = new byte[8192];
        foreach (int blocks in new[] { 2, 12, 8, 20, 5, 16 })
        {
            async Task Serve()
            {
                using var client = await origin.AcceptTcpClientAsync(token);
                using var stream = client.GetStream();
                using var reader = new StreamReader(stream, leaveOpen: true);
                while (await reader.ReadLineAsync(token) is { Length: > 0 }) { }
                await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {block.Length * blocks}\r\nConnection: close\r\n\r\n"), token);
                for (int i = 0; i < blocks; i++) await stream.WriteAsync(block, token);
            }
            var serve = Serve();
            using var client = new System.Net.Sockets.TcpClient();
            await client.ConnectAsync(proxy.Address, proxy.Port, token);
            using var stream = client.GetStream();
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"GET http://{origin.LocalEndpoint}/ HTTP/1.1\r\nHost: {origin.LocalEndpoint}\r\nConnection: close\r\n\r\n"), token);
            await stream.CopyToAsync(Stream.Null, token);
            await serve;
            await Task.Delay(1100, token);
            await Refresh();
        }
    }

    private static async Task Capture(FrameworkElement element, string view, string theme, string commit, string directory)
    {
        for (int i = 0; i < 40 && (!element.IsLoaded || element.ActualWidth < 1); i++) await Task.Delay(100);
        element.UpdateLayout();
        var bitmap = new RenderTargetBitmap(); await bitmap.RenderAsync(element);
        var pixels = (await bitmap.GetPixelsAsync()).ToArray();
        if (bitmap.PixelWidth < 200 || bitmap.PixelHeight < 100 || pixels.Distinct().Take(16).Count() < 16)
            throw new InvalidDataException("Empty capture");
        string name = $"{view}-{theme}-{bitmap.PixelWidth}x{bitmap.PixelHeight}-{commit}";
        Directory.CreateDirectory(directory);
        using var memory = new InMemoryRandomAccessStream();
        var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, memory);
        encoder.SetPixelData(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied, (uint)bitmap.PixelWidth,
            (uint)bitmap.PixelHeight, 96, 96, pixels);
        await encoder.FlushAsync(); memory.Seek(0);
        using var file = File.Create(Path.Combine(directory, name + ".png"));
        using var read = memory.AsStreamForRead(); await read.CopyToAsync(file);
        await File.WriteAllTextAsync(Path.Combine(directory, name + ".json"), JsonSerializer.Serialize(new
        { view, theme, commit, width = bitmap.PixelWidth, height = bitmap.PixelHeight, source = "WinUI RenderTargetBitmap", origin = "live_runtime" }));
    }
}
