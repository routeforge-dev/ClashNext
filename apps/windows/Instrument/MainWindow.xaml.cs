using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using global::Windows.Graphics;
using global::Windows.Storage.Pickers;
using Forms = System.Windows.Forms;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow : Window
{
    private readonly Runtime runtime;
    private Runtime.ModeSetting? savedMode;
    internal string ModeMessage { get; private set; } = "";
    private readonly GuardClient guard = new();
    private readonly TrayWindow tray;
    private readonly Forms.NotifyIcon icon;
    private readonly System.Drawing.Icon? ownedIcon;
    private const int PollSeconds = 2;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(PollSeconds) };
    private readonly bool smoke = Environment.GetCommandLineArgs() is [_, "--ci-capture", _, _, _, _];
    private JsonObject? sample;
    private ulong sampleSession;
    private JsonObject? SampleTakeover => sample?["takeover"] as JsonObject;
    private string? profilePath, reviewedHash, ruleStore;
    private Runtime.SelectionScope? selections;
    private string identity = "尚未选择配置";
    private bool busy, quitting, hadRuntime;
    private sealed record Choice(string Key, string Label) { public override string ToString() => Label; }
    private static readonly Choice[] RoutingModes = [new("rule", "规则"), new("global", "全局"), new("direct", "直连")];
    private static Choice? ModeChoice(string? key)
    {
        foreach (var option in RoutingModes)
            if (option.Key == key) return option;
        return null;
    }
    internal static string ModeLabel(string? key) => ModeChoice(key)?.Label ?? "—";
    private string? SelectedMode
    {
        get => (Modes.SelectedItem as Choice)?.Key;
        set => Modes.SelectedItem = ModeChoice(value);
    }

    public MainWindow()
    {
        runtime = new Runtime
        {
            PersistMode = true,
            TrafficHistoryRoot = smoke ? smokeDirectory : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext")
        };
        InitializeComponent();
        BindSyncForm();
        BuildConsole();
        ClearRequests();
        DnsName.TextChanging += (_, _) => ResetDnsQuery();
        DnsKind.SelectionChanged += (_, _) => ResetDnsQuery();
        AppWindow.Resize(new SizeInt32(1160, 820));
        Modes.ItemsSource = RoutingModes;
        tray = new(this);
        LoadTheme(); LoadTakeover(); destinations["overview"].IsChecked = true;
        ownedIcon = ExtractApplicationIcon();
        icon = new Forms.NotifyIcon { Icon = ownedIcon ?? System.Drawing.SystemIcons.Application, Text = "ClashNext", Visible = true };
        icon.MouseClick += (_, _) => DispatcherQueue.TryEnqueue(() => tray.ShowAtTray());
        AppWindow.Closing += (window, e) => { e.Cancel = !quitting; if (!quitting) _ = Quit(); };
        Surface.Loaded += Loaded;
        if (!smoke) Activated += (_, args) =>
        {
            bool active = args.WindowActivationState != WindowActivationState.Deactivated;
            SetForeground(active);
            if (active) ExpireKernelBlock();
        };
        timer.Tick += async (_, _) =>
        {
            if (!busy && !quitting) _ = CheckDueSubscriptions(DateTimeOffset.UtcNow);
            // A modal review or a slow operation can span several missed polls.
            if (busy) ExpireKernelBlock();
            // Refreshing through Action disables inputs, which would steal focus while editing offline.
            if (!busy && !quitting && (hadRuntime || (NetworkSettings.Visibility != Visibility.Visible && Config.Visibility != Visibility.Visible)))
                await Action(Refresh, false);
        };
        LoadDns();
        Paint();
    }
    private const string ProxyRecovery = "系统代理等待恢复。请先核对 Windows 代理设置。";
    private ContentDialog? recoveryPrompt;
    private bool ProxyInUse => smoke ? ProxyLease.Pending(smokeDirectory) : guard.RequiresRestore;
    private string? periodicFailure;
    private bool CanStartPeriodic => !hadRuntime && !runtime.Running && !quitting && profilePath != null &&
        ruleStore == null && !ProxyInUse && !DnsDirty && !dnsUnreadable;

    private void PaintPeriodicHealth()
    {
        bool live = hadRuntime && runtime.Running;
        bool? enabled = live && FreshTakeover != null ? Runtime.HealthProbes(sample) : null;
        bool canStart = CanStartPeriodic;
        PeriodicStart.IsEnabled = !busy && canStart;
        PeriodicStart.Visibility = live ? Visibility.Collapsed : Visibility.Visible;
        PeriodicStop.Visibility = live && enabled != false ? Visibility.Visible : Visibility.Collapsed;
        PeriodicStop.IsEnabled = !busy && live;
        PeriodicChange.Visibility = Show(live);
        PeriodicChange.Tag = enabled == true ? "stop" : "start";
        PeriodicChange.Content = enabled == true ? "停止测速并保持连接…" : "本次授权定期测速…";
        PeriodicChange.IsEnabled = !busy && !quitting && live && enabled != null &&
            displayedBlock is KernelBlock.Off or KernelBlock.Armed;
        PeriodicStatus.Text = !live ? canStart ? periodicFailure ?? "默认关闭。普通连接不会开启定期测速。" :
            "请先断开，选择已审阅的配置并处理本机覆写。使用签名规则时不可用。" : enabled switch
        {
            true => "本次连接已开启。断开或成功重载配置即停止。",
            false when displayedBlock == KernelBlock.Tripped => "本次连接未开启。请先在网络增强中排除故障并重置阻断。",
            false => "本次连接未开启。授权后立即开始测速。",
            null => "定期测速状态不可用。如需确保停止，请断开连接。"
        };
    }

    private async void PeriodicStartClick(object sender, RoutedEventArgs e) => await Action(() => StartPeriodic(async summary =>
    {
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = "仅本次连接授权定期测速？", Content = summary, PrimaryButtonText = "授权测速并连接",
            CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }));

    private async Task StartPeriodic(Func<string, Task<bool>> confirm)
    {
        if (!CanStartPeriodic || selections is not { } reviewed) return;
        if (!await confirm($"{identity}\n{PeriodicScope.Text}\n仅连接本地端口，不启用系统代理或增强模式。")) return;
        if (!CanStartPeriodic || !ReferenceEquals(reviewed, selections))
        { periodicFailure = Notice.Text = "配置或连接已变化，请重新审阅。"; return; }
        connectionFailure = null;
        try
        {
            // The grant is an argument to one launch, not a preference for a future connection.
            await StartVerified(smoke, sessionHealthProbes: true);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or
            System.Net.Http.HttpRequestException or OperationCanceledException or System.ComponentModel.Win32Exception)
        {
            if (hadRuntime) await StopConnection();
            periodicFailure = Notice.Text = "定期测速不可用，未保持连接。请检查配置是否含可测自动组，以及内核是否支持本次授权。";
        }
    }

    private async void PeriodicStopClick(object sender, RoutedEventArgs e) => await Action(StopConnection);

    private static System.Drawing.Icon? ExtractApplicationIcon()
    {
        if (Environment.ProcessPath is not string path) return null;
        try { return System.Drawing.Icon.ExtractAssociatedIcon(path); }
        catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException or System.Runtime.InteropServices.ExternalException) { return null; }
    }
    private void DisposeTrayIcon()
    {
        icon.Visible = false;
        icon.Dispose();
        ownedIcon?.Dispose();
    }
    private async void Loaded(object sender, RoutedEventArgs e)
    {
        Surface.Loaded -= Loaded;
        Surface.ActualThemeChanged += (_, _) => RefreshPalette();
        Microsoft.Win32.SystemEvents.UserPreferenceChanged += ContrastChanged;
        Closed += (_, _) => Microsoft.Win32.SystemEvents.UserPreferenceChanged -= ContrastChanged;
        RefreshPalette();
        if (smoke) { await CaptureSmoke(); return; }
        await Action(async () =>
        {
            try { await guard.Restore(); }
            finally { RecoverCache(); LoadSubscriptions(); await ProbeTun(); }
        });
        timer.Start();
    }
    private async Task Action(Func<Task> work, bool clear = true)
    {
        if (busy || quitting) return;
        busy = true; if (clear) Notice.Text = ModeMessage = ""; PaintControls();
        try { await work(); }
        catch { Notice.Text = !guard.Active && ProxyInUse ? ProxyRecovery : "操作失败，请检查配置或重试。"; }
        finally { busy = false; PaintControls(); }
    }
    private async Task PickProfile(string path, string? requiredHash = null, SubscriptionReview? subscription = null,
        bool editing = false, System.Action<string>? publishSync = null)
    {
        // Hold a read-only share across hashing and startup in StartVerified too.
        using var file = File.OpenRead(path);
        if (file.Length is < 1 or > 8388608) throw new InvalidDataException();
        var hash = Convert.ToHexString(await SHA256.HashDataAsync(file));
        if (requiredHash != null && !string.Equals(requiredHash, hash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
        var label = $"{FormatLabel(path)} · SHA-256 {hash[..12]}";
        if (hadRuntime || runtime.Running || quitting) throw new InvalidOperationException();
        bool managed = IsManaged(path);
        // Cache filenames rotate on every fetch; the managed filename never rotates, even on replacement.
        string source = managed ? "managed:" + hash : editing ? $"edit:{selections!.Id}:{hash}" :
            subscription != null ? "subscription:" + subscription.Source.Url.AbsoluteUri : "file:" + Path.GetFullPath(path);
        var scope = new Runtime.SelectionScope(Convert.ToHexString(SHA256.HashData(StrictUtf8.GetBytes(source))),
            managed ? ManagedDirectory : Path.GetDirectoryName(DnsFile)!);
        if (subscription != null)
        {
            AcceptSubscription(subscription, hash);
            label = $"{subscription.Source.Current} · SHA-256 {hash[..12]}";
        }
        // The candidate is pinned and selection preparation has succeeded. Publish
        // before changing the session; a failed write leaves all prior choices intact.
        publishSync?.Invoke(hash);
        adoptedSync = null;
        ForgetBackup();
        adoptedSubscription = subscription?.Source;
        periodicFailure = null;
        selections = scope;
        if (reviewedHash != hash) reviewedDns = null;
        reviewedHash = hash;
        managedBase = managed ? hash.ToLowerInvariant() : null;
        connectionFailure = null;
        ManagedStatus.Text = "";
        identity = label;
        ruleStore = null; RuleReceipt.Text = "尚未为此配置启用签名规则。";
        profilePath = path; Profile.Text = identity;
        DnsListen.IsChecked = false;
        SelectionNote.Text = "";
        SelectedMode = dns.Mode;
        await PaintManaged();
    }
    private async void Choose(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var picker = new FileOpenPicker();
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(this));
        foreach (string extension in new[] { ".yaml", ".yml", ".conf", ".json" }) picker.FileTypeFilter.Add(extension);
        var file = await picker.PickSingleFileAsync(); if (file != null) await Preview(file.Path);
    });
    private void ChangePortOverride(object sender, RoutedEventArgs e) =>
        Port.IsEnabled = !busy && !hadRuntime && OverridePort.IsChecked == true;

    private async Task StartVerified(bool sandbox, bool tun = false, Runtime.RewriteScope? rewrite = null, bool sessionHealthProbes = false)
    {
        periodicFailure = null;
        SelectionNote.Text = "";
        try
        {
            using var stable = File.OpenRead(profilePath!);
            if (Convert.ToHexString(await SHA256.HashDataAsync(stable)) != reviewedHash) throw new InvalidDataException();
            int? requestedPort = null;
            if (OverridePort.IsChecked == true)
            {
                if (!double.IsFinite(Port.Value) || Port.Value != Math.Truncate(Port.Value)) throw new InvalidDataException();
                requestedPort = checked((int)Port.Value);
            }
            var revision = IsManaged(profilePath!) && ruleStore == null ? reviewedHash!.ToLowerInvariant() : null;
            if (dns.Empty) await DnsOverrides.EnsureFile(DnsFile);
            using var settings = File.OpenRead(DnsFile);
            RequireDnsReviewed();
            var composed = await ComposeDns(profilePath!, dns.Encode());
            reviewedDns = composed;
            if (tun && composed.TunBlock is string reason)
            {
                Notice.Text = reason;
                await RecordSubscriptionStart(false);
                return;
            }
            if (composed.RequiresLan)
            {
                Notice.Text = connectionFailure = LanBlocked;
                await RecordSubscriptionStart(false);
                return;
            }
            if (tun)
            {
                // Keep a working Mixed session and the reviewed files intact until confirmation.
                if (!await ConfirmTun()) return;
                if (hadRuntime) await StopConnection();
            }
            // Recheck after review, confirmation and any teardown, including for local-only starts.
            if (ProxyInUse) { Notice.Text = ProxyRecovery; return; }
            await runtime.Start(profilePath!, sandbox, requestedPort, ruleStore, revision, tun,
                settings.Name, composed.Revision,
                enableDns: DnsListen.IsChecked == true && !tun, selections: selections, rewrite: rewrite, sessionHealthProbes: sessionHealthProbes);
            DnsListen.IsChecked = false;
            savedMode = runtime.ReviewedMode;
            SelectedMode = savedMode!.Value;
            DnsNote.Text = "";
            hadRuntime = true;
            if (revision != null) await PaintManaged();
            else if (IsManaged(profilePath!)) ManagedStatus.Text = "已使用签名规则启动，未更新恢复副本。";
            await Refresh();
            if (ruleStore == null && rewrite == null) await RecordSubscriptionStart(runtime.Running && sample != null);
        }
        catch
        {
            await RecordSubscriptionStart(false);
            // No session adopted the saved version. The store keeps the checkpoint of the last one that was.
            if (!runtime.Running) await PaintManaged(failed: true);
            throw;
        }
    }
    // The single connect control. It starts the loopback runtime and, when Settings › 接管方式
    // is 系统代理, asks once before handing the WinINet proxy to it.
    internal async void ToggleRuntime(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        connectionPhase = hadRuntime ? "正在断开" : "正在连接";
        PaintControls();
        try
        {
            if (hadRuntime) await StopConnection();
            else await StartConnection();
        }
        finally { connectionPhase = null; }
    });
    private async Task StopConnection()
    {
        if (!smoke) await guard.Restore();
        await EndSession(unexpected: false);
    }
    private async Task EndSession(bool unexpected)
    {
        ClearRequests();
        LeaveTunCapture();
        BlockReceipt.Text = PeriodicReceipt.Text = "";
        runtime.Dispose(); hadRuntime = false; Route.Text = "等待查询";
        connectionFailure = unexpected ? "本地内核已退出。" : null;
        SelectionNote.Text = "";
        SelectedMode = dns.Mode;
        AdoptSample(null);
        Paint();
        await PaintManaged();
    }
    private const string LossyStartNotice = "此配置格式无法无损套用已保存的本机设置。请改用 Clash YAML 配置后重试。";
    private async Task StartConnection()
    {
        if (profilePath == null) return;
        if (ProxyInUse) { Notice.Text = ProxyRecovery; return; }
        connectionFailure = null;
        try { await StartVerified(smoke); }
        catch (Exception error) when (Lossy(error)) { connectionFailure = LossyStartNotice; return; }
        catch
        {
            connectionFailure = DnsListen.IsChecked == true ? "启动失败，请检查 DNS 是否已启用、监听地址是否为回环地址且端口空闲。" : "本地内核未能启动。";
            throw;
        }
        if (!SystemProxyTakeover || smoke || !runtime.Running) return;
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "为当前用户启用系统代理？",
            Content = $"Windows 将使用 {runtime.Listener}。断开或退出时将恢复之前的局域网代理配置。",
            PrimaryButtonText = "启用系统代理", CloseButtonText = "仅本地端口", DefaultButton = ContentDialogButton.Close };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary) { await runtime.Snapshot(); await guard.Enable(runtime); }
    }
    private string? connectionFailure, connectionPhase;
    private string? tunReason = "尚未检查";
    private async Task ProbeTun() => tunReason = await Task.Run(() => Runtime.TunUnavailable());
    internal bool CanToggleProxy => !busy && !smoke && !runtime.TunActive;
    internal bool CanToggleTun => !busy && !smoke && !DnsDirty && !dnsUnreadable && (runtime.TunActive ||
        (profilePath != null && reviewedDns?.TunBlock == null && tunReason == null && !ProxyInUse && (!hadRuntime || runtime.Running)));
    internal string TunTitle => runtime.TunActive ? "关闭增强模式，切回本地端口" :
        smoke ? "增强模式 / 隔离模式" : ProxyInUse ? "增强模式 / 请先恢复系统代理" :
        reviewedDns?.TunBlock != null ? "增强模式 / 请检查路由设置" : tunReason != null ? "增强模式 / 不可用" : "启用增强模式（TUN）";
    private async Task<bool> ConfirmTun()
    {
        if (smoke) return false;
        await ProbeTun();
        if (tunReason != null || ProxyInUse || quitting) return false;
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = "本次连接启用增强模式（TUN）？", Content = "将重新连接，通过 Wintun 接管 IPv4 和 IPv6 默认流量，并为临时网卡配置 DNS。更具体的网络路由仍然优先。断开或退出时移除临时网卡。",
            PrimaryButtonText = "启用增强模式", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        return await dialog.ShowAsync() == ContentDialogResult.Primary && !quitting && !ProxyInUse && (!hadRuntime || runtime.Running);
    }
    internal async void ToggleTun(object sender, RoutedEventArgs e)
    {
        if (!CanToggleTun) return;
        await Action(async () =>
        {
            bool enable = !runtime.TunActive;
            if (!enable) await StopConnection();
            await RestartForTun(enable);
        });
    }
    private async Task RestartForTun(bool enable)
    {
        connectionFailure = null;
        try { await StartVerified(smoke, enable); }
        catch (Runtime.TunRouteException error) { Notice.Text = error.Message; }
        catch (Exception error) when (Lossy(error)) { Notice.Text = connectionFailure = LossyStartNotice; }
        catch
        {
            if (enable && hadRuntime && !runtime.TunActive)
            {
                Notice.Text = "无法核对增强模式（TUN）配置，请断开后重新读取配置和本机偏好。";
                return;
            }
            runtime.Dispose(); hadRuntime = false; sample = null;
            connectionFailure = enable ? "增强模式未启动，请检查 Wintun 驱动、权限及路由。" : "本地内核未启动。";
            await ProbeTun(); Paint();
        }
    }
    // A recovery from the error state never starts a new session or changes the next connection preference.
    internal async void ReviewProxyRecovery(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button || !button.IsEnabled || !ProxyInUse || guard.Active) return;
        await Action(async () =>
        {
            recoveryPrompt = new ContentDialog
            {
                XamlRoot = button.XamlRoot, RequestedTheme = button.ActualTheme, Title = "恢复系统代理？",
                Content = "仅在 Windows 代理设置仍与接管记录一致时恢复原设置。不会覆盖其他程序的修改，也不会自动重连。",
                PrimaryButtonText = "确认恢复", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close
            };
            try
            {
                if (await recoveryPrompt.ShowAsync() != ContentDialogResult.Primary || !ProxyInUse || guard.Active || quitting || smoke) return;
                await guard.Restore();
                await ProbeTun();
                if (runtime.Running) await Refresh();
                Notice.Text = "已核对系统代理恢复状态。";
            }
            finally { recoveryPrompt = null; }
        });
    }

    internal void DismissTrayRecovery(XamlRoot root)
    {
        if (recoveryPrompt?.XamlRoot == root) recoveryPrompt?.Hide();
    }

    // Home and tray use the same lease, keeping the current listener alive.
    internal async void ToggleSystem(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (smoke || runtime.TunActive) return;
        if (ProxyInUse)
        {
            bool switchToLocal = guard.Active;
            await guard.Restore();
            await ProbeTun();
            if (switchToLocal) StoreTakeover(0);
            if (runtime.Running) await Refresh();
            return;
        }
        if (!runtime.Running)
        {
            if (!hadRuntime) StoreTakeover(SystemProxyTakeover ? 0 : 1);
            return;
        }
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = "启用系统代理？", Content = $"当前用户将使用 {runtime.Listener}，断开或退出时恢复原设置。",
            PrimaryButtonText = "启用系统代理", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary || !runtime.Running || quitting) return;
        await runtime.Snapshot();
        await guard.Enable(runtime);
        if (guard.Active) StoreTakeover(1);
    });
    private async Task Refresh()
    {
        var session = runtime.SessionId;
        try
        {
            if (guard.Active) guard.VerifyOwnership(runtime);
            var next = runtime.Running ? await runtime.Snapshot() : null;
            if (session == runtime.SessionId) AdoptSample(runtime.Running ? next : null);
            if (session == runtime.SessionId && tunCapture is { Recording: true, Busy: false })
                await RunTunCapture("status");
            if (session == runtime.SessionId) await PollMeasurements();
        }
        catch
        {
            if (session == runtime.SessionId) { AdoptSample(null); Route.Text = "快照不可用"; }
            throw;
        }
        finally
        {
            // A TUN validation failure can stop the child inside Snapshot itself.
            if (session == runtime.SessionId && hadRuntime && !runtime.Running)
            {
                try { if (!smoke) await guard.Restore(); }
                finally { await EndSession(unexpected: true); }
            }
            else Paint();
        }
    }
    private enum KernelBlock { Disconnected, NoSample, Unknown, Off, Armed, Tripped }
    private KernelBlock displayedBlock;

    private static KernelBlock ReadKernelBlock(bool connected, ulong session, ulong sourceSession, JsonObject? reading, long now)
    {
        if (!connected) return KernelBlock.Disconnected;
        // Only an adopted controller sample is evidence. Expire it after three missed polls.
        if (session != sourceSession || reading?["origin"] is not JsonValue source ||
            !source.TryGetValue<string>(out var origin) || origin != "live_runtime" ||
            reading["sampled_unix_ms"] is not JsonValue stamp || !stamp.TryGetValue<long>(out var ms) ||
            ms > now || ms <= now - 3 * PollSeconds * 1_000L) return KernelBlock.NoSample;
        if (reading["takeover"] is not JsonObject takeover ||
            takeover["kill_switch"] is not JsonValue setting || !setting.TryGetValue<bool>(out var enabled) ||
            takeover["kill_switch_tripped"] is not JsonValue trip || !trip.TryGetValue<bool>(out var tripped))
            return KernelBlock.Unknown;
        return (enabled, tripped) switch
        {
            (false, false) => KernelBlock.Off,
            (true, false) => KernelBlock.Armed,
            (true, true) => KernelBlock.Tripped,
            _ => KernelBlock.Unknown
        };
    }

    private static string BlockLabel(KernelBlock block) => block switch
    {
        KernelBlock.Disconnected => "内核故障阻断 │ 未连接",
        KernelBlock.NoSample => "内核故障阻断 │ 无有效快照，状态未确认",
        KernelBlock.Off => "内核故障阻断 │ 未开启",
        KernelBlock.Armed => "内核故障阻断 │ 已开启，尚未阻断",
        KernelBlock.Tripped => "内核故障阻断 │ 已阻断。排除故障后请手动重置。",
        _ => "内核故障阻断 │ 状态未确认"
    };

    private static string BlockWarning(bool pending) => (pending ? ProxyRecovery + "\n" : "") +
        "经过本内核的流量（含直连）已阻断。排除故障后请手动重置。";

    private KernelBlock CurrentKernelBlock(bool live) => ReadKernelBlock(hadRuntime && live, runtime.SessionId,
        sampleSession, sample, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

    internal void ExpireKernelBlock()
    {
        if (!quitting && hadRuntime && displayedBlock != CurrentKernelBlock(runtime.Running)) PaintControls();
    }

    private void PaintListener(JsonObject reading)
    {
        string notice = daily?.Notice ?? "今日流量未采样";
        string time = (long?)reading["sampled_unix_ms"] is long ms ? DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime().ToString("HH:mm:ss") : Unsampled;
        Status.Text = $"监听中 / {runtime.Listener} / {time}" + (notice.Length == 0 ? "" : " / " + notice);
    }

    private void Paint()
    {
        var s = sample;
        HeroMode.Text = (string?)s?["mode"] switch { "rule" => "RULE", "global" => "GLOBAL", "direct" => "DIRECT", _ => "—" };
        SetReadout(HeroConnections, ReadingOf(s?["counts"]?["active_connections"]));
        SetReadout(HeroRules, ReadingOf(s?["rule_count"]));
        var recent = s?["connections"]?.AsArray().MaxBy(c => (ulong?)c?["started_unix_ms"]);
        Chain.Text = recent != null ? $"最近活动连接 │ 规则 #{Number(recent["rule_index"])}\n{RecordedRoute(recent)}" : "有活动连接时将在此显示最近的路由。";
        SetReadout(UpRate, RateOf(s?["traffic"]?["up_bps"]));
        SetReadout(DownRate, RateOf(s?["traffic"]?["down_bps"]));
        QuickUp.Text = PaperUp.Text = "↑ " + UpRate.Text;
        QuickDown.Text = PaperDown.Text = "↓ " + DownRate.Text;
        Totals.Text = s == null ? "本次流量未采样" : $"已上传 {Number(s["traffic"]?["bytes_uploaded"])} B / 已下载 {Number(s["traffic"]?["bytes_downloaded"])} B";
        if (!Modes.IsDropDownOpen && SelectedMode == null && s != null) SelectedMode = (string?)s["mode"];
        var groups = s?["group_order"]?.AsArray().Select(n => (string)n!).ToArray() ?? Array.Empty<string>();
        if (!groups.SequenceEqual(Groups.Items.OfType<Choice>().Select(c => c.Key)))
        {
            Groups.ItemsSource = groups.Select(n => new Choice(n, Alias(n, "Group"))).ToArray();
            var first = SummaryGroups(s).FirstOrDefault();
            Groups.SelectedIndex = first == null ? (groups.Length == 0 ? -1 : 0) : Array.IndexOf(groups, first);
        }
        MembersForGroup(false); PaintDashboard();
        PaintControls();
    }
    private void GroupChanged(object sender, SelectionChangedEventArgs e) { MembersForGroup(true); ResetInventory(); }
    private void MembersForGroup(bool reset)
    {
        var group = Groups.SelectedItem is Choice g ? sample?["groups"]?[g.Key] : null;
        var names = group?["all"]?.AsArray().Select(n => (string)n!).ToArray() ?? Array.Empty<string>();
        var current = (string?)group?["now"];
        if (reset || !names.SequenceEqual(Members.Items.OfType<Choice>().Select(c => c.Key)))
        {
            Members.ItemsSource = names.Select(n => new Choice(n, MemberLabel(n))).ToArray();
            Members.SelectedIndex = Array.IndexOf(names, current);
        }
        var node = current == null ? null : sample?["nodes"]?[current];
        Metrics.Text = $"已选 {MemberLabel(current)}" + (node == null ? "" : $"\n{NodeMetrics(node)}\n{NodeExit(current!, node)}");
        ExitReading.Text = node == null ? "尚无出口观测" : NodeExit(current!, node);
        PathSummary.Text = "网络路径 │ " + PathReading(node?["path"]);
        PaintPath(HomePath, node?["path"]);
    }
    private void PaintControls()
    {
        bool live = runtime.Running, owned = live && guard.Active, pending = !owned && ProxyInUse;
        displayedBlock = CurrentKernelBlock(live);
        bool blocked = displayedBlock == KernelBlock.Tripped;
        KernelBlockReading.Text = BlockLabel(displayedBlock);
        SetWing("diag", blocked ? (observedWarnings.GetValueOrDefault() + 1).ToString() : observedWarnings?.ToString() ?? Unsampled);
        if (!live)
            Status.Text = hadRuntime ? "正在核对内核退出状态。" : profilePath == null ? "请选择配置文件后连接。" : "配置已就绪，可以连接。";
        else if (!blocked && !pending && connectionPhase == null)
        {
            if (displayedBlock is KernelBlock.NoSample or KernelBlock.Disconnected) Status.Text = "快照不可用";
            else PaintListener(sample!);
        }
        if (connectionPhase != null) Status.Text = connectionPhase + "…";
        Run.Content = connectionPhase != null ? connectionPhase + "…" : connectionFailure != null && !hadRuntime ? "重试连接" : hadRuntime ? "断开连接" : "连接";
        if (connectionFailure != null && !hadRuntime && connectionPhase == null) Status.Text = "连接失败：" + connectionFailure;
        Run.IsEnabled = !busy && profilePath != null; Pick.IsEnabled = OpenSample.IsEnabled = !busy && !hadRuntime; EditCopy.IsEnabled = !busy && !hadRuntime && profilePath != null; Doctor.IsEnabled = !busy && profilePath != null; OverridePort.IsEnabled = !busy && !hadRuntime;
        Port.IsEnabled = OverridePort.IsEnabled && OverridePort.IsChecked == true;
        Install.IsEnabled = !busy && profilePath != null && !hadRuntime;
        OpenManaged.IsEnabled = !busy && !hadRuntime && File.Exists(ManagedPath);
        SaveManaged.IsEnabled = !busy && !hadRuntime && ruleStore == null && profilePath != null
            && !IsManaged(profilePath) && Format(profilePath) == "clash";
        UndoManaged.Visibility = CanUndoManaged ? Visibility.Visible : Visibility.Collapsed;
        UndoManaged.IsEnabled = !busy && UndoManaged.Visibility == Visibility.Visible;
        ApplyMember.IsEnabled = TraceButton.IsEnabled = Groups.IsEnabled = Members.IsEnabled = !busy && sample != null;
        SaveMemberButton.IsEnabled = ApplyMember.IsEnabled && runtime.CanSaveSelection;
        ClearMembersButton.IsEnabled = !busy && !hadRuntime && !runtime.Running && selections != null;
        PaintModeControls();
        UpdateProbeButton();
        if (dnsReady)
        {
            PaintDns();
            PaintDnsQuery(live);
            if (DnsDirty || dnsUnreadable)
            {
                Run.IsEnabled = !busy && hadRuntime;
                Pick.IsEnabled = OpenSample.IsEnabled = EditCopy.IsEnabled = false;
                OpenManaged.IsEnabled = SaveManaged.IsEnabled = UndoManaged.IsEnabled = Install.IsEnabled = false;
                if (!hadRuntime) Status.Text = "请先在网络增强中处理本机覆写。";
            }
        }
        PaintSubscriptionControls();
        SyncFields.IsEnabled = !busy && SyncOffline && !DnsDirty && !dnsUnreadable;
        BackupRestore.IsEnabled = SyncFields.IsEnabled && ruleStore == null && (profilePath == null || Format(profilePath) == "clash");
        BackupCreate.IsEnabled = BackupRestore.IsEnabled && profilePath != null;
        BackupUndo.Visibility = Show(previousBackup != null);
        BackupUndo.IsEnabled = BackupRestore.IsEnabled && previousBackup != null;
        PaintPreferenceChoices();
        PaintNetwork();
        PaintPeriodicHealth();
        PaintMeasurements();
        PaintTunCapture();
        TraceScope.Text = Runtime.NetworkFlag(sample?["capabilities"] as JsonObject, "path_probe") == true
            ? "仅显示内核已探测到的节点入口路径。路由模拟不会发送逐跳探测。"
            : "当前未获系统逐跳探测能力。可查询规则命中和策略链，或主动测试握手与延迟；两者都不是逐跳路径。";
        LocalModules.IsEnabled = EditCopy.IsEnabled && profilePath != null && Format(profilePath) == "clash" && ruleStore == null;
        PaintRewriteControls();
        RecoverProxy.Visibility = Show(pending);
        RecoverProxy.IsEnabled = pending && !busy && !quitting;
        if (pending)
        {
            if (!hadRuntime) { Run.IsEnabled = false; Run.Content = "等待恢复"; }
            ReviewRewrite.IsEnabled = false;
            Status.Text = ProxyRecovery;
        }
        if (blocked) Status.Text = BlockWarning(pending);
        PaintCaptureControls(live);
        CertificateRefresh.IsEnabled = CertificateChange.IsEnabled = !busy && !quitting;
        if (takeoverReady) PaintTakeover();
        Integration.Text = runtime.TunActive && runtime.Tun is { } tun ? $"双栈 / IF {tun.Index} · 收 {tun.Received} · 发 {tun.Sent} · 丢 {tun.Dropped} 包" :
            owned ? $"ClashNext 已接管 / {runtime.Listener}" : pending ? "等待恢复" : "未接管 / 沿用 Windows 设置";
        if (!runtime.TunActive && reviewedDns?.TunBlock is string reason) Integration.Text += "\n" + reason;
        string state = connectionPhase ?? (blocked ? "内核已阻断" : pending || (hadRuntime && !live) ? "连接失败" :
            live ? "已连接" : connectionFailure != null ? "连接失败" : "未连接");
        string scope = runtime.TunActive ? "增强模式" : owned ? "系统代理" : pending ? "等待恢复" :
            !live && SystemProxyTakeover ? "系统代理" : "仅本地端口";
        QuickScope.Text = CoreState.Text = $"{state} │ {scope}";
        ActiveProfile.Text = profilePath == null ? "导入配置" : adoptedSubscription == null ? (managedBase != null ? "托管配置" : "本地配置") : $"订阅 {adoptedSubscription.Current.Number}";
        ProfileRuntime.Text = blocked ? "内核已阻断" : live ? "本地核心运行中" : "本地核心已停止";
        SetWing("subscriptions", subscriptions.Count.ToString("N0"));
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetItemStatus(Run, state);
        icon.Text = $"ClashNext / {state} / {scope}";
        foreach (var button in QuickModes.Children.OfType<Button>())
        {
            bool selected = (string)button.Tag == (string?)sample?["mode"];
            button.IsEnabled = ApplyMode.IsEnabled && !selected;
            button.Style = (Style)Application.Current.Resources[selected ? "DockCurrent" : "DockAction"];
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetItemStatus(button, selected ? "当前模式" : "");
        }
        if (tray.AppWindow.IsVisible) PaintTray();
    }
    private string SavedModeLabel => hadRuntime
        ? savedMode == null ? "偏好未确认" : savedMode.Inherited ? $"跟随订阅 / {ModeLabel(savedMode.Value)}" : $"已保存 / {ModeLabel(savedMode.Value)}"
        : dnsUnreadable ? "偏好不可读" : dns.Mode == null ? "已审阅 / 跟随订阅" : $"已审阅 / {ModeLabel(dns.Mode)}";
    private bool ModeEditable => dnsReady && !busy && !quitting && !DnsDirty && !dnsUnreadable && profilePath != null;
    internal bool CanSaveCurrentMode => ModeEditable && runtime.Running && sample != null &&
        savedMode != null && savedMode == runtime.ReviewedMode;
    private void PaintModeControls()
    {
        bool offline = !hadRuntime && !runtime.Running;
        QuickState.Text = ModeReading.Text = $"运行 / {ModeLabel((string?)sample?["mode"])} │ {SavedModeLabel}";
        Modes.IsEnabled = !busy && (sample != null || (offline && ModeEditable));
        ApplyMode.IsEnabled = !busy && sample != null && Modes.SelectedItem != null;
        QuickSaveMode.IsEnabled = CanSaveCurrentMode;
        SaveModeButton.Content = offline ? "保存模式" : "保存并应用";
        SaveModeButton.IsEnabled = Modes.SelectedItem != null && (CanSaveCurrentMode || (offline && ModeEditable));
        InheritMode.Visibility = offline && dns.Mode != null ? Visibility.Visible : Visibility.Collapsed;
        InheritMode.IsEnabled = offline && ModeEditable;
    }
    private void ModeSelected(object sender, SelectionChangedEventArgs e)
    {
        if (dnsReady) PaintModeControls();
    }
    internal Task SwitchMode(string mode, bool persist = false)
    {
        if (sample == null || !runtime.Running || (persist && !CanSaveCurrentMode)) return Task.CompletedTask;
        return Action(async () =>
        {
            Route.Text = "等待查询";
            var session = runtime.SessionId;
            try
            {
                var nextSample = await runtime.Mode(mode, persist);
                if (session != runtime.SessionId) return;
                AdoptSample(nextSample);
                if (persist)
                {
                    savedMode = runtime.ReviewedMode;
                    var next = dns.WithMode(mode);
                    if (!next.Matches(DnsFile)) throw new InvalidDataException();
                    dns = next;
                }
                ModeMessage = persist ? $"已保存并应用 / {ModeLabel(mode)}" : $"已临时切换 / {ModeLabel(mode)}，偏好未更改。";
            }
            catch (Exception error)
            {
                if (session != runtime.SessionId) return;
                bool conflict = error is System.Net.Http.HttpRequestException { StatusCode: System.Net.HttpStatusCode.Conflict };
                ModeMessage = conflict ? "版本冲突，未保存。请断开后重新读取偏好并检查配置。" :
                    persist ? "未能确认保存和应用结果，请核对偏好与运行模式。" : "未能确认临时切换，请核对运行模式。";
                savedMode = null;
                try { savedMode = await runtime.ReadMode(); }
                catch { ModeMessage += " 无法读取偏好，请断开后检查设置。"; }
                sample = null;
                try { await Refresh(); }
                catch { ModeMessage += " 运行快照不可用。"; }
            }
            Notice.Text = ModeMessage;
            SelectedMode = (string?)sample?["mode"];
            Paint();
        });
    }
    private Task SaveOfflineMode(string? mode) => Action(async () =>
    {
        if (hadRuntime || runtime.Running || profilePath is not string path || DnsDirty || dnsUnreadable) return;
        try
        {
            using var source = File.OpenRead(path);
            if (source.Length is < 1 or > 8388608 || Convert.ToHexString(await SHA256.HashDataAsync(source)) != reviewedHash ||
                !dns.Matches(DnsFile))
            {
                Notice.Text = ModeMessage = "版本冲突，未保存。请重新读取偏好并检查配置。";
                return;
            }
            var next = dns.WithMode(mode);
            var check = await next.Save(DnsFile, bytes => ComposeDns(path, bytes), dns);
            dns = next;
            reviewedDns = check;
            SelectedMode = mode;
            ModeMessage = check.RequiresLan ? "已保存。" + LanBlocked : "已保存，下次连接生效。";
        }
        catch (Exception error) when (Lossy(error)) { ModeMessage = LossyNotice; }
        catch { ModeMessage = "保存未确认，请检查配置版本、应用偏好及写入权限。"; }
        Notice.Text = ModeMessage;
    });
    internal async void SaveCurrentMode(object sender, RoutedEventArgs e)
    {
        if (sample?["mode"]?.GetValue<string>() is string mode) await SwitchMode(mode, persist: true);
    }
    private async void SaveModeClick(object sender, RoutedEventArgs e)
    {
        if (SelectedMode is string mode)
            await (hadRuntime ? SwitchMode(mode, persist: true) : SaveOfflineMode(mode));
    }
    private async void InheritModeClick(object sender, RoutedEventArgs e) => await SaveOfflineMode(null);
    internal Task TrayMember(string group, string key) => Action(async () =>
    {
        SelectionNote.Text = "";
        await runtime.Select(group, key);
        Route.Text = "等待查询";
        await Refresh();
        if (Groups.SelectedItem is Choice selected && selected.Key == group) MembersForGroup(true);
    });
    private async void QuickMode(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string mode }) await SwitchMode(mode);
    }
    private async void ChangeMode(object sender, RoutedEventArgs e)
    {
        if (SelectedMode is string mode) await SwitchMode(mode);
    }
    private async void SaveMember(object sender, RoutedEventArgs e) => await SaveSelectedMember();
    private Task SaveSelectedMember() => Action(async () =>
    {
        SelectionNote.Text = "";
        if (Groups.SelectedItem is not Choice g || Members.SelectedItem is not Choice m) return;
        Route.Text = "等待查询";
        const string unconfirmed = "未能确认保存和切换结果，请重连后核对。";
        try { await runtime.Select(g.Key, m.Key, persist: true); }
        catch (System.Net.Http.HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.Conflict)
        { SelectionNote.Text = "选择版本冲突，未覆盖。请重连后核对。"; return; }
        catch (Exception ex) when (ex is System.Net.Http.HttpRequestException or OperationCanceledException or
            InvalidDataException or InvalidOperationException or System.Text.Json.JsonException)
        {
            SelectionNote.Text = unconfirmed;
            await Refresh(); MembersForGroup(true);
            return;
        }
        await Refresh(); MembersForGroup(true);
        SelectionNote.Text = (string?)sample?["groups"]?[g.Key]?["now"] == m.Key
            ? "已保存到当前配置，运行成员已核对。" : unconfirmed;
    });
    private async void ClearMembers(object sender, RoutedEventArgs e) => await ClearSelectedMembers(async () =>
    {
        var prompt = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = "清除当前配置的全部手选节点？", Content = "下次连接将使用配置中的默认策略，可能包含直连。",
            PrimaryButtonText = "清除选择", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        return await prompt.ShowAsync() == ContentDialogResult.Primary;
    });
    private Task ClearSelectedMembers(Func<Task<bool>> confirm) => Action(async () =>
    {
        if (hadRuntime || runtime.Running || profilePath is not string path || selections is not { } scope ||
            reviewedHash is not string hash) return;
        SelectionNote.Text = "";
        try
        {
            string revision;
            using (var source = File.OpenRead(path))
            {
                if (source.Length is < 1 or > 8388608 || Convert.ToHexString(await SHA256.HashDataAsync(source)) != hash)
                { SelectionNote.Text = "配置已变化，请重新导入后再清除。"; return; }
                Directory.CreateDirectory(scope.StateDirectory);
                var review = await Tool("clear-selections", "--profile", path, "--selection-id", scope.Id,
                    "--state-dir", scope.StateDirectory, "--review");
                if ((string?)review["status"] != "reviewed" || (string?)review["revision"] is not { Length: 64 } token ||
                    !token.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f')) throw new InvalidDataException();
                revision = token;
            }
            if (!await confirm() || profilePath != path || selections != scope || reviewedHash != hash ||
                hadRuntime || runtime.Running || quitting) return;
            var result = await Tool("clear-selections", "--profile", path, "--selection-id", scope.Id,
                "--state-dir", scope.StateDirectory, "--expect-revision", revision);
            if ((string?)result["status"] != "cleared") throw new InvalidDataException();
            SelectionNote.Text = "已清除当前配置的手选节点。";
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or OperationCanceledException)
        { SelectionNote.Text = "清除未确认，请检查配置和手选节点是否已变化。"; }
    });
    private async void SelectMember(object sender, RoutedEventArgs e)
    {
        if (Groups.SelectedItem is Choice g && Members.SelectedItem is Choice m) await TrayMember(g.Key, m.Key);
    }
    private string? dnsAnswer;
    private ContentDialog? cachePrompt;
    private ulong cacheReceiptSession;
    private async void ClearUpstreamCacheClick(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var session = runtime.SessionId;
        if (!runtime.Running || sampleSession != session || Runtime.NetworkFlag(FreshTakeover, "dns_enabled") != true) return;
        cacheReceiptSession = session;
        CacheReceipt.Text = "";
        var dialog = new ContentDialog
        {
            XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = "清空上游 DNS 缓存？", Content = "仅清空当前连接的上游应答缓存并重建上游会话。保留 Fake-IP 映射和现有代理连接，不修改设置。",
            PrimaryButtonText = "清空上游缓存", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close,
            PrimaryButtonStyle = ConsoleStyle("PrimaryButton"), CloseButtonStyle = ConsoleStyle("CutButton")
        };
        cachePrompt = dialog;
        try
        {
            if (await dialog.ShowAsync() != ContentDialogResult.Primary)
            {
                CacheReceipt.Text = "已取消清空 DNS 缓存。";
                return;
            }
            if (quitting || !runtime.Running || runtime.SessionId != session) return;
            CacheReceipt.Text = "正在清空上游缓存…";
            var used = await runtime.ClearDnsUpstreams(session);
            CacheReceipt.Text = $"已清空上游 DNS 缓存。Fake-IP 映射：IPv4 {used.IPv4} / IPv6 {used.IPv6}。";
            await Refresh();
        }
        catch (System.Net.Http.HttpRequestException error)
        {
            CacheReceipt.Text = error.StatusCode switch
            {
                System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden => "本地控制器认证失败。",
                System.Net.HttpStatusCode.Conflict => "当前连接的 DNS 不可用。",
                _ => "未能确认清空，请检查本地内核。"
            };
        }
        catch (Exception error) when (error is OperationCanceledException or InvalidOperationException or
            InvalidDataException or System.Text.Json.JsonException)
        { CacheReceipt.Text = "未能确认清空，请检查当前连接。"; }
        finally { cachePrompt = null; }
    });
    private void ResetDnsQuery()
    {
        dnsAnswer = null;
        PaintDnsQuery(runtime.Running);
    }
    private void PaintDnsQuery(bool live)
    {
        bool? enabled = Runtime.NetworkFlag(FreshTakeover, "dns_enabled");
        bool unavailable = enabled == false;
        bool canClear = live && enabled == true;
        ClearUpstreamCache.IsEnabled = canClear && !busy;
        if (!canClear || cacheReceiptSession != runtime.SessionId) CacheReceipt.Text = "";
        if (!live || unavailable) dnsAnswer = null;
        DnsListen.Visibility = live ? Visibility.Collapsed : Visibility.Visible;
        if (dns.Enable == false) DnsListen.IsChecked = false;
        DnsListen.IsEnabled = !busy && !hadRuntime && profilePath != null && !DnsDirty && !dnsUnreadable && dns.Enable != false;
        DnsQueryButton.IsEnabled = !busy && live && enabled == true && !string.IsNullOrWhiteSpace(DnsName.Text);
        DnsAnswer.Text = !live ? "本地内核未启动。" : unavailable ? "当前连接的 DNS 不可用。断开后可启用回环监听。" :
            dnsAnswer ?? "等待查询";
    }
    private async void QueryDnsClick(object sender, RoutedEventArgs e) => await RunDnsQuery();
    private Task RunDnsQuery() => Action(async () =>
    {
        if (!runtime.Running || DnsKind.SelectedItem is not ComboBoxItem { Tag: string kind }) return;
        var name = DnsName.Text.Trim();
        DnsAnswer.Text = "正在查询 DNS…";
        DnsName.IsReadOnly = true;
        DnsKind.IsEnabled = false;
        try { dnsAnswer = DnsResult(await runtime.QueryDns(name, kind)); }
        catch (OperationCanceledException) { dnsAnswer = "DNS 查询超时。"; }
        catch (System.Net.Http.HttpRequestException error)
        {
            dnsAnswer = error.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden
                ? "本地控制器认证失败。" : "无法连接本地控制器。";
        }
        catch (Exception error) when (error is System.Text.Json.JsonException or InvalidDataException)
        { dnsAnswer = "本地控制器返回的 DNS 结果无效。"; }
        finally { DnsName.IsReadOnly = false; DnsKind.IsEnabled = true; }
    });
    private async void TraceTarget(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        Route.Text = "查询未完成，请核对主机名或 IP 和当前连接。";
        TracePath.Text = "未探测";
        PaintPath(TraceStrip, null);
        var session = runtime.SessionId;
        var result = await runtime.Trace(Target.Text.Trim());
        if (runtime.SessionId != session || !runtime.Running) return;
        Route.Text = Presentation.Trace(result);
        var leaf = result["outbound_chain"]?.AsArray().Select(h => (string?)h?["node"]).FirstOrDefault(n => n != null && sample?["nodes"]?[n] != null);
        if (leaf != null)
        {
            var node = sample?["nodes"]?[leaf];
            TracePath.Text = PathReading(node?["path"], details: true) + "\n" + NodeExit(leaf, node!);
            PaintPath(TraceStrip, node?["path"]);
        }
    });
    private void ShowTray(object sender, RoutedEventArgs e) { CloseNodeConversion(); CloseDocumentReview(); CloseProfileReview(); CloseDnsLab(); LeaveTunCapture(); HideMeasurementSecrets(); AppWindow.Hide(); tray.ShowAtTray(); }
    internal async Task Quit()
    {
        CloseNodeConversion();
        CloseDocumentReview();
        CloseProfileReview();
        CloseDnsLab();
        LeaveTunCapture();
        if (busy || quitting) return;
        await Action(async () =>
        {
            ClearRequests();
            if (!smoke) await guard.Restore();
            runtime.Dispose(); CloseSubscriptions(); timer.Stop(); DisposeTrayIcon(); quitting = true;
            Application.Current.Exit();
        });
    }
}
