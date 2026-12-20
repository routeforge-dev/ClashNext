using System;
using System.Diagnostics;
using System.IO;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private string ManagedDirectory => smoke ? Path.Combine(smokeDirectory, "Managed") : Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext", "Managed");
    private readonly string smokeDirectory = Path.Combine(Path.GetTempPath(), "cn-" + Guid.NewGuid().ToString("N"));
    private string ManagedPath => Path.Combine(ManagedDirectory, "profile.yaml");
    private bool IsManaged(string path) => string.Equals(Path.GetFullPath(path), ManagedPath, StringComparison.OrdinalIgnoreCase);
    private string? managedBase;
    // Keep the pair behind the status line, never a newer, unreviewed rollback target.
    private (string? Saved, string? Applied) managedVersions;
    private bool CanUndoManaged => !quitting && managedBase is string reviewed &&
        ManagedUndoable(reviewed, managedVersions.Saved, managedVersions.Applied, hadRuntime || runtime.Running);

    private async Task<(string? Saved, string? Applied)> ManagedRevisions()
    {
        var report = await Tool("profile", "revisions", "--state-dir", ManagedDirectory);
        return ((string?)report["saved"], (string?)report["last_applied"]);
    }

    private async Task PaintManaged(bool failed = false)
    {
        managedVersions = default;
        try
        {
            if (profilePath == null || !IsManaged(profilePath) || managedBase is not string reviewed) return;
            managedVersions = await ManagedRevisions();
            ManagedStatus.Text = ManagedVersion(reviewed, managedVersions.Saved, managedVersions.Applied,
                runtime.Running ? runtime.AppliedRevision : null, failed);
        }
        catch (Exception error) when (error is InvalidDataException or IOException or OperationCanceledException)
        { ManagedStatus.Text = "无法读取托管版本记录，生效状态未确认。"; }
        finally { UndoManaged.Visibility = CanUndoManaged ? Visibility.Visible : Visibility.Collapsed; }
    }

    private async void OpenManagedClick(object sender, RoutedEventArgs e) => await Action(async () => { await Preview(ManagedPath); });

    private async void SaveManagedClick(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        try
        {
            await SaveManagedCopy(async message =>
            {
                var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
                    Title = "保存托管副本", Content = message, PrimaryButtonText = "确认保存",
                    CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
                return await dialog.ShowAsync() == ContentDialogResult.Primary;
            });
        }
        catch (InvalidDataException) { ManagedStatus.Text = "保存未完成，请检查文件版本并重新打开托管副本。"; }
    });

    private async Task<bool> SaveManagedCopy(Func<string, Task<bool>> confirm)
    {
        if (profilePath == null || reviewedHash == null || hadRuntime || runtime.Running || quitting ||
            ruleStore != null || IsManaged(profilePath) || Format(profilePath) != "clash") throw new InvalidOperationException();
        var original = profilePath;
        var expected = managedBase;
        var hash = reviewedHash;
        using var stable = File.OpenRead(original);
        if (stable.Length is < 1 or > 8388608 || Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(stable)) != hash)
            throw new InvalidDataException();
        if (expected == null && File.Exists(ManagedPath))
        {
            ManagedStatus.Text = "已有托管副本，请先打开该副本再编辑。";
            return false;
        }
        var label = expected == null ? "创建本机托管副本" : $"更新托管版本 {expected[..12]}";
        if (!await confirm($"{label} → {hash[..12]}\n配置将以明文保存在本机应用目录，不会自动启动。")) return false;
        if (profilePath != original || reviewedHash != hash || hadRuntime || runtime.Running || quitting)
            throw new InvalidOperationException();
        Directory.CreateDirectory(ManagedDirectory);
        var args = new System.Collections.Generic.List<string> { "profile", "save", "--profile", original, "--state-dir", ManagedDirectory };
        if (expected != null) { args.Add("--expected"); args.Add(expected); }
        JsonObject result;
        try { result = await Tool(args.ToArray()); }
        catch (InvalidDataException)
        {
            // The store refuses for several reasons. Only a different saved revision is an external replacement.
            var current = await Tool("profile", "revisions", "--state-dir", ManagedDirectory);
            if ((string?)current["saved"] == expected) throw;
            ManagedStatus.Text = "托管副本已在应用外被替换，草稿未保存。请放弃此草稿，重新打开托管副本后再编辑。";
            return false;
        }
        if ((string?)result["status"] != "saved" || (string?)result["revision"] != hash.ToLowerInvariant())
            throw new InvalidDataException();
        await PickProfile(ManagedPath, hash);
        stable.Dispose();
        ClearSubscription();
        return true;
    }

    private async void UndoManagedClick(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        try
        {
            await UndoManagedSave(async message =>
            {
                var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
                    Title = "撤销本次保存", Content = message, PrimaryButtonText = "确认撤销",
                    CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
                return await dialog.ShowAsync() == ContentDialogResult.Primary;
            });
        }
        catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or OperationCanceledException)
        {
            managedVersions = default;
            ManagedStatus.Text = "撤销未确认，请重新打开托管副本核对版本后再试。";
        }
    });

    // The store replaces the saved document only while both revisions are still the ones the status line showed.
    private async Task<bool> UndoManagedSave(Func<string, Task<bool>> confirm)
    {
        if (!CanUndoManaged || managedVersions is not (string saved, string applied)) throw new InvalidOperationException();
        RequireDnsReviewed();
        if (!await confirm($"撤销托管版本 {saved[..12]} → {applied[..12]}\n将放弃上次生效后保存的所有修改，无法找回。恢复后不会自动连接。"))
            return false;
        if (!CanUndoManaged || managedVersions != (saved, applied)) throw new InvalidOperationException();
        RequireDnsReviewed();
        JsonObject result;
        try
        {
            result = await Tool("profile", "rollback", "--state-dir", ManagedDirectory,
                "--expected", saved, "--expected-applied", applied);
        }
        catch (InvalidDataException)
        {
            if (await ManagedRevisions() == (saved, applied))
            {
                Notice.Text = "未能撤销，托管副本未改变。请检查文件权限或占用情况后重试。";
                return false;
            }
            managedVersions = default;
            UndoManaged.Visibility = Visibility.Collapsed;
            ManagedStatus.Text = "托管版本已变化，未撤销。请重新打开托管副本核对版本。";
            return false;
        }
        if ((string?)result["status"] != "rolled_back" || (string?)result["revision"] != applied || (bool?)result["applied"] != false)
            throw new InvalidDataException();
        // Preview holds a read share through inspection, hashing and the paired store readback.
        await Preview(ManagedPath, restoredRevision: applied);
        if (managedVersions != (applied, applied)) throw new InvalidDataException();
        connectionFailure = null;
        ManagedStatus.Text = $"已撤销本次保存，托管副本已恢复到上次生效的版本 {applied[..12]}。待重连生效。";
        return true;
    }

    private static string Format(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".conf" => "surge", ".json" => "singbox", ".yaml" or ".yml" => "clash", _ => throw new InvalidDataException()
    };

    // Only structured counters and known diagnostic fields reach the UI.
    private static Task<JsonObject> Tool(params string[] arguments) => ToolInput(null, arguments);

    private const string LossyNotice = "此配置格式无法无损套用本机设置，未保存。请改用 Clash YAML 配置，或直接编辑源文件。";
    // Every other tool failure carries the default message, so existing handlers see the same exception type.
    private static bool Lossy(Exception error) => error is InvalidDataException && error.Message == LossyNotice;

    // Stderr may name local paths. Only whether it carries the fixed refusal text leaves this method.
    // The text is fixed by docs/CLIENT-CONTRACT.md.
    private static async Task<bool> RefusedAsLossy(Stream errors, CancellationToken token)
    {
        var kept = new byte[4096]; var buffer = new byte[4096]; int used = 0, count;
        while ((count = await errors.ReadAsync(buffer, token)) > 0)
        {
            int take = Math.Min(count, kept.Length - used);
            Buffer.BlockCopy(buffer, 0, kept, used, take); used += take;
        }
        return System.Text.Encoding.ASCII.GetString(kept, 0, used)
            .Contains("profile cannot be converted without loss", StringComparison.Ordinal);
    }

    private static async Task<JsonObject> ToolInput(byte[]? input, params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "cn.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = input != null,
          RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in arguments) start.ArgumentList.Add(arg);
        using var child = Process.Start(start) ?? throw new IOException();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var errors = RefusedAsLossy(child.StandardError.BaseStream, timeout.Token);
        try
        {
            if (input != null)
            {
                await child.StandardInput.BaseStream.WriteAsync(input, timeout.Token);
                child.StandardInput.Close();
            }
            using var output = new MemoryStream(); var buffer = new byte[8192]; int count;
            while ((count = await child.StandardOutput.BaseStream.ReadAsync(buffer, timeout.Token)) > 0)
            {
                // Runtime returns a JSON-escaped copy of up to 8 MiB of UTF-8 plus metadata.
                int limit = arguments is ["profile", "runtime", ..] ? 52 : 8;
                if (output.Length + count > limit * 1024 * 1024) throw new InvalidDataException();
                output.Write(buffer, 0, count);
            }
            await child.WaitForExitAsync(timeout.Token); bool lossy = await errors;
            if (child.ExitCode != 0) throw lossy ? new InvalidDataException(LossyNotice) : new InvalidDataException();
            output.Position = 0; return JsonNode.Parse(output)!.AsObject();
        }
        finally { if (!child.HasExited) child.Kill(true); }
    }

    private async Task<bool> Preview(string path, bool owned = false, Func<string, Task<bool>>? confirm = null,
        bool editing = false, Uri? subscription = null, string? restoredRevision = null)
    {
        if (hadRuntime || runtime.Running || quitting) throw new InvalidOperationException();
        RequireDnsReviewed();
        using var baseline = editing ? File.OpenRead(profilePath!) : null;
        if (baseline != null && (baseline.Length > EditLimit ||
            Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(baseline)) != reviewedHash))
            throw new SourceReplaced("配置文件已在应用外被替换，草稿未保存。请点“放弃编辑”放弃草稿，再重新打开编辑器读取当前内容。");
        using var stable = File.OpenRead(path);
        if (stable.Length is < 1 or > 8388608) throw new InvalidDataException();
        var check = await Tool("profile", "inspect", "--profile", path, "--format", Format(path));
        if ((string?)check["status"] != "ok") throw new InvalidDataException();
        var counts = check["counts"];
        string summary = $"{Format(path)} · {Number(counts?["nodes"])} 个节点 · {Number(counts?["groups"])} 个组 · {Number(counts?["rules"])} 条规则";
        if (profilePath != null && restoredRevision == null)
        {
            var diff = await Tool("profile", "diff", "--old", profilePath, "--new", path, "--old-format", Format(profilePath), "--new-format", Format(path), "--json");
            if ((string?)diff["status"] != "ok") throw new InvalidDataException();
            if ((string?)diff["old_mode"] != (string?)diff["new_mode"])
                summary += $"\n路由模式 {diff["old_mode"]} → {diff["new_mode"]}";
            if (diff["setting_changes"] is JsonObject settings)
                foreach (var (key, label) in new[] { ("mixed-port", "混合端口"), ("allow-lan", "允许局域网访问"), ("ipv6", "IPv6"), ("log-level", "日志级别"),
                    ("dns.enable", "启用 DNS"), ("dns.ipv6", "DNS IPv6"), ("dns.enhanced-mode", "DNS 模式") })
                    if (settings[key] is JsonArray { Count: 2 } change)
                        summary += $"\n{label} {change[0]} → {change[1]}";
            summary += $"\n节点 +{diff["nodes"]!["added"]!.AsArray().Count} / −{diff["nodes"]!["removed"]!.AsArray().Count} · 规则 {Number(diff["rules"]?["old_count"])} → {Number(diff["rules"]?["new_count"])}";
        }
        var composed = dns.Empty ? null : await ComposeDns(path, dns.Encode());
        if (composed != null) summary += "\n" + composed.Summary;
        if (restoredRevision == null && !await (confirm ?? ConfirmProfile)(summary)) return false;
        var inherited = editing ? managedBase : null;
        await PickProfile(path, requiredHash: restoredRevision, subscription: subscription, editing: editing);
        dnsSummary = composed?.Summary ?? "跟随订阅";
        if (inherited != null && !IsManaged(path))
        {
            managedBase = inherited;
            ManagedStatus.Text = "已选中会话副本，托管文件尚未更新。";
        }
        baseline?.Dispose();
        ClearSubscription(owned || string.Equals(subscriptionCache, path, StringComparison.OrdinalIgnoreCase) ? path : null);
        ConfigSummary.Text = summary; DoctorResult.Text = "等待检查";
        return true;
    }

    private async Task<bool> ConfirmProfile(string summary)
    {
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "配置导入预览", Content = summary,
            PrimaryButtonText = "使用此配置", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }

    // The teaching sample (fictional nodes, no secrets) is written to its own file and goes
    // through the same preview dialog, so it never replaces the current profile without consent.
    private async void ChooseSample(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext", "Samples");
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, "clashnext-sample.yaml");
        var written = await Tool("profile", "sample", "--output", path, "--force");
        if (written["bytes"] == null) throw new InvalidDataException();
        await Preview(path);
    });

    private async void InstallRules(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var key = SigningKey.Text.Trim();
        if (!System.Text.RegularExpressions.Regex.IsMatch(key, "^[a-fA-F0-9]{64}$")) { Notice.Text = "请输入 64 位十六进制公钥。"; return; }
        var picker = new global::Windows.Storage.Pickers.FileOpenPicker();
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(this));
        picker.FileTypeFilter.Add(".json");
        var manifest = await picker.PickSingleFileAsync(); if (manifest == null) return;
        var store = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext", "Rules", reviewedHash!, key.ToUpperInvariant());
        var report = await Tool("rules", "update", "--manifest", manifest.Path, "--public-key", key, "--state-dir", store);
        if (report["rule_count"] == null || report["length"] == null) throw new InvalidDataException();
        ruleStore = store;
        RuleReceipt.Text = $"签名已验证 · {Number(report["rule_count"])} 条规则 · CNRB {Number(report["length"])} B · 下次启动生效";
    });

    private async void CheckProfile(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        DoctorResult.Text = "正在检查…";
        try
        {
            var report = await Tool("doctor", "--profile", profilePath!, "--format", Format(profilePath!));
            var checks = report["checks"];
            if ((string?)checks?["integrity"]?["profile"] != "parsed") throw new InvalidDataException();
            DoctorResult.Text = $"配置解析通过 · DNS {checks?["dns"]?["status"]} · {Number(checks?["tls_clock"]?["trusted_roots"])} 个 TLS 信任根";
        }
        catch { DoctorResult.Text = "检查失败"; throw; }
    });
}
