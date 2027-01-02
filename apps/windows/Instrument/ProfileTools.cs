using System;
using System.IO;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static ClashNext.Windows.CnTool;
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
        ReplaceSessionCopy();
        return true;
    }

    private async void UndoManagedClick(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        try
        {
            await UndoManagedSave(async message =>
            {
                var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
                    Title = "撤销本次保存", Content = ReviewText(message), PrimaryButtonText = "确认撤销",
                    CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
                return await ShowProfileDialog(dialog) == ContentDialogResult.Primary;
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
        var scope = selections;
        var generation = profileReviewGeneration;
        var report = await Tool("profile", "revisions", "--state-dir", ManagedDirectory, "--compare-source");
        if (generation != profileReviewGeneration || !ReferenceEquals(scope, selections)) return false;
        if ((string?)report["saved"] != saved || (string?)report["last_applied"] != applied) return RefuseChangedVersion();
        if (!await confirm($"托管副本 {saved[..12]} → 上次生效 {applied[..12]}\n{ManagedComparison(report)}\n" +
            "将放弃上次生效后保存的所有修改，无法找回。恢复后待重连生效。")) return false;
        if (generation != profileReviewGeneration || !ReferenceEquals(scope, selections) || !CanUndoManaged ||
            managedVersions != (saved, applied)) return false;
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
            return RefuseChangedVersion();
        }
        if ((string?)result["status"] != "rolled_back" || (string?)result["revision"] != applied || (bool?)result["applied"] != false)
            throw new InvalidDataException();
        // Preview holds a read share through inspection, hashing and the paired store readback.
        await Preview(ManagedPath, restoredRevision: applied);
        if (managedVersions != (applied, applied)) throw new InvalidDataException();
        ManagedStatus.Text = $"已撤销本次保存，托管副本已恢复到上次生效的版本 {applied[..12]}。待重连生效。";
        return true;

        bool RefuseChangedVersion()
        {
            managedVersions = default;
            UndoManaged.Visibility = Visibility.Collapsed;
            ManagedStatus.Text = "托管版本已变化，未撤销。请重新打开托管副本核对版本。";
            return false;
        }
    }

    private static string Format(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".conf" => "surge", ".json" => "singbox", ".yaml" or ".yml" => "clash", _ => throw new InvalidDataException()
    };
    private static string FormatLabel(string path) => Format(path) switch
    {
        "surge" => "Surge CONF", "singbox" => "sing-box JSON", "clash" => "Clash YAML", _ => throw new InvalidDataException()
    };

    // Only structured counters and known diagnostic fields reach the UI.
    private static Task<JsonObject> Tool(params string[] arguments) => ToolInput(null, arguments);

    private const string LossyNotice = "此配置格式无法无损套用本机设置，未保存。请改用 Clash YAML 配置，或直接编辑源文件。";
    // Every other tool failure carries the default message, so existing handlers see the same exception type.
    private static bool Lossy(Exception error) => error is InvalidDataException && error.Message == LossyRefusal;

    private async Task<bool> Preview(string path, bool owned = false, Func<string, Task<bool>>? confirm = null,
        bool editing = false, SubscriptionReview? subscription = null, string? restoredRevision = null,
        string? compareWith = null, System.Action<string>? publishSync = null, string? candidateLabel = null)
    {
        if (hadRuntime || runtime.Running || quitting) throw new InvalidOperationException();
        RequireDnsReviewed();
        var generation = profileReviewGeneration;
        var scope = selections;
        var original = compareWith ?? profilePath;
        // Sync and backup recheck their own snapshots after the dialog. Keep local files
        // stable through review, but never compare a replaced file to itself as the old version.
        using var baseline = original != null && restoredRevision == null && publishSync == null ? File.OpenRead(original) : null;
        if (baseline != null && original == profilePath && (baseline.Length > (editing ? EditLimit : 8388608) ||
            Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(baseline)) != reviewedHash))
        {
            if (editing) throw new SourceReplaced("配置文件已在应用外被替换，草稿未保存。请点“放弃编辑”放弃草稿，再重新打开编辑器读取当前内容。");
            original = null;
        }
        using var stable = File.OpenRead(path);
        if (stable.Length is < 1 or > 8388608) throw new InvalidDataException();
        var check = await Tool("profile", "inspect", "--profile", path, "--format", Format(path));
        if ((string?)check["status"] != "ok") throw new InvalidDataException();
        var counts = check["counts"];
        string summary = $"{FormatLabel(path)} · {Number(counts?["nodes"])} 个节点 · {Number(counts?["groups"])} 个组 · {Number(counts?["rules"])} 条规则";
        var candidate = candidateLabel ?? (editing ? "编辑草稿" : subscription?.Source.Current.ToString() ?? ProfileSource(path));
        if (original != null && restoredRevision == null)
        {
            var diff = await Tool("profile", "diff", "--old", original, "--new", path, "--old-format", Format(original), "--new-format", Format(path), "--json");
            if ((string?)diff["status"] != "ok" || (string?)diff["origin"] != "offline_profile") throw new InvalidDataException();
            var from = original == profilePath ? ProfileSource(original) : "本机副本";
            var range = diff["source_range"] as JsonObject;
            var comparison = SourceRangeText(range);
            summary += $"\n来源：{from} → {candidate}\n{comparison}";
            bool modeChanged = (string?)diff["old_mode"] != (string?)diff["new_mode"];
            if (modeChanged)
                summary += $"\n路由模式 {ModeLabel((string?)diff["old_mode"])} → {ModeLabel((string?)diff["new_mode"])}";
            if (diff["setting_changes"] is JsonObject settings)
                foreach (var (key, label) in new[] { ("mixed-port", "混合端口"), ("allow-lan", "允许局域网访问"), ("ipv6", "IPv6"), ("log-level", "日志级别"),
                    ("dns.enable", "启用 DNS"), ("dns.ipv6", "DNS IPv6"), ("dns.enhanced-mode", "DNS 解析模式") })
                    if (settings[key] is JsonArray { Count: 2 } change)
                        summary += $"\n{label} {SettingValue(key, change[0])} → {SettingValue(key, change[1])}";
            if (diff["rules"] is not JsonObject rules || (bool?)rules["equal"] is not bool same ||
                (bool?)rules["order_changed"] is not bool reordered || rules["added_lines"] is not JsonArray added ||
                rules["removed_lines"] is not JsonArray removed) throw new InvalidDataException();
            // The lists are capped. Use their presence, never their size or private contents.
            bool edited = added.Count != 0 || removed.Count != 0 || (int?)rules["old_count"] != (int?)rules["new_count"];
            if (same && (edited || reordered)) throw new InvalidDataException();
            string ruleChange = same ? "未变" : !reordered ? "内容已变" : edited ? "内容和顺序已变" : "顺序已变";
            static (int Added, int Removed, int Changed) Counts(JsonNode? section) =>
                section is JsonObject obj && obj["added"] is JsonArray a && obj["removed"] is JsonArray r && obj["changed"] is JsonArray c
                    ? (a.Count, r.Count, c.Count) : throw new InvalidDataException();
            var nodes = Counts(diff["nodes"]);
            var groups = Counts(diff["groups"]);
            summary += $"\n节点 +{nodes.Added} / −{nodes.Removed} · 规则 {Number(rules["old_count"])} → {Number(rules["new_count"])}（{ruleChange}）";
            summary += $"\n修改节点 {nodes.Changed} · 组 +{groups.Added} / −{groups.Removed} / 修改 {groups.Changed}";
            if (comparison != RangeUnavailable && range?["first_line"] != null && same && !modeChanged &&
                diff["setting_changes"] is null or JsonObject { Count: 0 } && nodes == (0, 0, 0) && groups == (0, 0, 0))
                summary += "\n上述项目未变，但原文不同。请核对注释、换行或其他未列出的设置。";
        }
        else if (restoredRevision == null)
            summary += $"\n来源：{candidate}\n原文对照：" + (profilePath == null ? "尚无旧版。" : "旧版已被替换，无法对照。");
        var composed = await ComposeDns(path, dns.Encode());
        if (restoredRevision == null)
        {
            if (generation != profileReviewGeneration || !ReferenceEquals(scope, selections) ||
                !await (confirm ?? ConfirmProfile)(summary + "\n" + composed.Description)) return false;
            if (generation != profileReviewGeneration || !ReferenceEquals(scope, selections)) throw new InvalidOperationException();
            RequireDnsReviewed();
        }
        var inherited = editing ? managedBase : null;
        await PickProfile(path, requiredHash: restoredRevision, subscription: subscription, editing: editing, publishSync: publishSync);
        reviewedDns = composed;
        if (inherited != null && !IsManaged(path))
        {
            managedBase = inherited;
            ManagedStatus.Text = "已选中会话副本，托管文件尚未更新。";
        }
        baseline?.Dispose();
        ReplaceSessionCopy(owned || string.Equals(subscriptionCache, path, StringComparison.OrdinalIgnoreCase) ? path : null);
        ConfigSummary.Text = summary; DoctorResult.Text = "等待检查";
        return true;
    }

    private string ModuleDirectory => Path.Combine(Path.GetDirectoryName(DnsFile)!, "Modules",
        IsManaged(profilePath!) ? "managed" : selections!.Id);

    private static string ModuleRevision(JsonObject report)
    {
        if ((string?)report["revision"] is not { Length: 64 } revision ||
            !System.Text.RegularExpressions.Regex.IsMatch(revision, "^[0-9a-f]{64}$") || (bool?)report["applied"] != false)
            throw new InvalidDataException();
        return revision;
    }

    private Task<JsonObject> ModuleCommand(byte[] request, string? expected = null, string? output = null, bool allowRemote = false)
    {
        if (request.Length is < 1 or > 2097152 || profilePath == null || Format(profilePath) != "clash" ||
            hadRuntime || runtime.Running || quitting || ruleStore != null || selections == null) throw new InvalidOperationException();
        RequireDnsReviewed();
        var path = Path.GetFullPath(profilePath);
        var hash = reviewedHash;
        var directory = ModuleDirectory;
        return Task.Run(async () =>
        {
            using var profile = File.OpenRead(path);
            if (profile.Length is < 1 or > 8388608 || Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(profile)) != hash)
                throw new SourceReplaced("配置已变更，请重新导入后再审阅模块。");
            var args = new System.Collections.Generic.List<string> { "module", "library", "--profile", path, "--state-dir", Directory.CreateDirectory(directory).FullName };
            if (expected != null) args.AddRange(["--expect-revision", expected]);
            if (output != null) args.AddRange(["--output", output]);
            if (allowRemote) args.Add("--allow-remote");
            return await ToolInput(request, args.ToArray());
        });
    }

    private async Task<JsonObject> ModuleRequest(byte[] request, string? expected = null, string? output = null, bool allowRemote = false)
    {
        var report = await ModuleCommand(request, expected, output, allowRemote);
        var token = ModuleRevision(report);
        if (expected != null && (token != expected || (string?)report["status"] != (output == null ? "saved" : "rendered")))
            throw new InvalidDataException();
        return report;
    }

    private static string[] ModuleLabels(JsonObject report)
    {
        var entries = report["entries"]!.AsArray();
        var labels = new string[entries.Count];
        for (int i = 0; i < entries.Count; ++i)
        {
            var row = entries[i]!;
            if ((int?)row["index"] != i || (string?)row["digest"] is not { Length: 64 } digest ||
                !System.Text.RegularExpressions.Regex.IsMatch(digest, "^[0-9a-f]{64}$")) throw new InvalidDataException();
            var host = (string?)row["remote_host"];
            if (host != null && (!System.Text.RegularExpressions.Regex.IsMatch(host, @"\A[a-z0-9.-]{1,253}\z") ||
                !host.Contains('.') || Uri.CheckHostName(host) != UriHostNameType.Dns)) throw new InvalidDataException();
            int deferred = 0;
            foreach (var pair in row["deferred"]!.AsObject()) deferred += pair.Value!.GetValue<int>();
            labels[i] = $"{i + 1} · {digest[..12]} · {((bool)row["enabled"]! ? "已开启" : "已关闭")} · 参数 {Number(row["arguments"])}\n" +
                (host == null ? "" : $"来源域名：{host}\n") +
                $"规则 {Number(row["rules"])} / 重复 {Number(row["duplicate_rule_selectors"])} · 主机 {Number(row["hosts"])} / 覆盖 {Number(row["host_overrides"])}\n" +
                $"未生效 {deferred} 条 · MITM 域名 {Number(row["mitm_hostnames"])} 个";
        }
        return labels;
    }

    private static byte[] ModuleInput(string op, int index, int destination, string source, string arguments)
    {
        var input = new JsonObject { ["op"] = op };
        if (op is "update" or "enable" or "disable" or "move" or "remove")
        {
            if (index < 0) throw new InvalidDataException();
            input["index"] = index;
        }
        if (op is "add" or "update")
        {
            if (StrictUtf8.GetByteCount(source) is < 1 or > 1048576) throw new InvalidDataException();
            input["source"] = source;
        }
        if (op is "enable" or "disable") { input["op"] = "enable"; input["enabled"] = op == "enable"; }
        if (op == "move") input["to"] = destination;
        return EncodeModule(input, op is "add" or "update" ? arguments : null);
    }

    private static byte[] EncodeModule(JsonObject input, string? arguments)
    {
        if (arguments != null)
        {
            var pairs = new JsonArray();
            foreach (var line in arguments.ReplaceLineEndings("\n").Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                int split = line.IndexOf('=');
                if (split < 1) throw new InvalidDataException();
                pairs.Add(new JsonArray(line[..split], line[(split + 1)..]));
            }
            input["arguments"] = pairs;
        }
        return System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(input, new System.Text.Json.JsonSerializerOptions
            { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    }

    private readonly record struct RemoteTarget(string Host, int Index, bool Enabled);

    private sealed class RemoteModulePanel
    {
        public readonly TextBox Address = new() { Header = "模块网址（HTTPS）", IsSpellCheckEnabled = false,
            FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["CodeFont"],
            IsTextPredictionEnabled = false, AcceptsReturn = true, MaxHeight = 80, TextWrapping = TextWrapping.Wrap };
        public readonly TextBox Arguments = new() { Header = "参数（每行 名称=值，更新时留空将清除旧参数）",
            FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["CodeFont"],
            Height = 70, AcceptsReturn = true, IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
        public readonly StackPanel View;

        public RemoteModulePanel()
        {
            var hint = new TextBlock { TextWrapping = TextWrapping.Wrap,
                Text = "仅限公网域名和 443 端口，不含凭据、查询或片段，最多 8192 字节。预览和确认各下载一次。" };
            View = new StackPanel { Spacing = 8, Children = { Address, hint, Arguments } };
        }

        public (byte[] Request, RemoteTarget Target) Read(string op, int index, JsonArray entries)
        {
            var url = Address.Text;
            if (StrictUtf8.GetByteCount(url) is < 1 or > 8192 || !url.StartsWith("https://", StringComparison.Ordinal) ||
                !Uri.TryCreate(url, UriKind.Absolute, out var uri) || !uri.IsWellFormedOriginalString() ||
                uri.HostNameType != UriHostNameType.Dns || !uri.Host.Contains('.') || uri.Port != 443 ||
                uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0)
                throw new InvalidDataException();
            // Forward the original bytes. The CLI checks canonical spelling, DNS and public addresses.
            var input = new JsonObject { ["op"] = op, ["url"] = url };
            bool enabled = false;
            if (op == "remote_add") index = entries.Count;
            else if (op == "remote_update" && index >= 0 && index < entries.Count)
            {
                input["index"] = index;
                enabled = (bool)entries[index]!["enabled"]!;
            }
            else throw new InvalidDataException();
            return (EncodeModule(input, Arguments.Text), new RemoteTarget(uri.IdnHost, index, enabled));
        }
    }

    private static string ModuleSummary(JsonObject preview, RemoteTarget? remote)
    {
        var labels = ModuleLabels(preview);
        if (remote is not { } target) return labels.Length == 0 ? "空模块库" : string.Join("\n\n", labels);
        int index = target.Index;
        if (index < 0 || index >= labels.Length) throw new InvalidDataException();
        var row = preview["entries"]![index]!;
        if ((string?)row["remote_host"] != target.Host || (bool?)row["enabled"] != target.Enabled)
            throw new InvalidDataException();
        var summary = $"{labels[index]}\nSHA-256：{row["digest"]}\n\n" +
            "确认时会再次下载。来源、内容、参数、模块库或配置变化后须重新预览。仅保存到本机，不切换配置，不授权脚本、重写或 MITM。";
        if (labels.Length == 1) return summary;
        return summary + "\n\n其他模块（靠后者优先）" +
            (index == 0 ? "" : "\n\n" + string.Join("\n\n", labels, 0, index)) +
            (index == labels.Length - 1 ? "" : "\n\n" + string.Join("\n\n", labels, index + 1, labels.Length - index - 1));
    }

    private static readonly byte[] ListModules = "{\"op\":\"list\"}"u8.ToArray();

    private async Task<bool> ReviewModules(string listRevision, byte[] request, bool render,
        Func<string, Task<bool>> approve, Func<string, Task<bool>>? compare = null, RemoteTarget? remote = null)
    {
        var selection = selections;
        var preview = await ModuleRequest(request, allowRemote: remote.HasValue);
        if ((string?)preview["status"] != "preview" || ModuleRevision(await ModuleRequest(ListModules)) != listRevision ||
            !ReferenceEquals(selection, selections)) throw new InvalidDataException();
        var token = ModuleRevision(preview);
        if (!await approve(ModuleSummary(preview, remote))) return false;
        if (!ReferenceEquals(selection, selections)) throw new InvalidOperationException();
        if (!render)
        {
            await ModuleRequest(request, token, allowRemote: remote.HasValue);
            return true;
        }
        string output = CachePath("yaml");
        bool created = false;
        try
        {
            await ModuleRequest(request, token, output);
            created = true;
            return await Preview(output, owned: true, editing: true, candidateLabel: "模块候选", confirm: async diff =>
            {
                if (!await (compare ?? ConfirmProfile)(diff)) return false;
                if (ModuleRevision(await ModuleRequest(request)) != token) throw new InvalidDataException();
                return true;
            });
        }
        finally { if (created && profilePath != output) ReleaseCache(output); }
    }

    private static string RuleCounts(Runtime.RewriteCounts counts) =>
        $"本地映射 {counts.MapLocal} · 网址 {counts.Url} · 头部 {counts.Header} · 正文 {counts.Body}";

    private static string RewriteSummary(JsonObject report, bool test, out Runtime.RewriteCounts rules)
    {
        if ((string?)report["status"] != "ok" || (string?)report["origin"] != "offline_profile" ||
            (bool?)report["applied"] != false || report["counts"] is not JsonObject counts)
            throw new InvalidDataException();
        static uint Count(JsonObject row, string key) => row[key]?.GetValue<uint>() ?? throw new InvalidDataException();
        rules = Runtime.RewriteCounts.From(counts);
        string summary = $"离线检查 · 未生效 · 已启用模块 {Count(report, "modules")}\n" + RuleCounts(rules);
        if (!test) return summary;
        if (report["match"] is not JsonObject match) throw new InvalidDataException();
        var action = (string?)match["action"];
        string label = action switch
        {
            "map_local" => "本地映射", "redirect" => "重定向", "synthetic" => "合成响应",
            "retarget" => "改写目标", "ignored_retarget" => "忽略目标改写", "forward" => "原样转发",
            _ => throw new InvalidDataException()
        };
        summary += $"\n试匹配：{label}";
        if (action != "forward") summary += $" · 索引 {Count(match, "index")}";
        if (action is "map_local" or "redirect" or "synthetic") return summary + $" · 状态码 {Count(match, "status")}";
        if (match["eligible"] is not JsonObject eligible || eligible["request_headers"] is not JsonArray requests ||
            eligible["response_headers"] is not JsonArray responses || eligible["response_bodies"] is not JsonArray bodies)
            throw new InvalidDataException();
        return summary + $"\n可匹配：请求头 {requests.Count} · 响应头 {responses.Count} · 响应正文 {bodies.Count}";
    }

    private async void ReviewRewriteClick(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        try
        {
            await ReviewRewriteStart(async summary =>
            {
                var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
                    Title = "仅为本次本地连接启用重写？", Content = new ScrollViewer { Content = new TextBlock
                        { Text = summary, TextWrapping = TextWrapping.Wrap } }, PrimaryButtonText = "授权并连接",
                    CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
                return await dialog.ShowAsync() == ContentDialogResult.Primary;
            });
        }
        catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or
            UnauthorizedAccessException or OperationCanceledException or System.Net.Http.HttpRequestException)
        {
            Notice.Text = runtime.Running ? "请刷新命中，核对本次连接的重写状态。" :
                "未能启用重写。请核对配置、端口和已开启的模块后重新审阅。";
        }
    });

    private async Task ReviewRewriteStart(Func<string, Task<bool>> confirm)
    {
        var source = selections;
        var list = await ModuleRequest(ListModules);
        var revision = ModuleRevision(list);
        var report = await ModuleCommand(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new { op = "rewrite_inspect", revision }));
        var summary = RewriteSummary(report, false, out var counts);
        if (counts is { MapLocal: 0, Url: 0, Header: 0, Body: 0 })
        {
            Notice.Text = "已开启的模块中没有可加载的重写规则。";
            return;
        }
        if (!ReferenceEquals(source, selections)) throw new InvalidOperationException();
        var scope = new Runtime.RewriteScope(ModuleDirectory, revision, counts);
        if (!await confirm($"{identity}\n模块版本 {revision[..12]}\n{summary}\n\n" +
            "仅用于你拥有或获准处理的流量。本机 Mixed 端口会按已开启模块的快照映射或改写明文 HTTP/1.x 请求和响应。" +
            "不解密 HTTPS，不启用脚本、系统代理或增强模式。暂停后可恢复同一快照；断开即撤销，再次加载须重新审阅。")) return;
        if (!ReferenceEquals(source, selections) || hadRuntime || runtime.Running || quitting || ruleStore != null)
            throw new InvalidOperationException();
        connectionFailure = null;
        await StartVerified(smoke, rewrite: scope);
        if (!hadRuntime && connectionFailure != null) Notice.Text = connectionFailure;
    }

    private Runtime.RewriteReading? displayedRewrite;
    private void PaintRewriteControls()
    {
        bool granted = runtime.CanControlRewrites;
        ReviewRewrite.Visibility = hadRuntime ? Visibility.Collapsed : Visibility.Visible;
        ReviewRewrite.IsEnabled = LocalModules.IsEnabled;
        RewriteActions.Visibility = granted ? Visibility.Visible : Visibility.Collapsed;
        RefreshRewrite.IsEnabled = StopRewrite.IsEnabled = granted && !busy;
        var reading = granted ? runtime.Rewrites : null;
        ToggleRewrite.IsEnabled = granted && !busy && reading != null;
        if (reading != null && ReferenceEquals(displayedRewrite, reading)) return;
        displayedRewrite = reading;
        if (reading == null)
        {
            ToggleRewrite.Content = "暂停重写";
            RewriteState.Text = granted ? "重写状态未确认，请刷新命中或断开撤销。" :
                hadRuntime ? "本次连接未授权重写。" : "仅限本地 Clash YAML 连接。普通连接不会启用重写。";
            return;
        }
        ToggleRewrite.Content = reading.Enabled ? "暂停重写" : "恢复重写";
        RewriteState.Text = $"{(reading.Enabled ? "已启用" : "已暂停")} / 本次快照 · {RuleCounts(reading.Counts)}\n" +
            $"实际命中 / 本地映射 {reading.MapLocal} · 网址 {reading.Url} · 请求头 {reading.RequestHeaders} · 响应头 {reading.ResponseHeaders} · 响应正文 {reading.ResponseBody}";
    }

    private async void RefreshRewriteClick(object sender, RoutedEventArgs e) => await Action(runtime.RefreshRewrites);
    private async void ToggleRewriteClick(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (runtime.Rewrites is { } reading) await runtime.SetRewrites(!reading.Enabled, reading.Generation);
    });
    private async void StopRewriteClick(object sender, RoutedEventArgs e) => await Action(StopConnection);

    private sealed class RewritePanel
    {
        public readonly TextBox Input = new() { Header = "试匹配网址（HTTP 或 HTTPS）", IsSpellCheckEnabled = false,
            FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["CodeFont"],
            IsTextPredictionEnabled = false, AcceptsReturn = true, MaxHeight = 80, TextWrapping = TextWrapping.Wrap };
        public readonly Button Inspect = new() { Content = "重写检查" };
        public readonly Button Test = new() { Content = "试匹配" };
        public readonly TextBlock Result = new() { TextWrapping = TextWrapping.Wrap };
        public readonly StackPanel View;
        private readonly MainWindow owner;
        private int generation;
        public string Revision = "";

        public RewritePanel(MainWindow owner)
        {
            this.owner = owner;
            var scope = new TextBlock { Text = "仅检查本配置已保存并开启的模块。不联网，不启用重写或 MITM。", TextWrapping = TextWrapping.Wrap };
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { Inspect, Test } };
            View = new StackPanel { Spacing = 8, Children = { scope, Input, buttons, Result } };
            Input.TextChanging += (_, _) => Reset();
            Inspect.Click += async (_, _) => await Run(false);
            Test.Click += async (_, _) => await Run(true);
        }

        public void Reset()
        {
            generation++;
            Result.Text = "";
        }

        public async Task Run(bool test)
        {
            int current = ++generation;
            var selection = owner.selections;
            bool IsCurrent() => generation == current && ReferenceEquals(selection, owner.selections);
            Inspect.IsEnabled = Test.IsEnabled = false;
            Result.Text = "正在离线检查…";
            try
            {
                var input = new JsonObject { ["op"] = test ? "rewrite_test" : "rewrite_inspect" };
                if (test)
                {
                    var url = Input.Text;
                    if (StrictUtf8.GetByteCount(url) is < 1 or > 8192) throw new InvalidDataException();
                    input["url"] = url;
                }
                var report = await owner.ModuleCommand(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(input));
                if (!IsCurrent()) return;
                // Read-only replies carry no revision. Compare against the list still on screen.
                var revision = ModuleRevision(await owner.ModuleRequest(ListModules));
                if (IsCurrent())
                    Result.Text = revision == Revision ? RewriteSummary(report, test, out _) : "模块库已更改，请重新读取。";
            }
            catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or
                ArgumentException or OperationCanceledException or System.ComponentModel.Win32Exception or System.Text.Json.JsonException or
                FormatException or UnauthorizedAccessException)
            {
                if (IsCurrent())
                    Result.Text = test ? "试匹配失败。请检查模块和网址，仅限单个不含用户信息的 HTTP 或 HTTPS 网址，最多 8192 字节。" : "重写检查失败，请重新读取配置和模块库。";
            }
            finally
            {
                if (generation == current && !IsCurrent()) Reset();
                Inspect.IsEnabled = Test.IsEnabled = true;
            }
        }
    }

    private async void EditModules(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var list = new ListView { Height = 180, SelectionMode = ListViewSelectionMode.Single };
        var selection = selections;
        string[] ops = ["add", "update", "enable", "disable", "move", "remove", "rollback", "render", "remote_add", "remote_update"];
        string[] names = ["导入（默认关闭）", "替换原文与参数", "开启", "关闭", "移动", "移除", "离线回滚上次修改", "生成离线候选",
            "远程添加（默认关闭）", "远程更新（保留开关）"];
        var action = new ComboBox { Header = "操作", ItemsSource = names, SelectedIndex = 0 };
        var code = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["CodeFont"];
        var source = new TextBox { Header = "本机模块原文", FontFamily = code, Height = 120, AcceptsReturn = true, IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
        var args = new TextBox { Header = "参数（每行 名称=值）", FontFamily = code, Height = 70, AcceptsReturn = true, IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
        var to = new NumberBox { Header = "目标序号（从 1 开始）", Minimum = 1, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var note = new TextBlock { TextWrapping = TextWrapping.Wrap };
        var scope = new TextBlock { Text = "靠后者优先。仅合成规则与主机，不启用脚本、重写或 MITM。", TextWrapping = TextWrapping.Wrap };
        var rewrite = new RewritePanel(this);
        var remote = new RemoteModulePanel();
        var panel = new StackPanel { Spacing = 8, Children = { scope, list, action, note, source, args, remote.View, to, rewrite.View } };
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "本机模块库",
            Content = new ScrollViewer { Content = panel }, PrimaryButtonText = "预览操作", SecondaryButtonText = "重新读取",
            CloseButtonText = "关闭", DefaultButton = ContentDialogButton.Close };
        void Options()
        {
            var op = action.SelectedIndex < 0 ? null : ops[action.SelectedIndex];
            bool download = op is "remote_add" or "remote_update";
            source.Visibility = args.Visibility = op is "add" or "update" ? Visibility.Visible : Visibility.Collapsed;
            to.Visibility = op == "move" ? Visibility.Visible : Visibility.Collapsed;
            remote.View.Visibility = download ? Visibility.Visible : Visibility.Collapsed;
            dialog.PrimaryButtonText = download ? "下载并预览" : "预览操作";
            dialog.IsPrimaryButtonEnabled = op != null && (op != "remote_update" || list.SelectedIndex >= 0);
        }
        dialog.Closed += (_, _) => rewrite.Reset();
        list.SelectionChanged += (_, _) => { rewrite.Reset(); Options(); };
        remote.Address.TextChanging += (_, _) => rewrite.Reset();
        remote.Arguments.TextChanging += (_, _) => rewrite.Reset();
        source.TextChanging += (_, _) => rewrite.Reset();
        args.TextChanging += (_, _) => rewrite.Reset();
        to.ValueChanged += (_, _) => rewrite.Reset();
        action.SelectionChanged += (_, _) => { note.Text = ""; rewrite.Reset(); Options(); };
        Options();
        while (true)
        {
            var current = await ModuleRequest(ListModules);
            if (!ReferenceEquals(selection, selections)) throw new InvalidOperationException();
            var labels = ModuleLabels(current);
            rewrite.Revision = ModuleRevision(current);
            list.ItemsSource = labels;
            list.SelectedIndex = -1;
            list.Visibility = labels.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            dialog.Title = $"本机模块库 · {labels.Length} 项";
            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.None) return;
            if (!ReferenceEquals(selection, selections)) throw new InvalidOperationException();
            if (result == ContentDialogResult.Secondary) { note.Text = "已重新读取。"; continue; }
            string op = ops[action.SelectedIndex];
            int index = list.SelectedIndex;
            bool download = op is "remote_add" or "remote_update";
            try
            {
                if (op == "move" && (!double.IsFinite(to.Value) || to.Value != Math.Truncate(to.Value) || to.Value < 1 || to.Value > labels.Length))
                    throw new InvalidDataException();
                byte[] input;
                RemoteTarget? target = null;
                if (download)
                {
                    (input, target) = remote.Read(op, index, current["entries"]!.AsArray());
                    Notice.Text = "正在下载模块以供审阅…";
                }
                else input = ModuleInput(op, index, op == "move" ? (int)to.Value - 1 : 0, source.Text, args.Text);
                var title = names[action.SelectedIndex];
                if (op is "update" or "remote_update" or "enable" or "disable" or "remove" or "move") title += $" · 第 {index + 1} 项";
                bool accepted = await ReviewModules(ModuleRevision(current), input, op == "render", async summary =>
                {
                    if (download) Notice.Text = "";
                    var confirm = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = title,
                        Content = new ScrollViewer { Content = new TextBlock { Text = summary, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true } },
                        PrimaryButtonText = download ? "再次下载并保存" : op == "render" ? "生成并比较" : "仅保存到模块库",
                        CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
                    if (await confirm.ShowAsync() != ContentDialogResult.Primary) return false;
                    if (download) Notice.Text = "正在再次下载并核对版本…";
                    return true;
                }, remote: target);
                if (accepted && op == "render") return;
                if (accepted && download) remote.Address.Text = remote.Arguments.Text = "";
                else if (accepted) source.Text = args.Text = "";
                note.Text = accepted ? "模块库已保存，当前配置未切换。" : "已取消。";
            }
            catch (SourceReplaced replaced) { Notice.Text = replaced.Message; return; }
            catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or
                ArgumentException or OperationCanceledException or System.ComponentModel.Win32Exception or System.Text.Json.JsonException or
                FormatException or UnauthorizedAccessException)
            {
                note.Text = download ? "未确认保存。请核对网址、参数和网络，重新读取模块库后再预览。" :
                    "未确认操作。请检查选择、参数、策略或版本冲突，重新读取后再试。";
            }
            if (download) Notice.Text = "";
        }
    });
    private async Task<bool> ConfirmProfile(string summary)
    {
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "配置导入预览",
            Content = ReviewText(summary + "\n确认后待重连生效，不会自动连接。"),
            PrimaryButtonText = "使用此配置", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        return await ShowProfileDialog(dialog) == ContentDialogResult.Primary;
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
