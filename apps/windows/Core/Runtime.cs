using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public sealed partial class Runtime : IDisposable
{
    private Process? process;
    private HttpClient? controller;
    private KillOnCloseJob? job;
    public int Pid => process is { HasExited: false } ? process.Id : throw new InvalidOperationException();
    public bool Running => process is { HasExited: false } && controller != null;
    // A Runtime is reused across reconnects; neither the PID nor the listening port is a session identity.
    public ulong SessionId { get; private set; }
    public string? Listener { get; private set; }
    public IPEndPoint? DnsListener { get; private set; }
    public bool PersistMode { get; init; }
    public string? TrafficHistoryRoot { get; init; }
    public bool? TrafficHistoryBound { get; private set; }
    public sealed record SelectionScope(string Id, string StateDirectory);
    public readonly record struct RewriteCounts(uint MapLocal, uint Url, uint Header, uint Body)
    {
        public static RewriteCounts From(JsonNode? counts)
        {
            uint Count(string key) => counts?[key]?.GetValue<uint>() ?? throw new InvalidDataException();
            return new(Count("map_local"), Count("url"), Count("header"), Count("body"));
        }
    }
    public sealed record RewriteScope(string LibraryDirectory, string Revision, RewriteCounts Counts);
    public sealed record RewriteReading(bool Enabled, ulong Generation, RewriteCounts Counts,
        ulong MapLocal, ulong Url, ulong RequestHeaders, ulong ResponseHeaders, ulong ResponseBody);
    private bool rewriteAuthorized;
    public bool CanControlRewrites => Running && rewriteAuthorized;
    public RewriteReading? Rewrites { get; private set; }
    private string? selectionRevision;
    public bool CanSaveSelection => Running && selectionRevision != null;
    public sealed record ModeSetting(string Value, bool Inherited, string Revision, string RuntimeRevision);
    public ModeSetting? ReviewedMode { get; private set; }
    // The managed revision this session reported after binding its listeners.
    public string? AppliedRevision { get; private set; }
    private TunRoutes? routes;
    private ProxyLease? ownership;
    private EventWaitHandle? machineOwner;
    public record TunReading(uint Index, ulong Received, ulong Sent, ulong Dropped);
    public TunReading? Tun { get; private set; }
    public bool TunActive => Running && Tun != null;
    public sealed class TunRouteException : InvalidOperationException
    {
        internal TunRouteException(string reason) : base(reason) { }
    }
    public static string? TunUnavailable(bool sandbox = false)
    {
        try
        {
            using var trusted = WintunTrust.Open();
            using var probe = new TunRoutes(sandbox);
            if (GuardClient.Pending) return "WinINet 等待恢复";
            return null;
        }
        catch (UnauthorizedAccessException) { return "需管理员权限"; }
        catch (FileNotFoundException) { return "请管理员在 System32 部署官方 x64 wintun.dll 和独立核验的 ClashNext-Wintun.sha256"; }
        catch (CryptographicException) { return "Wintun 签名或摘要不可信"; }
        catch (TunRoutes.EgressUnavailable error) { return error.Message; }
        catch { return "驱动或 IPv4 / IPv6 出口不可用"; }
    }

    public readonly record struct Gateway(uint Index, ulong Luid, ushort Family, ulong High, ulong Low, uint Scope);

    public static bool IsPreferredGateway(Gateway expected,
        IEnumerable<(Gateway Gateway, uint RouteMetric, uint LinkMetric)> routes)
    {
        ulong lowest = ulong.MaxValue;
        bool preferred = false;
        foreach (var (gateway, route, link) in routes)
        {
            ulong metric = (ulong)route + link;
            if (metric < lowest) { lowest = metric; preferred = gateway == expected; }
            else if (metric == lowest) preferred = false;
        }
        return preferred;
    }

    // Presence is necessary, not sufficient: TunRoutes also checks both best routes and adapters.
    public static string? MissingDefaultRoute(bool ipv4, bool ipv6) => (ipv4, ipv6) switch
    {
        (true, true) => null,
        (true, false) => "缺少 IPv6 默认路由，未启用双栈 TUN",
        (false, true) => "缺少 IPv4 默认路由，未启用双栈 TUN",
        _ => "缺少 IPv4 和 IPv6 默认路由，未启用双栈 TUN"
    };

    private static string? HistoryDirectory(string root)
    {
        try
        {
            if (!Path.IsPathFullyQualified(root) || root.StartsWith(@"\\", StringComparison.Ordinal) ||
                new DriveInfo(root).DriveType != DriveType.Fixed) return null;
            for (DirectoryInfo? parent = new(root); parent != null; parent = parent.Parent)
                if ((parent.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                    return null;
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User is not { } user) return null;
            var folder = new DirectoryInfo(Path.Combine(root, "TrafficHistory"));
            if (!folder.Exists)
            {
                var acl = new DirectorySecurity();
                acl.SetAccessRuleProtection(true, false);
                acl.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                folder.Create(acl);
                folder.Refresh();
            }
            if ((folder.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                return null;
            // Never take over or relax permissions on a pre-existing shared directory.
            var security = folder.GetAccessControl();
            if (!security.AreAccessRulesProtected || security.GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>().Any(rule => rule.AccessControlType == AccessControlType.Allow &&
                    !user.Equals(rule.IdentityReference))) return null;
            return folder.FullName;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or ArgumentException or NotSupportedException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    public async Task Start(string profile, bool sandbox = false, int? port = null, string? ruleStore = null,
        string? managedRevision = null, bool tun = false, string? settingsFile = null, string? runtimeRevision = null,
        bool enableDns = false, SelectionScope? selections = null, RewriteScope? rewrite = null, bool sessionHealthProbes = false)
    {
        if (process != null) throw new InvalidOperationException();
        string format = Path.GetExtension(profile).ToLowerInvariant() switch
        {
            ".yaml" or ".yml" => "clash", ".conf" => "surge", ".json" => "singbox",
            _ => throw new ArgumentException()
        };
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "cn.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string arg in new[] { "proxy", "serve", "--profile", Path.GetFullPath(profile), "--format", format,
            "--http-controller", "127.0.0.1:0", "--controller-secret", token, "--private-request-control", "--allow-network-control" })
            start.ArgumentList.Add(arg);
        if (sessionHealthProbes)
        {
            if (tun || ruleStore != null || rewrite != null) throw new InvalidOperationException();
            start.ArgumentList.Add("--session-health-probes");
        }
        if (rewrite != null)
        {
            if (tun || ruleStore != null || format != "clash" || !Path.IsPathFullyQualified(rewrite.LibraryDirectory))
                throw new InvalidOperationException();
            start.ArgumentList.Add("--rewrite-library-dir");
            start.ArgumentList.Add(rewrite.LibraryDirectory);
            start.ArgumentList.Add("--rewrite-library-revision");
            start.ArgumentList.Add(rewrite.Revision);
            start.ArgumentList.Add("--allow-rewrite-control");
        }
        if (port is int requested)
        {
            if (requested is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
            start.ArgumentList.Add("--listen");
            start.ArgumentList.Add($"127.0.0.1:{requested}");
        }
        if (settingsFile != null)
        {
            start.ArgumentList.Add("--settings-file");
            start.ArgumentList.Add(Path.GetFullPath(settingsFile));
        }
        if (PersistMode)
        {
            if (settingsFile == null) throw new InvalidOperationException();
            start.ArgumentList.Add("--persist-mode");
        }
        // Signed rules disable managed checkpoints, not the profile's selection store.
        if (selections != null || managedRevision != null)
        {
            start.ArgumentList.Add("--state-dir");
            start.ArgumentList.Add(selections?.StateDirectory ?? Path.GetDirectoryName(Path.GetFullPath(profile))!);
        }
        if (managedRevision != null)
        {
            if (ruleStore != null || format != "clash") throw new InvalidOperationException();
            start.ArgumentList.Add("--managed-revision");
            start.ArgumentList.Add(managedRevision);
        }
        if (selections != null)
        {
            start.ArgumentList.Add("--selection-id");
            start.ArgumentList.Add(selections.Id);
        }
        if (ruleStore != null) { start.ArgumentList.Add("--rule-state-dir"); start.ArgumentList.Add(ruleStore); }
        if (sandbox) start.ArgumentList.Add("--sandbox-loopback");
        // Wintun already shares its in-memory resolver with the controller.
        if (enableDns && !tun) start.ArgumentList.Add("--enable-dns");
        try
        {
            using var pinnedProfile = tun || PersistMode ? File.OpenRead(Path.GetFullPath(profile)) : null;
            using var pinnedSettings = (tun || PersistMode) && settingsFile != null ? File.OpenRead(Path.GetFullPath(settingsFile)) : null;
            var settings = settingsFile != null && (tun || port == null) ? DnsOverrides.Load(settingsFile) : null;
            if (tun)
            {
                // Recompose under the same read shares held through startup, even for non-UI callers.
                var composed = await CnTool.Compose(pinnedProfile!.Name, format, settings?.Encode() ?? "{}"u8.ToArray());
                if (composed.TunBlock is string reason) throw new TunRouteException(reason);
                if (runtimeRevision != null && runtimeRevision != composed.Revision) throw new InvalidDataException();
            }
            using var trusted = tun ? WintunTrust.Open() : null;
            int? expectedPort = port ?? (int.TryParse(settings?.Read("mixed-port"), out int savedPort) ? savedPort : null);
            if (tun)
            {
                machineOwner = new EventWaitHandle(false, EventResetMode.ManualReset, @"Global\ClashNext-Wintun", out bool first);
                if (!first) throw new InvalidOperationException();
                ownership = new ProxyLease(GuardClient.StateDirectory, new WinInet());
                if (GuardClient.Pending) throw new InvalidOperationException();
                routes = new TunRoutes(sandbox);
                start.RedirectStandardInput = true;
                start.ArgumentList.Add("--windows-tun-egress");
                start.ArgumentList.Add(routes.Egress.ToString());
                start.ArgumentList.Add("--allow-tun-capture");
            }
            var history = TrafficHistoryRoot == null ? null : HistoryDirectory(TrafficHistoryRoot);
            if (history != null)
            {
                start.ArgumentList.Add("--traffic-history-dir");
                start.ArgumentList.Add(history);
                // Dispose closes the pipe and waits for the final flush before the job's kill fallback.
                if (!tun)
                {
                    start.RedirectStandardInput = true;
                    start.ArgumentList.Add("--exit-on-stdin-close");
                }
            }
            job = new();
            process = Process.Start(start) ?? throw new IOException();
            job.Attach(process);
            if (routes != null)
            {
                process.StandardInput.BaseStream.Write("TUN2"u8);
                process.StandardInput.BaseStream.Write(BitConverter.GetBytes(routes.Egress6));
                process.StandardInput.BaseStream.Flush();
            }
            if (tun && sandbox && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true")
                process.ErrorDataReceived += (_, e) =>
                {
                    if (e.Data is "tun: handshake" or "tun: engine" or "tun: adapter" or "tun: ring")
                        Console.Error.WriteLine(e.Data);
                };
            process.BeginErrorReadLine(); // Drain diagnostics without displaying profile-derived text.
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(tun ? 40 : 12));
            var line = await process.StandardOutput.ReadLineAsync().WaitAsync(deadline.Token)
                ?? throw new EndOfStreamException("Core exited before reporting the listener");
            var ready = JsonNode.Parse(line) ?? throw new InvalidDataException();
            if (!tun) _ = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
            Listener = Endpoint(ready["listening"]);
            TrafficHistoryBound = history == null ? false : (bool?)ready["traffic_history_bound"];
            if (expectedPort is > 0 && IPEndPoint.Parse(Listener).Port != expectedPort)
                throw new InvalidDataException();
            if (enableDns && !tun)
            {
                if (!IPEndPoint.TryParse((string?)ready["dns_listening"], out var dns) ||
                    !IPAddress.IsLoopback(dns.Address) || dns.Port == 0) throw new InvalidDataException();
                DnsListener = dns;
            }
            AppliedRevision = (string?)ready["applied_revision"];
            if (managedRevision != null && AppliedRevision != managedRevision) throw new InvalidDataException();
            if (settingsFile != null && ((string?)ready["runtime_revision"] is not { Length: 64 } revision ||
                (runtimeRevision != null && revision != runtimeRevision))) throw new InvalidDataException();
            controller = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://{Endpoint(ready["http_controller"])}/"),
                // DNS upstream queries have a five-second deadline inside the controller.
                Timeout = TimeSpan.FromSeconds(enableDns || tun ? 8 : 4), MaxResponseContentBufferSize = 16 * 1024 * 1024
            };
            controller.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            SessionId++;
            if (routes != null)
                await routes.Install((ulong)ready["wintun_luid"]!, (uint)ready["wintun_mtu"]!, deadline.Token);
            var initial = await Snapshot();
            if ((string?)initial["takeover"]?["listen_addr"] != Listener) throw new InvalidDataException();
            // Old cores may omit the capability on ordinary connections, never on an authorized one.
            if ((HealthProbes(initial) == true) != sessionHealthProbes) throw new InvalidDataException();
            if (rewrite != null)
            {
                rewriteAuthorized = true;
                await RefreshRewrites();
                if (Rewrites is not { Enabled: true } loaded || loaded.Counts != rewrite.Counts)
                    throw new InvalidDataException();
            }
            if (selections != null) selectionRevision = await ReadSelectionRevision();
            if (PersistMode)
            {
                var setting = await ReadMode();
                if (setting.RuntimeRevision != (string?)ready["runtime_revision"] || setting.Value != (string?)initial["mode"])
                    throw new InvalidDataException();
                ReviewedMode = setting;
            }
        }
        catch { Dispose(); throw; }
    }

    private static string Endpoint(JsonNode? value)
    {
        if (!IPEndPoint.TryParse(value?.GetValue<string>(), out var ep) ||
            !ep.Address.Equals(IPAddress.Loopback) || ep.Port == 0) throw new InvalidDataException();
        return ep.ToString();
    }

    private async Task<JsonObject> Live(string resource)
    {
        if (!Running) throw new InvalidOperationException();
        var result = JsonNode.Parse(await controller!.GetStringAsync(resource))!.AsObject();
        if ((int?)result["schema_version"] is not (2 or 3) || (string?)result["origin"] != "live_runtime" ||
            (string?)result["status"] != "ok") throw new InvalidDataException();
        return result;
    }

    public TunCaptureSession OpenTunCapture() => new(this, SessionId);

    internal async Task<JsonObject> PostTunCapture(ulong session, object command, bool statusOnly = false)
    {
        // Only a read-only status probe can reach a Mixed child (which must refuse it).
        if (!Running || SessionId != session || (!statusOnly && !TunActive) ||
            controller!.DefaultRequestHeaders.Authorization is not { Scheme: "Bearer", Parameter: { Length: > 0 } })
            throw new InvalidOperationException();
        using var response = await Send(HttpMethod.Post, "v2/tun-capture", command);
        response.EnsureSuccessStatusCode();
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentLength is > 40000)
            throw new InvalidDataException();
        var result = JsonNode.Parse(await response.Content.ReadAsStreamAsync()) as JsonObject ?? throw new InvalidDataException();
        if (!TunActive || SessionId != session) throw new InvalidOperationException();
        return result;
    }

    public async Task SetRequestCapture(ulong sessionId, bool enabled)
    {
        if (sessionId != SessionId) throw new InvalidOperationException();
        using var response = await Send(HttpMethod.Patch, "v2/request-capture", new { enabled });
        response.EnsureSuccessStatusCode();
        if (response.StatusCode != HttpStatusCode.OK) throw new InvalidDataException();
        var receipt = JsonNode.Parse(await response.Content.ReadAsStringAsync());
        if (!Running || sessionId != SessionId || (bool?)receipt?["enabled"] != enabled)
            throw new InvalidDataException();
    }

    public Task RefreshRewrites() => RequestRewrites(null);
    public Task SetRewrites(bool enabled, ulong generation) => RequestRewrites((enabled, generation));

    private async Task RequestRewrites((bool Enabled, ulong Generation)? patch)
    {
        if (!CanControlRewrites) throw new InvalidOperationException();
        // A failed or conflicting write requires a fresh read, not a retry with a guessed generation.
        Rewrites = null;
        using var response = patch is { } change
            ? await Send(HttpMethod.Patch, "v2/rewrite", new { enabled = change.Enabled, generation = change.Generation })
            : await controller!.GetAsync("v2/rewrite");
        response.EnsureSuccessStatusCode();
        if (response.StatusCode != HttpStatusCode.OK) throw new InvalidDataException();
        var report = JsonNode.Parse(await response.Content.ReadAsStringAsync());
        if (report?["enabled"]?.GetValue<bool>() is not bool active || (patch != null && active != patch.Value.Enabled) ||
            report["generation"]?.GetValue<ulong>() is not ulong current || report["hits"] is not JsonObject hits)
            throw new InvalidDataException();
        ulong Hit(string key) => hits[key]?.GetValue<ulong>() ?? throw new InvalidDataException();
        Rewrites = new(active, current, RewriteCounts.From(report["counts"]), Hit("map_local"), Hit("url"),
            Hit("request_headers"), Hit("response_headers"), Hit("response_body"));
    }

    public static bool? HealthProbes(JsonObject? snapshot) => snapshot?["capabilities"] is JsonObject capabilities &&
        capabilities["health_probes"] is JsonValue flag && flag.TryGetValue<bool>(out var enabled) ? enabled : null;

    public record TakeoverCapabilities(bool tun, bool system_proxy, bool local_port);
    public record RuntimeCapabilities(TakeoverCapabilities takeover, bool requests, bool modules,
        bool rewrite, bool scripts, bool mitm, bool subscriptions, bool traffic_history, bool path_probe);
    public static RuntimeCapabilities? Capabilities(JsonObject snapshot) =>
        snapshot["capabilities"]?.Deserialize<RuntimeCapabilities>();

    private async Task<TunReading> ReadCounters(uint index)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        process!.StandardInput.BaseStream.WriteByte((byte)'S');
        process.StandardInput.BaseStream.Flush();
        var line = await process.StandardOutput.ReadLineAsync().WaitAsync(deadline.Token) ?? throw new EndOfStreamException();
        if (line.Split(' ') is not [var received, var sent, var dropped]) throw new InvalidDataException();
        return new(index, ulong.Parse(received), ulong.Parse(sent), ulong.Parse(dropped));
    }
    public async Task<JsonObject> Snapshot()
    {
        if (routes == null) return await Live("v2/snapshot");
        try
        {
            routes.Validate();
            Tun = await ReadCounters(routes.Index);
            var sample = await Live("v2/snapshot");
            sample["windows_tun"] = JsonSerializer.SerializeToNode(Tun);
            if (sample["capabilities"]?["takeover"] is JsonObject takeover) takeover["tun"] = true;
            return sample;
        }
        catch { Dispose(); throw; }
    }
    public Task<JsonObject> Trace(string host)
    {
        if (host.Length > 255 || Uri.CheckHostName(host) == UriHostNameType.Unknown) throw new ArgumentException();
        return Live("v2/trace?target=" + Uri.EscapeDataString(host));
    }
    public sealed record DnsReport(string status, string? source, string? type, string[]? addresses,
        uint? ttl, string? fake_ip, ulong? elapsed_ms, string? domain);

    public async Task<(ulong IPv4, ulong IPv6)> ClearDnsUpstreams(ulong session)
    {
        if (!Running || SessionId != session) throw new InvalidOperationException();
        // This endpoint accepts only an empty body, not a JSON null or object.
        using var response = await controller!.PostAsync("v2/dns/cache/clear-upstreams", null);
        response.EnsureSuccessStatusCode();
        if (response.StatusCode != HttpStatusCode.OK) throw new InvalidDataException();
        var report = JsonNode.Parse(await response.Content.ReadAsStringAsync()) as JsonObject;
        if (!Running || session != SessionId || report == null || report["upstreams_cleared"] is not JsonValue cleared ||
            !cleared.TryGetValue<bool>(out var ok) || !ok) throw new InvalidDataException();
        static ulong Used(JsonNode? pool) => pool is JsonObject obj && obj["used"] is JsonValue u &&
            obj["capacity"] is JsonValue c && u.TryGetValue<ulong>(out var used) &&
            c.TryGetValue<ulong>(out var capacity) && used <= capacity ? used : throw new InvalidDataException();
        return (Used(report["ipv4"]), Used(report["ipv6"]));
    }

    public async Task<DnsReport> QueryDns(string name, string kind)
    {
        if (kind is not ("A" or "AAAA" or "reverse")) throw new ArgumentException(nameof(kind));
        using var response = await Send(HttpMethod.Post, "v2/dns/query", new { name, type = kind });
        // Expected DNS failures carry a report too. Never display a transport error body.
        if (response.StatusCode is not (HttpStatusCode.BadRequest or HttpStatusCode.Conflict or
            HttpStatusCode.BadGateway or HttpStatusCode.GatewayTimeout)) response.EnsureSuccessStatusCode();
        var report = await response.Content.ReadFromJsonAsync<DnsReport>() ?? throw new InvalidDataException();
        bool valid = (response.StatusCode, report.status) switch
        {
            (HttpStatusCode.OK, "ok") when kind == "reverse" => report.source == "fake_ip_pool",
            (HttpStatusCode.OK, "ok" or "blocked" or "no_records") => kind != "reverse" && report.type == kind &&
                report.addresses != null && report.elapsed_ms != null && (report.addresses.Length > 0) == (report.status == "ok"),
            (HttpStatusCode.BadRequest, "invalid_query") or (HttpStatusCode.Conflict, "dns_unavailable") or
            (HttpStatusCode.BadGateway, "resolution_failed") or (HttpStatusCode.GatewayTimeout, "timeout") => true,
            _ => false
        };
        return valid ? report : throw new InvalidDataException();
    }
    public async Task Probe(string node)
    {
        if (!Running) throw new InvalidOperationException();
        using var result = await controller!.GetAsync("proxies/" + Uri.EscapeDataString(node) + "/delay?timeout=2500");
        result.EnsureSuccessStatusCode();
    }
    private static string Revision(JsonNode? node) => node?.GetValue<string>() is { Length: 64 } value &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') ? value : throw new InvalidDataException();

    // Observing an external change must not silently rebase the next write onto it.
    public async Task<ModeSetting> ReadMode()
    {
        if (!Running || !PersistMode) throw new InvalidOperationException();
        var report = JsonNode.Parse(await controller!.GetStringAsync("v2/settings"));
        if ((string?)report?["status"] != "ok" || (bool?)report?["applied"] != false ||
            report?["settings"]?["mode"] is not JsonObject entry ||
            (string?)entry["source"] is not ("local" or "inherited") ||
            (string?)entry["value"] is not ("rule" or "global" or "direct")) throw new InvalidDataException();
        return new((string)entry["value"]!, (string?)entry["source"] == "inherited",
            Revision(report["revision"]), Revision(report["runtime_revision"]));
    }

    public async Task<JsonObject> Mode(string mode, bool persist = false)
    {
        if (mode is not ("rule" or "global" or "direct")) throw new ArgumentException(nameof(mode));
        object patch = persist
            ? new { mode, persist = true, expect_revision = ReviewedMode?.Revision ?? throw new InvalidOperationException() }
            : new { mode };
        using var response = await Send(HttpMethod.Patch, "configs", patch);
        response.EnsureSuccessStatusCode();
        ModeSetting? saved = null;
        if (persist)
        {
            if (response.StatusCode != HttpStatusCode.OK) throw new InvalidDataException();
            var receipt = JsonNode.Parse(await response.Content.ReadAsStringAsync());
            if ((string?)receipt?["status"] != "saved" || (bool?)receipt?["applied"] != true ||
                (string?)receipt?["mode"] != mode) throw new InvalidDataException();
            saved = await ReadMode();
            if (saved.Inherited || saved.Value != mode || saved.Revision != Revision(receipt["revision"]))
                throw new InvalidDataException();
        }
        else if (response.StatusCode != HttpStatusCode.NoContent) throw new InvalidDataException();
        var live = await Snapshot();
        if ((string?)live["mode"] != mode) throw new InvalidDataException();
        if (saved != null) ReviewedMode = saved;
        return live;
    }

    private async Task<string> ReadSelectionRevision()
    {
        var report = JsonNode.Parse(await controller!.GetStringAsync("v2/selections"));
        if ((string?)report?["status"] != "ok") throw new InvalidDataException();
        return Revision(report!["revision"]);
    }

    public async Task Select(string group, string member, bool persist = false)
    {
        object change = persist
            ? new { name = member, persist = true, expect_revision = selectionRevision ?? throw new InvalidOperationException() }
            : new { name = member };
        using var response = await Send(HttpMethod.Put, "proxies/" + Uri.EscapeDataString(group), change);
        response.EnsureSuccessStatusCode();
        if (!persist)
        {
            if (response.StatusCode != HttpStatusCode.NoContent) throw new InvalidDataException();
            return;
        }
        var receipt = JsonNode.Parse(await response.Content.ReadAsStringAsync());
        if (response.StatusCode != HttpStatusCode.OK || (string?)receipt?["status"] != "saved") throw new InvalidDataException();
        var revision = Revision(receipt!["revision"]);
        if (await ReadSelectionRevision() != revision || (string?)(await Snapshot())["groups"]?[group]?["now"] != member)
            throw new InvalidDataException();
        selectionRevision = revision;
    }
    private async Task<HttpResponseMessage> Send(HttpMethod method, string path, object value)
    {
        if (!Running) throw new InvalidOperationException();
        // The cn controller requires Content-Length and rejects chunked requests.
        using var request = new HttpRequestMessage(method, path)
        {
            Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json")
        };
        return await controller!.SendAsync(request);
    }
    public void Dispose()
    {
        controller?.Dispose(); controller = null;
        rewriteAuthorized = false;
        Rewrites = null;
        ReviewedMode = null;
        AppliedRevision = null;
        selectionRevision = null;
        Tun = null;
        routes?.Dispose(); routes = null;
        // Keep the job handle alive through normal shutdown. Closing it also
        // terminates its members if the UI process is killed unexpectedly.
        if (process != null)
        {
            try
            {
                if (!process.HasExited && process.StartInfo.RedirectStandardInput)
                {
                    try { process.StandardInput.Close(); } catch (IOException) { }
                    process.WaitForExit(4000);
                }
                if (!process.HasExited) process.Kill(true);
            }
            catch (InvalidOperationException) when (process.HasExited) { }
            finally { job?.Dispose(); job = null; }
            // Do not release takeover ownership or permit a replacement until this child is gone.
            if (!process.WaitForExit(4000)) throw new TimeoutException();
            process.Dispose(); process = null;
        }
        job?.Dispose(); job = null;
        ownership?.Dispose(); ownership = null;
        machineOwner?.Dispose(); machineOwner = null;
        Listener = null;
        DnsListener = null;
        TrafficHistoryBound = null;
    }
}
