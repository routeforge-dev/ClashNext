using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ClashNext.Windows;

static void Require(bool condition, string operation)
{
    if (!condition) throw new Exception(operation);
}
static void VerifyGatewayPreference()
{
    var original = new Runtime.Gateway(7, 42, 2, 0, 0x010200c0, 0);
    var other = original with { Index = 8, Luid = 43 };
    var replacement = original with { Low = 0x020200c0 };
    Require(Runtime.IsPreferredGateway(original, [(original, 10, 5), (other, 1, 40)]), "interface metric participates in selection");
    Require(!Runtime.IsPreferredGateway(original, [(original, 10, 5), (other, 1, 10)]), "new preferred interface");
    Require(!Runtime.IsPreferredGateway(original, [(original, 10, 5), (other, 5, 10)]), "equal cost is ambiguous");
    Require(!Runtime.IsPreferredGateway(original, [(original, 10, 5), (replacement, 10, 5)]), "equal cost on the same adapter");
    Require(!Runtime.IsPreferredGateway(original, [(original, 10, 5), (replacement, 1, 5)]), "new next hop on the same adapter");
    Require(Runtime.IsPreferredGateway(original, [(replacement, 20, 5), (original, 10, 5)]), "secondary gateway is less preferred");
    Require(!Runtime.IsPreferredGateway(original, [(original with { Luid = 99 }, 1, 1)]), "reused adapter index");
    var v6 = new Runtime.Gateway(7, 42, 23, 0x80fe, 1, 7);
    Require(!Runtime.IsPreferredGateway(v6, [(v6 with { Scope = 8 }, 1, 1)]), "link-local scope changed");
    Require(!Runtime.IsPreferredGateway(v6, [(v6 with { High = 0x81fe }, 1, 1)]), "IPv6 prefix changed");
    Require(Runtime.IsPreferredGateway(original, [(other, uint.MaxValue, 1), (original, 1, 1)]), "metric addition cannot wrap");
    Require(!Runtime.IsPreferredGateway(original, []), "default gateway disappeared");
}
VerifyGatewayPreference();
Require(Runtime.MissingDefaultRoute(true, true) == null, "dual stack proceeds to adapter checks");
Require(Runtime.MissingDefaultRoute(true, false)?.Contains("缺少 IPv6") == true, "IPv4-only refused");
Require(Runtime.MissingDefaultRoute(false, true)?.Contains("缺少 IPv4") == true, "IPv6-only refused");
Require(Runtime.MissingDefaultRoute(false, false)?.Contains("IPv4 和 IPv6") == true, "offline refused");
if (args is ["--disposable-user", var account])
{
    // The CI harness creates a new, randomly named unprivileged user for this run.
    if (!account.StartsWith("CnCi_") || !string.Equals(Environment.UserName, account, StringComparison.OrdinalIgnoreCase)) return 2;
    Require(Runtime.TunUnavailable(sandbox: true) == "需管理员权限", "TUN unavailable without elevation");
    var store = new WinInet(); var original = store.Read();
    try
    {
        var custom = new ProxyOptions(3, "http=127.0.0.1:12345;https=127.0.0.1:12346"); store.Write(custom);
        using var local = new Runtime();
        await local.Start(Path.Combine(AppContext.BaseDirectory, "local.yaml"), sandbox: true);
        var integration = new GuardClient();
        await integration.Enable(local);
        Require(store.Read() == new ProxyOptions(3, local.Listener), "WinINet enabled");
        await integration.Restore(); Require(store.Read() == custom, "exact WinINet restore");
        await integration.Enable(local);
        var installed = store.Read();
        var external = new ProxyOptions(3, "127.0.0.1:12347");
        store.Write(external);
        Require(!integration.VerifyOwnership(local) && !integration.Active && integration.RequiresRestore,
            "live guard reported an externally replaced proxy as active");
        try { await integration.Restore(); throw new Exception("external proxy reported restored"); }
        catch (IOException) { Require(GuardClient.Pending && store.Read() == external, "lost external WinINet settings"); }
        // Even after the conflict is resolved, a fresh grant must not implicitly recover and reacquire.
        store.Write(installed);
        try { await integration.Enable(local); throw new Exception("started a second takeover before recovery"); }
        catch (InvalidOperationException) { Require(integration.RequiresRestore && store.Read() == installed, "implicit recovery"); }
        await integration.Restore();
        Require(!integration.RequiresRestore && store.Read() == custom && local.Running, "explicit recovery lost the local session");
        await integration.Enable(local);
        local.Dispose();
        for (int attempt = 0; attempt < 100 && integration.Active; attempt++) await Task.Delay(100);
        await integration.Restore(); Require(store.Read() == custom, "runtime exit restore");
    }
    finally { store.Write(original); store.Notify(); }
    return 0;
}
if (args is ["--reject-wintun-pin"] && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true")
{
    Require(Runtime.TunUnavailable(sandbox: true) == "Wintun 签名或摘要不可信", "untrusted DLL accepted");
    return 0;
}
if (args is ["--isolated-wintun"] && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true")
{
    Require(Runtime.TunUnavailable() != null, "production TUN must be disabled on CI");
    Require(Runtime.TunUnavailable(sandbox: true) == null, "trusted driver, elevation and clean IPv4 gateway required");
    using var tunnel = new Runtime();
    var mtuFile = Path.Combine(AppContext.BaseDirectory, "isolated-mtu.json");
    await tunnel.Start(Path.Combine(AppContext.BaseDirectory, "local.yaml"), sandbox: true, tun: true,
        settingsFile: File.Exists(mtuFile) ? mtuFile : null);
    using var kernel = Process.GetProcessById(tunnel.Pid);
    // Keep the process object alive across supervised teardown to read its exit code.
    _ = kernel.Handle;
    Require(tunnel.TunActive, "adapter not ready");
    try { await new GuardClient().Enable(tunnel); throw new Exception("WinINet and TUN overlap"); }
    catch (InvalidOperationException) { }
    await tunnel.Select("Local", "REJECT");
    foreach (var (local, destination, kind) in new[] {
        ("192.0.2.2", "192.0.2.123", (byte)1), ("2001:2:0:1::2", "2001:db8::123", (byte)28) })
    {
        var source = new IPEndPoint(IPAddress.Parse(local), 0);
        var target = IPAddress.Parse(destination);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var client = new TcpClient(source);
        // smoltcp handles the handshake. The subsequent outbound is rejected locally.
        await client.ConnectAsync(target, 443, timeout.Token);
        using var udp = new UdpClient(source);
        udp.Connect(target, 53);
        // tun.test A / AAAA, answered locally from the default Fake-IP pools.
        byte[] query = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 116, 117, 110,
            4, 116, 101, 115, 116, 0, 0, kind, 0, 1];
        await udp.SendAsync(query, timeout.Token);
        var reply = (await udp.ReceiveAsync(timeout.Token)).Buffer;
        int size = kind == 1 ? 4 : 16;
        int data = reply.Length - size;
        Require(data >= query.Length + 12 && reply[0] == 0x12 && reply[1] == 0x34 &&
            (reply[2] & 128) != 0 && (reply[3] & 15) == 0 && reply[6] == 0 && reply[7] == 1 &&
            reply[data - 10] == 0 && reply[data - 9] == kind && reply[data - 2] == 0 && reply[data - 1] == size &&
            (kind == 1 ? reply[data] == 198 && reply[data + 1] is 18 or 19 : reply[data] == 0xfc && reply[data + 1] == 0),
            "Wintun DNS answer");
    }
    var live = await tunnel.Snapshot();
    Require(live["windows_tun"] != null && tunnel.Tun is { Received: > 0, Sent: > 0 }, "Wintun RX/TX");
    Console.WriteLine($"{kernel.Id} {tunnel.Tun!.Index} {tunnel.Tun.Received} {tunnel.Tun.Sent}");
    var command = await Task.Run(Console.ReadLine).WaitAsync(TimeSpan.FromSeconds(45));
    if (command == "route-lost")
    {
        try { await tunnel.Snapshot(); throw new Exception("missing IPv6 route not detected"); }
        catch (Exception error) when (error is System.ComponentModel.Win32Exception or IOException) { }
        Require(!tunnel.Running && !tunnel.TunActive && kernel.WaitForExit(4000), "route failure teardown");
        return 0;
    }
    Require(command == null, "unexpected command");
    tunnel.Dispose();
    Require(kernel.WaitForExit(4000) && kernel.ExitCode == 0 && !tunnel.TunActive, "clean Wintun stop");
    return 0;
}
if (args is not [var profile]) return 2;
await VerifyNodeLists.Run();
await VerifyReviewedDocuments.Run();
await VerifyDnsLab.Run();
using var runtime = new Runtime();
await runtime.Start(profile, sandbox: true);
using var child = Process.GetProcessById(runtime.Pid);
await VerifyTunCapture.Run(runtime);
await VerifyNetworkControls(runtime);
var snapshot = await runtime.Snapshot(); Require((string?)snapshot["mode"] == "rule", "rule mode");
Require((await runtime.QueryDns("cached.example", "A")).status == "dns_unavailable",
    "running without attached DNS must not resolve through Windows");
await runtime.Mode("direct"); Require((string?)(await runtime.Snapshot())["mode"] == "direct", "mode mutation");
await runtime.Mode("rule"); await runtime.Select("Local", "REJECT");
Require((string?)(await runtime.Trace("localhost"))["final_action"] == "reject", "reject trace");
await runtime.Select("Local", "DIRECT");
Require((string?)(await runtime.Trace("localhost"))["final_action"] == "direct", "direct trace");
using var origin = new TcpListener(IPAddress.Loopback, 0); origin.Start();
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
var serve = Task.Run(async () =>
{
    using var socket = await origin.AcceptTcpClientAsync(deadline.Token); using var stream = socket.GetStream();
    using var reader = new StreamReader(stream, leaveOpen: true);
    while (await reader.ReadLineAsync(deadline.Token) is { Length: > 0 }) { }
    await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nverified"u8.ToArray(), deadline.Token);
});
using (var proxy = new TcpClient())
{
    var endpoint = IPEndPoint.Parse(runtime.Listener!); await proxy.ConnectAsync(endpoint.Address, endpoint.Port, deadline.Token);
    using var stream = proxy.GetStream(); var address = origin.LocalEndpoint.ToString();
    await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"), deadline.Token);
    using var reader = new StreamReader(stream); Require((await reader.ReadToEndAsync(deadline.Token)).EndsWith("verified"), "forwarding");
}
await serve;
snapshot = await runtime.Snapshot(); Require((ulong)snapshot["traffic"]!["bytes_downloaded"]! > 0, "real byte counters");
runtime.Dispose(); Require(child.WaitForExit(4000), "supervised stop");
try { await runtime.QueryDns("cached.example", "A"); throw new Exception("offline DNS query accepted"); }
catch (InvalidOperationException) { }
var ruleBytes = Encoding.UTF8.GetBytes("界AB");
Require(RuleSplice.Apply(ruleBytes, System.Text.Json.Nodes.JsonNode.Parse("""{"start":3,"end":5,"parts":[{"start":4,"end":5},"-",{"start":3,"end":4}]}""")!.AsObject()) == "界B-A", "original UTF-8 offsets");
foreach (var invalid in new[] { """{"start":1,"end":3,"parts":[]}""", """{"start":3,"end":6,"parts":[]}""",
    """{"start":3,"end":4,"parts":[{"start":0,"end":2}]}""", """{"start":4,"end":3,"parts":[]}""" })
{
    try { RuleSplice.Apply(ruleBytes, System.Text.Json.Nodes.JsonNode.Parse(invalid)!.AsObject()); throw new Exception("bad rule offsets accepted"); }
    catch (InvalidDataException) { }
}
Console.WriteLine("rule-splice: UTF-8 offsets checked before replay");
await VerifyDns(profile);
Require(!Presentation.Alias("https://token@host/path", "Group").Contains("token"), "redaction");
var cachedTrace = System.Text.Json.Nodes.JsonNode.Parse("""
    {"dns_step":{"status":"fake_ip_cached"},"rule_step":{"status":"needs_address"},"group_hops":[],"outbound_chain":[]}
    """)!.AsObject();
Require(Presentation.Trace(cachedTrace).Contains("DNS 已缓存 Fake-IP → 规则 需要解析 IP"), "cached address is not a DNS response");
VerifyManagedVersion();
VerifyManagedUndo();
string directory = Directory.CreateTempSubdirectory().FullName;
try
{
    string settingsPath = Path.Combine(directory, "dns-overrides.json");
    using (var occupied = new TcpListener(IPAddress.Loopback, 0))
    {
        occupied.ExclusiveAddressUse = true;
        occupied.Start();
        int fixedPort = ((IPEndPoint)occupied.LocalEndpoint).Port;
        await File.WriteAllTextAsync(settingsPath, $"{{\"mixed-port\":{fixedPort}}}");
        using var blocked = new Runtime();
        try
        {
            await blocked.Start(profile, sandbox: true, settingsFile: settingsPath);
            throw new Exception("occupied preference port silently ignored");
        }
        catch (EndOfStreamException) { }
        Require(!blocked.Running && blocked.Listener == null, "failed bind published listener");
        var unavailable = Path.Combine(directory, "TrafficHistory");
        await File.WriteAllTextAsync(unavailable, "not a directory");
        using var automatic = new Runtime { TrafficHistoryRoot = directory };
        await automatic.Start(profile, sandbox: true, port: 0, settingsFile: settingsPath);
        Require(automatic.TrafficHistoryBound == false && (bool?)(await automatic.Snapshot())["traffic"]?["daily"]?["persisted"] == false &&
            await File.ReadAllTextAsync(unavailable) == "not a directory", "invalid history path must leave proxy session-only");
        var actual = IPEndPoint.Parse(automatic.Listener!);
        Require(IPAddress.IsLoopback(actual.Address) && actual.Port > 0 && actual.Port != fixedPort,
            "explicit automatic port must override busy preference");
        Require((string?)(await automatic.Snapshot())["takeover"]?["listen_addr"] == automatic.Listener,
            "snapshot must match the bound listener");
        occupied.Stop();
        using var fixedRuntime = new Runtime();
        await fixedRuntime.Start(profile, sandbox: true, settingsFile: settingsPath);
        Require(fixedRuntime.Listener == $"127.0.0.1:{fixedPort}", "saved listener not bound");
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, fixedPort).WaitAsync(TimeSpan.FromSeconds(3));
        Require(client.Connected, "saved loopback listener unreachable");
        Console.WriteLine("local-port: busy port refused, temporary automatic port and saved loopback port connected");
    }
    File.Delete(settingsPath);
    var inherited = new DnsOverrides();
    var dns = inherited.Edit("dns.ipv6", "false").Edit("dns.nameserver", "https://1.1.1.1/dns-query");
    var sourceBefore = await File.ReadAllBytesAsync(profile);
    await dns.Save(settingsPath, bytes => Task.FromResult(bytes.Length), inherited);
    var saved = await File.ReadAllBytesAsync(settingsPath);
    Require(Encoding.UTF8.GetString(saved) == "{\"dns.ipv6\":false,\"dns.nameserver\":[\"https://1.1.1.1/dns-query\"]}", "sparse DNS settings");
    Require(DnsOverrides.Load(settingsPath).Ipv6 == false, "explicit DNS false");
    try
    {
        await dns.Edit("dns.enable", "true").Save<int>(settingsPath, _ => throw new InvalidDataException(), dns);
        throw new Exception("failed validation accepted");
    }
    catch (InvalidDataException) { Require(saved.SequenceEqual(await File.ReadAllBytesAsync(settingsPath)), "DNS rollback"); }
    using (var composed = new Runtime())
    {
        await composed.Start(profile, sandbox: true, settingsFile: settingsPath);
        Require(composed.Running && sourceBefore.SequenceEqual(await File.ReadAllBytesAsync(profile)), "DNS startup preserves source");
    }
    await inherited.Save(settingsPath, bytes => Task.FromResult(bytes.Length), dns);
    Require(await File.ReadAllTextAsync(settingsPath) == "{}", "clear DNS overrides");
    await File.WriteAllTextAsync(settingsPath, "{\"mode\":\"rule\",\"ipv6\":false,\"dns.fake-ip-filter\":[\"lan.test\"]}");
    var prior = DnsOverrides.Load(settingsPath);
    var edited = prior.Edit("dns.ipv6", "true");
    await edited.Save(settingsPath, bytes => Task.FromResult(bytes.Length), prior);
    var merged = System.Text.Json.Nodes.JsonNode.Parse(await File.ReadAllTextAsync(settingsPath))!;
    Require((string?)merged["mode"] == "rule" && (bool?)merged["ipv6"] == false && (bool?)merged["dns.ipv6"] == true &&
        (string?)merged["dns.fake-ip-filter"]?[0] == "lan.test", "independent DNS and outbound overrides");
    try
    {
        await prior.Save(settingsPath, bytes => Task.FromResult(bytes.Length), prior);
        throw new Exception("stale writer accepted");
    }
    catch (InvalidDataException) { Require(DnsOverrides.Load(settingsPath).Ipv6 == true, "stale writer rollback"); }
    await VerifyDnsEdits(settingsPath);
    await VerifyLanAccess(directory);
    await VerifyTunRoutes(directory);
    await VerifySelections(directory, sourceBefore);
    await VerifyModes(directory, sourceBefore);
    foreach (var before in new ProxyOptions[] { new(1, null), new(9, ""), new(5, "http=localhost:8") })
    {
        var store = new MemorySettings(before); var endpoint = new IPEndPoint(IPAddress.Loopback, 32123);
        using (var first = new ProxyLease(directory, store))
        {
            first.Enable(endpoint);
            try { File.Delete(Path.Combine(directory, "lease.dpapi")); throw new Exception("active recovery record was removable"); }
            catch (IOException) { Require(ProxyLease.Pending(directory), "lost live recovery record"); }
        }
        using var recovered = new ProxyLease(directory, store); var installed = store.Value;
        store.Value = new(1, "external-change");
        try { recovered.Restore(); throw new Exception("overwrote external change"); }
        catch (InvalidOperationException) { Require(store.Value.Server == "external-change", "conflict preservation"); }
        store.Value = installed;
        store.OnNotify = new(3, "127.0.0.1:32124");
        try { recovered.Restore(); throw new Exception("late proxy change reported restored"); }
        catch (InvalidOperationException)
        {
            Require(store.Value == store.OnNotify && ProxyLease.Pending(directory), "late conflict lost its recovery record");
        }
        try { recovered.Enable(endpoint); throw new Exception("unresolved lease replaced"); }
        catch (InvalidOperationException) { Require(store.Value == store.OnNotify, "late external proxy overwritten"); }
        store.OnNotify = null;
        store.Value = installed; recovered.Restore(); Require(store.Value == before, "recovery"); recovered.Restore();
        Require(!ProxyLease.Pending(directory), "verified recovery left the next session blocked");
    }
    Console.WriteLine("proxy-handoff: external and notification-time changes preserved; replacement blocked until verified recovery");
}
finally { Directory.Delete(directory, true); }
return 0;

static void VerifyManagedVersion()
{
    string first = new('a', 64), second = new('b', 64);
    Require(Presentation.ManagedVersion(first, first, null, null) == "托管版本 aaaaaaaaaaaa 已保存，待重连生效。",
        "first save is pending");
    var pending = Presentation.ManagedVersion(second, second, first, null);
    Require(pending.Contains("bbbbbbbbbbbb 已保存，待重连生效") && pending.Contains("aaaaaaaaaaaa") && !pending.Contains("已生效"),
        "save alone reported as applied");
    Require(Presentation.ManagedVersion(second, second, second, second) == "托管版本 bbbbbbbbbbbb 已生效。",
        "session and checkpoint readback");
    foreach (var (applied, session) in new[] { (first, second), (second, first) })
    {
        var unconfirmed = Presentation.ManagedVersion(second, second, applied, session);
        Require(unconfirmed.Contains("未确认") && !unconfirmed.Contains("已生效"), "applied without both readbacks");
    }
    var failure = Presentation.ManagedVersion(second, second, first, null, failed: true);
    Require(failure.Contains("bbbbbbbbbbbb 应用失败，未生效") && failure.Contains("aaaaaaaaaaaa 仍保留") && !failure.Contains("已生效"),
        "failed start hid the failure or the previous version");
    foreach (var saved in new string?[] { first, null })
    {
        var replaced = Presentation.ManagedVersion(second, saved, second, null);
        Require(replaced.Contains("应用外") && !replaced.Contains("生效"), "externally replaced copy described as saved");
    }
    Console.WriteLine("managed version status: pending, applied readback, failed start and external replacement verified");
}

static void VerifyManagedUndo()
{
    string first = new('a', 64), second = new('b', 64);
    Require(Presentation.ManagedUndoable(second, second, first, false), "pending save with an earlier applied version");
    Require(!Presentation.ManagedUndoable(first, first, null, false), "undo offered without a checkpoint");
    Require(!Presentation.ManagedUndoable(second, second, second, false), "undo offered for the applied version");
    Require(!Presentation.ManagedUndoable(second, first, first, false) && !Presentation.ManagedUndoable(second, null, first, false),
        "undo offered over an externally replaced copy");
    Require(!Presentation.ManagedUndoable(second, second, first, true), "undo offered while connected");
    Console.WriteLine("managed-undo: offered only while disconnected for a pending save with a different applied version");
}

static async Task VerifyLanAccess(string directory)
{
    string profile = Path.Combine(directory, "lan.yaml");
    string path = Path.Combine(directory, "lan.json");
    const string source = "allow-lan: true\nrules: ['MATCH,DIRECT']\n";
    await File.WriteAllTextAsync(profile, source);
    var inherited = new DnsOverrides();
    foreach (var invalid in new[] { "true", "\"false\"", "\"true\"", "0", "1", "null", "[]", "{}" })
    {
        try { inherited.Edit("allow-lan", invalid); throw new Exception("Unsafe LAN draft accepted"); }
        catch (InvalidDataException) { }
        string external = "{\"allow-lan\":" + invalid + "}";
        await File.WriteAllTextAsync(path, external);
        try { DnsOverrides.Load(path); throw new Exception("Unsafe LAN preference accepted"); }
        catch (InvalidDataException) { Require(await File.ReadAllTextAsync(path) == external, "Invalid LAN file rewritten"); }
    }
    File.Delete(path);
    var local = inherited.Edit("allow-lan", "false");
    await local.Save(path, bytes => Task.FromResult(bytes.Length), inherited);
    Require(await File.ReadAllTextAsync(path) == "{\"allow-lan\":false}", "LAN restriction is not a JSON boolean");
    var disk = DnsOverrides.Load(path);
    await disk.WithMode("rule").Save(path, bytes => Task.FromResult(bytes.Length), disk);
    var saved = DnsOverrides.Load(path);
    Require(saved.Read("allow-lan") == "false" && saved.Mode == "rule", "Mode edit lost LAN restriction");
    using (var localOnly = new Runtime())
    {
        await localOnly.Start(profile, sandbox: true, port: 0, settingsFile: path);
        Require(IPAddress.IsLoopback(IPEndPoint.Parse(localOnly.Listener!).Address), "LAN restriction did not bind to loopback");
    }
    await saved.Edit("allow-lan", null).Save(path, bytes => Task.FromResult(bytes.Length), saved);
    Require(inherited.WithMode("rule").Matches(path), "Restoring LAN inheritance changed another preference");
    using var blocked = new Runtime();
    try
    {
        await blocked.Start(profile, sandbox: true, port: 0, settingsFile: path);
        throw new Exception("Inherited LAN request started a listener");
    }
    catch (EndOfStreamException) { }
    Require(!blocked.Running && blocked.Listener == null && await File.ReadAllTextAsync(profile) == source,
        "Rejected LAN request exposed a listener or changed the source");
    Console.WriteLine("lan-access: invalid preferences rejected, false persisted across mode save, loopback bound, inherited true refused");
}

static async Task VerifyTunRoutes(string directory)
{
    string profile = Path.Combine(directory, "routes.yaml"), path = Path.Combine(directory, "routes.json");
    const string source = "hosts: {private-route.test: 192.0.2.1}\nrules: ['MATCH,DIRECT']\n";
    const string disabled = source + "tun:\n  auto-route: false\n  auto-detect-interface: false\n  strict-route: false\n";
    string[] keys = ["tun.auto-route", "tun.auto-detect-interface", "tun.strict-route"];
    var inherited = new DnsOverrides();
    using var session = new Runtime();
    async Task Refused(string key, string? file)
    {
        try
        {
            await session.Start(profile, sandbox: true, port: 0, tun: true, settingsFile: file);
            throw new Exception("Incompatible routes reached Wintun");
        }
        catch (Runtime.TunRouteException error)
        {
            Require(error.Message.Contains("无法启用增强模式（TUN）") && error.Message.Contains(key) && error.Message.Contains("已关闭") && error.Message.Contains("true") &&
                !error.Message.Contains("private-route"), "Missing, incorrect or unsafe TUN refusal: " + key);
        }
        Require(!session.Running && !session.TunActive && session.Listener == null, "Rejected TUN started a session");
    }

    await File.WriteAllTextAsync(profile, source);
    Require((await CnTool.Compose(profile, "clash", inherited.Encode())).TunBlock == null, "Default routes blocked");
    foreach (string key in keys)
    {
        await File.WriteAllBytesAsync(path, inherited.Edit(key, "false").Encode());
        await Refused(key, path);
    }
    await File.WriteAllTextAsync(profile, disabled);
    await Refused(keys[0], null);
    var local = inherited;
    foreach (string key in keys)
    {
        await File.WriteAllBytesAsync(path, local.Encode());
        await Refused(key, path);
        local = local.Edit(key, "true");
    }
    Require((await CnTool.Compose(profile, "clash", local.Encode())).TunBlock == null, "Local true did not restore eligibility");
    await File.WriteAllBytesAsync(path, local.Edit(keys[1], null).Encode());
    await Refused(keys[1], path);
    await session.Start(profile, sandbox: true, port: 0, settingsFile: path);
    Require(session.Running && !session.TunActive && IPAddress.IsLoopback(IPEndPoint.Parse(session.Listener!).Address) &&
        await File.ReadAllTextAsync(profile) == disabled, "Route refusal affected Mixed or rewrote the profile");
    Console.WriteLine("tun-route-policy: defaults, three local refusals, inherited priority, restoration, redaction and Mixed loopback");
}

static async Task VerifyDnsEdits(string path)
{
    const string exclude = "dns.x-clashnext-exclude-simple-hostnames";
    const string privateSettings = """{"mode":"direct","ipv6":false,"mixed-port":8080,"log-level":"info","dns.nameserver":["https://resolver.test/private-token/dns-query"],"dns.nameserver-policy":{"a.test":"https://resolver.test/dns-query?token=private"}}""";
    await File.WriteAllTextAsync(path, privateSettings);
    var before = DnsOverrides.Load(path);
    Require(before.Read("dns.nameserver") == null && before.Read("dns.nameserver-policy") == null &&
        before.Contains("dns.nameserver") && before.Contains("dns.nameserver-policy"), "private upstream prefilled or treated as inherited");
    foreach (var (key, value) in new[] { ("mixed-port", "0"), ("mixed-port", "65536"), ("mixed-port", "1.5"),
        ("tun.mtu", "1279"), ("tun.mtu", "9001"), ("log-level", "warn"), ("sniffer.enable", "1"),
        ("tun.auto-route", "yes"), ("tun.strict-route", "0"), ("tun.auto-detect-interface", "null"),
        ("sniffer.protocols", "[]"), ("sniffer.protocols", "udp"), ("sniffer.protocols", "http,tls,http"),
        ("sniffer.skip-domain", "[null]"), ("sniffer.skip-domain", new string('界', 86)),
        ("sniffer.skip-domain", string.Join(",", Enumerable.Repeat("example.org", 129))) })
    {
        try { before.Edit(key, value); throw new Exception($"Invalid {key} accepted"); }
        catch (InvalidDataException) { }
    }
    foreach (var (port, mtu) in new[] { ("1", "1280"), ("65535", "9000") })
    {
        var local = before.Edit("mixed-port", port).Edit("tun.mtu", mtu).Edit("sniffer.protocols", "http,tls")
            .Edit("sniffer.skip-domain", "[]").Edit("tun.strict-route", "false");
        await local.Save(path, bytes => Task.FromResult(bytes.Length), before);
        var disk = DnsOverrides.Load(path);
        Require(disk.Read("mixed-port") == port && disk.Read("tun.mtu") == mtu && disk.Read("sniffer.protocols") == "http, tls" &&
            disk.Read("sniffer.skip-domain") == "[]" && disk.Read("tun.strict-route") == "false", "typed settings lost on reload");
        var restored = disk.Edit("mixed-port", "8080").Edit("tun.mtu", null).Edit("sniffer.protocols", null)
            .Edit("sniffer.skip-domain", null).Edit("tun.strict-route", null);
        await restored.Save(path, bytes => Task.FromResult(bytes.Length), disk);
        Require(before.Matches(path), "hidden endpoints or unrelated preferences damaged");
    }
    Console.WriteLine("local-settings: typed boundaries, inheritance and hidden resolver preservation passed");
    var changed = before.Edit(exclude, "false").Edit("hosts", "{}").Edit("dns.fake-ip-filter", "[]");
    await changed.Save(path, bytes => Task.FromResult(bytes.Length), before);
    var saved = DnsOverrides.Load(path);
    Require(saved.Read(exclude) == "false" && saved.Read("hosts") == "{}" && saved.Read("dns.fake-ip-filter") == "[]",
        "explicit false and empty DNS overrides must survive readback");
    var reset = saved.Edit("hosts", null).Edit(exclude, null).Edit("dns.fake-ip-filter", null);
    await reset.Save(path, bytes => Task.FromResult(bytes.Length), saved);
    Require(before.Matches(path) && !DnsOverrides.Load(path).Contains(exclude), "inheritance damaged hidden endpoints or unrelated preferences");
    var servers = before.Edit("dns.direct-nameserver", "127.0.0.1:53\r\n[::1]:53");
    await servers.Save(path, bytes => Task.FromResult(bytes.Length), before);
    Require(DnsOverrides.Load(path).Read("dns.direct-nameserver") == "127.0.0.1:53, [::1]:53", "lost ordered IPv6 resolver");
    try
    {
        await servers.Edit("dns.listen", "[::1]:1053").Save(path, async bytes =>
        {
            await File.WriteAllTextAsync(path, privateSettings);
            return bytes.Length;
        }, servers);
        throw new Exception("concurrent DNS change overwritten");
    }
    catch (InvalidDataException) { Require(before.Matches(path), "DNS compare-and-replace modified external preferences"); }
    foreach (var key in new[] { "hosts", "dns.nameserver-policy" })
    {
        const string duplicate = """{"a.test":"192.0.2.1","a\u002etest":"192.0.2.2"}""";
        try { before.Edit(key, duplicate); throw new Exception("duplicate DNS draft accepted"); }
        catch (InvalidDataException) { }
        var external = "{\"" + key + "\":" + duplicate + "}";
        await File.WriteAllTextAsync(path, external);
        try { DnsOverrides.Load(path); throw new Exception("duplicate saved DNS domain collapsed"); }
        catch (InvalidDataException) { Require(await File.ReadAllTextAsync(path) == external, "corrupt DNS preferences overwritten"); }
    }
}

static async Task VerifyNetworkControls(Runtime runtime)
{
    var session = runtime.SessionId;
    var initial = await runtime.ReadNetwork();
    Require(!initial.Armed && !initial.Tripped && !initial.Probing && !initial.DnsEnabled &&
        initial.Matches(await runtime.Snapshot()), "initial network controls did not match Mixed");
    var armed = await runtime.ChangeNetwork(initial, "arm");
    Require(armed.Armed && !armed.Tripped && armed.Matches(await runtime.Snapshot()), "guard did not arm");
    var off = await runtime.ChangeNetwork(armed, "disarm");
    Require(!off.Armed && !off.Tripped && off.Matches(await runtime.Snapshot()), "guard did not disarm");
    // Even though all flags look identical again, consent predating the two writes is invalid.
    try { await runtime.ChangeNetwork(initial, "arm"); throw new Exception("stale network review accepted"); }
    catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.Conflict) { }
    Require((await runtime.ReadNetwork()).Revision == off.Revision && off.Matches(await runtime.Snapshot()) &&
        !runtime.TunActive && runtime.SessionId == session, "conflict changed live state");
    Console.WriteLine("network-controls: Mixed only, guarded arm/disarm, stale review refused, status and snapshot agree");
}

static async Task VerifyDns(string profile)
{
    using var resolver = new Runtime();
    await resolver.Start(profile, sandbox: true, port: 0, enableDns: true);
    var current = await resolver.ReadNetwork();
    Require(current.DnsEnabled && current.Mode == "fake-ip" && current.Matches(await resolver.Snapshot()),
        "active DNS mode missing before any mapping");
    var a = await resolver.QueryDns("cached.example", "A");
    Require(a is { status: "ok", source: "local", addresses: ["192.0.2.44"], ttl: null, fake_ip: null }, "local A lookup");
    Require(Presentation.DnsResult(a).Contains("来源：本地记录"), "local DNS source");
    var cached = new Runtime.DnsReport("ok", "cache", "A", ["192.0.2.1", "192.0.2.2"], 0, "198.18.0.2", 0, null);
    var shown = Presentation.DnsResult(cached);
    Require(shown.Contains("来源：DNS 缓存 │ 0 ms") && shown.Contains("192.0.2.1\n192.0.2.2") &&
        shown.Contains("TTL 0 s │ Fake-IP 198.18.0.2"), "cached DNS answers and zero TTL");
    Console.WriteLine("DNS: local and cached answers retain their sources, addresses and zero TTL");
    var v6 = await resolver.QueryDns("cached-v6.example", "AAAA");
    Require(v6 is { status: "ok", source: "local", addresses: ["2001:db8::44"], fake_ip: null }, "local AAAA lookup");
    Require((await resolver.QueryDns("cached.example", "AAAA")) is { status: "no_records", addresses: [] },
        "empty address family must not fall back to another resolver");
    Require((await resolver.QueryDns("198.18.0.42", "reverse")) is { status: "ok", domain: null }, "unmapped Fake-IP");
    Require((await resolver.QueryDns("cached.example", "reverse")).status == "invalid_query", "not a Fake-IP literal");
    var pool = (await resolver.Snapshot())["takeover"]!["fake_ip_pool"]!;
    Require((int)pool["ipv4_used"]! == 0 && (int)pool["ipv6_used"]! == 0, "queries allocated Fake-IP entries");

    // Only a client DNS packet creates this mapping. The controller must see the same pool.
    using var udp = new UdpClient(AddressFamily.InterNetwork);
    udp.Connect(resolver.DnsListener!);
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
    byte[] query = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 116, 117, 110,
        4, 116, 101, 115, 116, 0, 0, 1, 0, 1]; // tun.test A
    await udp.SendAsync(query, timeout.Token);
    var reply = (await udp.ReceiveAsync(timeout.Token)).Buffer;
    Require(reply.Length >= query.Length + 16 && reply[7] == 1 && reply[^4] == 198 && reply[^3] is 18 or 19,
        "missing synthesized DNS response");
    var address = new IPAddress(reply.AsSpan(reply.Length - 4)).ToString();
    var reverse = await resolver.QueryDns(address, "reverse");
    Require(reverse.domain == "tun.test" && Presentation.DnsResult(reverse).Contains("tun.test"), "shared Fake-IP reverse result");
    Require((int)(await resolver.Snapshot())["takeover"]!["fake_ip_pool"]!["ipv4_used"]! == 1, "reverse mutated the pool");
    var session = resolver.SessionId;
    try { await resolver.ClearDnsUpstreams(session + 1); throw new Exception("stale DNS clear accepted"); }
    catch (InvalidOperationException) { }
    var retained = await resolver.ClearDnsUpstreams(session);
    Require(retained == (1UL, 0UL) && resolver.SessionId == session &&
        (await resolver.QueryDns(address, "reverse")).domain == "tun.test", "clearing upstream DNS lost a live Fake-IP");
    Console.WriteLine("DNS cache: stale session rejected, live UDP mapping retained and reverse lookup verified");
}

static async Task VerifySelections(string directory, byte[] original)
{
    string source = Path.Combine(directory, "selection-source.yaml");
    string path = Path.Combine(directory, "selection-settings.json");
    await File.WriteAllBytesAsync(source, original);
    await File.WriteAllTextAsync(path, "{}");
    var scope = new Runtime.SelectionScope("first", Directory.CreateDirectory(Path.Combine(directory, "pins")).FullName);
    Task Start(Runtime client, Runtime.SelectionScope store) =>
        client.Start(source, sandbox: true, port: 0, settingsFile: path, selections: store);
    using (var pin = new Runtime())
    using (var stale = new Runtime())
    {
        await Start(pin, scope);
        await Start(stale, scope);
        await pin.Select("Local", "REJECT", persist: true);
        try { await stale.Select("Local", "DIRECT", persist: true); throw new Exception("stale selection writer accepted"); }
        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.Conflict) { }
        await pin.Select("Local", "DIRECT");
        Require((string?)(await pin.Trace("localhost"))["final_action"] == "direct", "temporary group override");
    }
    await File.AppendAllTextAsync(source, "\n# refreshed\n");
    using (var restored = new Runtime())
    {
        await Start(restored, scope);
        Require((string?)(await restored.Trace("localhost"))["final_action"] == "reject", "durable group restoration");
        await File.WriteAllBytesAsync(source, original);
        try { await restored.Select("Local", "DIRECT", persist: true); throw new Exception("changed source accepted"); }
        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.Conflict) { }
        Require((string?)(await restored.Trace("localhost"))["final_action"] == "reject", "conflict changed live member");
    }
    using var other = new Runtime();
    await Start(other, scope with { Id = "second" });
    Require((string?)(await other.Trace("localhost"))["final_action"] == "direct", "selection crossed subscriptions");
    using var separate = new Runtime();
    await Start(separate, scope with { StateDirectory = directory });
    Require((string?)(await separate.Trace("localhost"))["final_action"] == "direct", "selection ignored state directory");
    Require(await File.ReadAllTextAsync(path) == "{}" && original.SequenceEqual(await File.ReadAllBytesAsync(source)),
        "group save changed profile or mode settings");
}

static async Task VerifyModes(string directory, byte[] original)
{
    string source = Path.Combine(directory, "mode-source.yaml");
    string path = Path.Combine(directory, "preferences", "dns-overrides.json");
    await File.WriteAllBytesAsync(source, original);
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    await File.WriteAllTextAsync(path, "{}");
    await DnsOverrides.EnsureFile(path);
    using (var first = new Runtime { PersistMode = true })
    {
        await first.Start(source, sandbox: true, port: 0, settingsFile: path);
        var inherited = first.ReviewedMode;
        Require(inherited is { Inherited: true, Value: "rule" }, "first launch inherits source mode");
        Require((string?)(await first.Mode("direct"))["mode"] == "direct" &&
            await File.ReadAllTextAsync(path) == "{}" && await first.ReadMode() == inherited,
            "temporary mode changed preferences");
        await first.Mode("rule", persist: true);
        Require(first.ReviewedMode is { Inherited: false, Value: "rule" } &&
            first.ReviewedMode.Revision != inherited!.Revision, "pinning the inherited value lost provenance");
        await first.Mode("direct", persist: true);
        Require(DnsOverrides.Load(path).Mode == "direct" && first.ReviewedMode == await first.ReadMode(),
            "second save did not use confirmed revision");
        await first.Mode("rule");
    }
    await DnsOverrides.EnsureFile(path);
    var preferences = DnsOverrides.Load(path);
    Require(preferences.Mode == "direct", "temporary switch survived restart");
    try
    {
        await preferences.WithMode("global").Save(path, async bytes =>
        {
            await File.WriteAllTextAsync(path, "{\"mode\":\"rule\"}");
            return bytes.Length;
        }, preferences);
        throw new Exception("offline save overwrote concurrent edit");
    }
    catch (InvalidDataException) { Require(DnsOverrides.Load(path).Mode == "rule", "external mode overwritten"); }
    await File.WriteAllBytesAsync(path, preferences.Encode());
    var withDns = preferences.Edit("dns.ipv6", "false").Edit("ipv6", "false");
    await withDns.Save(path, bytes => Task.FromResult(bytes.Length), preferences);
    using (var next = new Runtime { PersistMode = true })
    {
        await next.Start(source, sandbox: true, port: 0, settingsFile: path);
        Require((string?)(await next.Snapshot())["mode"] == "direct", "saved mode missing after restart");
        var saved = await File.ReadAllBytesAsync(path);
        var reviewed = next.ReviewedMode;
        async Task Reject(HttpStatusCode expected, byte[] untouched)
        {
            try { await next.Mode("rule", persist: true); throw new Exception("unconfirmed mode save accepted"); }
            catch (HttpRequestException error) when (error.StatusCode == expected) { }
            Require(next.ReviewedMode == reviewed && (string?)(await next.Snapshot())["mode"] == "direct" &&
                untouched.SequenceEqual(await File.ReadAllBytesAsync(path)), "rejected save changed revision, runtime or disk");
        }
        await File.AppendAllTextAsync(source, "\n# externally refreshed\n");
        await Reject(HttpStatusCode.Conflict, saved);
        await File.WriteAllBytesAsync(source, original);
        var external = Encoding.UTF8.GetBytes("{\"mode\":\"rule\",\"dns.ipv6\":true}");
        await File.WriteAllBytesAsync(path, external);
        Require((await next.ReadMode()).Value == "rule", "external preference not observed");
        await Reject(HttpStatusCode.Conflict, external);
        var invalid = Encoding.UTF8.GetBytes("{\"mode\":\"rule\",\"mode\":\"direct\"}");
        await File.WriteAllBytesAsync(path, invalid);
        await Reject(HttpStatusCode.InternalServerError, invalid);
        await File.WriteAllBytesAsync(path, saved);
        await next.Mode("rule", persist: true);
        Require(DnsOverrides.Load(path) is { Mode: "rule", Ipv6: false, OutboundIpv6: false },
            "live save changed unrelated false preferences");
    }
    var beforeReset = DnsOverrides.Load(path);
    await beforeReset.WithMode(null).Save(path, bytes => Task.FromResult(bytes.Length), beforeReset);
    Require(DnsOverrides.Load(path) is { Mode: null, Ipv6: false, OutboundIpv6: false } &&
        original.SequenceEqual(await File.ReadAllBytesAsync(source)), "mode reset damaged preferences or source");
    using var reset = new Runtime { PersistMode = true };
    await reset.Start(source, sandbox: true, port: 0, settingsFile: path);
    Require(reset.ReviewedMode is { Inherited: true, Value: "rule" } &&
        (string?)(await reset.Snapshot())["mode"] == "rule", "inheritance not restored");
}

sealed class MemorySettings(ProxyOptions initial) : IProxyOptions
{
    public ProxyOptions Value = initial;
    public ProxyOptions? OnNotify;
    public ProxyOptions Read() => Value;
    public void Write(ProxyOptions options) => Value = options;
    public void Notify() { if (OnNotify != null) Value = OnNotify; }
}
