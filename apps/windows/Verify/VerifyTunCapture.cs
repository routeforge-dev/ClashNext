using System.Buffers.Binary;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using ClashNext.Windows;

internal static class VerifyTunCapture
{
    private static void Require(bool valid)
    {
        if (!valid) throw new InvalidDataException("Unexpected TUN capture contract");
    }

    private static void Refused(Action action)
    {
        try { action(); }
        catch (Exception error) when (error is InvalidOperationException or InvalidDataException) { return; }
        throw new InvalidDataException("Unsafe TUN operation accepted");
    }

    public static async Task Run(Runtime mixed)
    {
        var previous = mixed.SessionId;
        var surface = mixed.OpenTunCapture();
        Require(!surface.Current && !surface.CanExport);
        try
        {
            await surface.RefreshAsync();
            throw new InvalidDataException("Mixed controller granted capture");
        }
        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.Forbidden) { }
        Require(mixed.Running && !mixed.TunActive && previous == mixed.SessionId && !surface.Busy && !surface.Idle);
        Refused(() => surface.StopAsync());
        Refused(() => surface.ClearAsync());
        Refused(() => surface.ExportAsync(""));
        await surface.CloseAsync();
        Refused(() => surface.RefreshAsync());
        CheckContract();
        Console.WriteLine("tun-capture: PASS authenticated Mixed HTTP 403, filter bounds, revision changes, private RAW file, payload and overwrite refused");
    }

    private static void CheckContract()
    {
        const string peer = "192.0.2.53";
        var filter = TunCaptureFilter.Parse(peer, "53", "udp", "out") ?? throw new InvalidDataException();
        foreach (var input in new[] { "", "example.test", "1.2.3", "012.1.1.1", "0x7f000001", "127.1", "*", "0.0.0.0", "::",
            "ff02::1", "224.0.0.1", "255.255.255.255", "fe80::1%2", "[::1]", "192.0.2.0/24", "::ffff:0.0.0.0" })
            Require(TunCaptureFilter.Parse(input, "53", "udp", "out") == null);
        foreach (var input in new[] { "", "0", "65536", "1.0", "-1", "+1", " 1", "*" })
            Require(TunCaptureFilter.Parse(peer, input, "tcp", "in") == null);
        Require(TunCaptureFilter.Parse(peer, "1", "tcp", "both") != null &&
            TunCaptureFilter.Parse(peer, "53", "icmp", "out") == null && TunCaptureFilter.Parse(peer, "53", "udp", "any") == null);

        // Wire-format vectors for the Windows decoder, not a replacement controller or network adapter.
        var state = new TunCaptureState();
        var idle = Guid.NewGuid();
        var active = Guid.NewGuid();
        JsonObject Reply(string status, Guid revision, int count = 0, string? reason = null) =>
            new() { ["status"] = status, ["revision"] = revision.ToString(), ["packets"] = count, ["reason"] = reason };
        Refused(() => state.Command("start", filter));
        state.Accept("status", Reply("idle", idle));
        Refused(() => state.Command("start"));
        var start = JsonSerializer.SerializeToElement(state.Command("start", filter));
        Require(start.GetProperty("revision").GetGuid() == idle && start.GetProperty("port").GetInt32() == 53 &&
            start.GetProperty("direction").GetString() == "out" && start.GetProperty("protocol").GetString() == "udp" &&
            start.GetProperty("peer").GetString() == peer);
        Refused(() => state.Accept("start", Reply("recording", idle), filter));
        state.Accept("start", Reply("recording", active), filter);
        Refused(() => state.Command("export"));
        Refused(() => state.Command("start", filter));
        Require(JsonSerializer.SerializeToElement(state.Command("stop")).GetProperty("revision").GetGuid() == active);
        Refused(() => state.Accept("stop", Reply("stopped", idle, 1, "user")));
        state.Accept("stop", Reply("stopped", active, 1, "user"));
        Refused(() => state.Accept("status", Reply("recording", active)));
        Require(state.CanExport && JsonSerializer.SerializeToElement(state.Command("export")).GetProperty("revision").GetGuid() == active);

        var udp = HeaderVector(v4: true);
        var tcp = HeaderVector(v4: false);
        var inbound = TunCaptureFilter.Parse("2001:db8::1", "65535", "tcp", "in") ?? throw new InvalidDataException();
        TunHeaderFile.Validate(tcp, 1, inbound);
        TunHeaderFile.Validate(tcp, 1, TunCaptureFilter.Parse("2001:db8::1", "65535", "tcp", "both")!);
        Refused(() => TunHeaderFile.Validate(udp, 1, TunCaptureFilter.Parse(peer, "53", "udp", "in")!));
        Refused(() => TunHeaderFile.Validate(udp, 1, TunCaptureFilter.Parse(peer, "54", "udp", "out")!));
        Refused(() => TunHeaderFile.Validate(udp, 1, TunCaptureFilter.Parse("192.0.2.54", "53", "udp", "both")!));
        Refused(() => TunHeaderFile.Validate(udp, 2, filter));
        tcp[40 + 52] = 0x40;
        Refused(() => TunHeaderFile.Validate(tcp, 1, inbound));
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var export = new JsonObject { ["status"] = "exported", ["packets"] = 1, ["pcap_hex"] = Convert.ToHexString(udp) + "00" };
            Refused(() => state.Save(export, folder.FullName));
            Require(!folder.EnumerateFileSystemInfos().Any());
            export["pcap_hex"] = Convert.ToHexString(udp);
            state.Save(export, folder.FullName);
            var file = folder.EnumerateFiles("*.pcap").Single();
            Require(File.ReadAllBytes(file.FullName).SequenceEqual(udp));
            using var user = WindowsIdentity.GetCurrent();
            var acl = file.GetAccessControl();
            Require(acl.AreAccessRulesProtected && acl.GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>().All(rule => user.User!.Equals(rule.IdentityReference)));
            File.WriteAllText(file.FullName, "reserved");
            try { state.Save(export, folder.FullName); throw new InvalidDataException("PCAP overwrite accepted"); }
            catch (IOException error) when (LocalFile.AlreadyExists(error)) { }
            Require(File.ReadAllText(file.FullName) == "reserved");
            Require(JsonSerializer.SerializeToElement(state.Command("clear")).GetProperty("revision").GetGuid() == active);
            state.Accept("clear", Reply("idle", Guid.NewGuid()));
            Refused(() => state.Save(export, folder.FullName));
        }
        finally { folder.Delete(recursive: true); }
        state.Accept("start", Reply("recording", Guid.NewGuid()), filter);
        state.Accept("status", Reply("stopped", state.OwnedRevision!.Value, 256, "limit"));
        Require(state.CanExport);
        state.Accept("status", Reply("idle", Guid.NewGuid()));
        Require(!state.CanExport && state.OwnedRevision == null);
        state.Accept("start", Reply("recording", Guid.NewGuid()), filter);
        state.Accept("status", Reply("stopped", state.OwnedRevision!.Value, 0, "timeout"));
        Refused(() => state.Command("export"));
        state.Invalidate();
        Refused(() => state.Command("clear"));
        state.Accept("status", Reply("stopped", Guid.NewGuid(), 256, "limit"));
        Require(!state.CanExport && state.OwnedRevision == null);
        Refused(() => state.Command("export"));
        Refused(() => state.Accept("status", Reply("stopped", Guid.NewGuid(), 257, "limit")));
    }

    private static byte[] HeaderVector(bool v4)
    {
        int length = v4 ? 28 : 60;
        var data = new byte[40 + length];
        void Field(int offset, uint n) => BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(offset), n);
        Field(0, 0xa1b2c3d4); Field(4, 0x00040002); Field(16, 60); Field(20, 101);
        Field(32, (uint)length); Field(36, (uint)length + 12);
        var packet = data.AsSpan(40);
        if (v4)
        {
            packet[0] = 0x45; packet[3] = 40; packet[9] = 17;
            IPAddress.Parse("192.0.2.53").GetAddressBytes().CopyTo(packet[16..]);
            packet[23] = 53; packet[25] = 20;
        }
        else
        {
            packet[0] = 0x60; packet[5] = 32; packet[6] = 6;
            IPAddress.Parse("2001:db8::1").GetAddressBytes().CopyTo(packet[8..]);
            packet[40] = packet[41] = 255; packet[52] = 0x80;
        }
        return data;
    }
}
