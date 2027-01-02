using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace ClashNext.Windows;

// Independent of Runtime, profiles and Windows DNS. The packet bytes never enter the view model's text.
public sealed class DnsLabResult
{
    private readonly byte[]? pcap;
    public string Mode { get; }
    public string Address { get; }
    public ulong ElapsedUs { get; }
    public int Packets => pcap == null ? 0 : 2;
    public string? FileName { get; }

    private DnsLabResult(bool fakeIp, string address, ulong elapsedUs, byte[]? capture)
    {
        Mode = fakeIp ? "Fake-IP" : "Redir-Host";
        Address = address;
        ElapsedUs = elapsedUs;
        pcap = capture;
        if (pcap != null) FileName = $"ClashNext-{Mode}-{DateTime.UtcNow:yyyyMMdd-HHmmssfff}.pcap";
    }

    public static Task<DnsLabResult> TestAsync(bool fakeIp, bool capture, CancellationToken cancellation) => Task.Run(async () =>
    {
        string mode = fakeIp ? "fake-ip" : "redir-host";
        string[] arguments = capture ? ["capture", "sample", "--mode", mode, "--capture-hex"] : ["test", "dns", "--mode", mode];
        var reply = await CnTool.ToolInput(null, arguments, cancellation);
        cancellation.ThrowIfCancellationRequested();
        if ((string?)reply["status"] != "ok" || (string?)reply["mode"] != mode ||
            (string?)reply["address"] is not string address || !IPAddress.TryParse(address, out var ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != address ||
            (ulong?)reply["elapsed_us"] is not ulong elapsed || (int?)reply["packets"] != (capture ? 2 : 0) ||
            reply.ContainsKey("pcap_hex") != capture) throw new InvalidDataException();
        byte[]? bytes = null;
        if (capture)
        {
            const int maxBytes = 24 + 2 * (16 + ushort.MaxValue);
            if ((string?)reply["pcap_hex"] is not string hex || hex.Length > maxBytes * 2) throw new InvalidDataException();
            bytes = Convert.FromHexString(hex);
            ValidateCapture(bytes);
        }
        return new DnsLabResult(fakeIp, address, elapsed, bytes);
    }, cancellation);

    // Accept only the lab's two complete RAW IPv4 UDP records, not arbitrary hex returned by a tool.
    private static void ValidateCapture(ReadOnlySpan<byte> data)
    {
        if (data.Length < 24 || BinaryPrimitives.ReadUInt32LittleEndian(data) != 0xa1b2c3d4 ||
            BinaryPrimitives.ReadUInt32LittleEndian(data[20..]) != 101) throw new InvalidDataException();
        data = data[24..];
        for (int i = 0; i < 2; i++)
        {
            if (data.Length < 16) throw new InvalidDataException();
            int length = BinaryPrimitives.ReadInt32LittleEndian(data[8..]);
            if (length < 40 || length > data.Length - 16 || length != BinaryPrimitives.ReadInt32LittleEndian(data[12..]))
                throw new InvalidDataException();
            var packet = data.Slice(16, length);
            int header = (packet[0] & 15) * 4;
            if (packet[0] >> 4 != 4 || header < 20 || header + 20 > length || packet[9] != 17 ||
                BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != length) throw new InvalidDataException();
            var udp = packet[header..];
            if (BinaryPrimitives.ReadUInt16BigEndian(udp[4..]) != udp.Length ||
                BinaryPrimitives.ReadUInt16BigEndian(udp[(i == 0 ? 2 : 0)..]) != 53 ||
                (udp[10] >> 7) != i) throw new InvalidDataException();
            data = data[(16 + length)..];
        }
        if (!data.IsEmpty) throw new InvalidDataException();
    }

    public Task<bool> ExportAsync(string folder, CancellationToken cancellation)
    {
        if (pcap == null || FileName == null) throw new InvalidOperationException();
        string path = Path.Combine(folder, FileName);
        return Task.Run(() =>
        {
            if (LocalFile.PathError(path) != null) throw new InvalidDataException();
            cancellation.ThrowIfCancellationRequested();
            try
            {
                using var file = LocalFile.CreateNew(path);
                file.Write(pcap);
                return true;
            }
            catch (IOException error) when (LocalFile.AlreadyExists(error)) { return false; }
        }, cancellation);
    }
}
