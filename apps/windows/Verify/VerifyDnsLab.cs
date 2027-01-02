using System.Buffers.Binary;
using System.Net;
using ClashNext.Windows;

internal static class VerifyDnsLab
{
    private static void Require(bool value, string message)
    {
        if (!value) throw new InvalidDataException(message);
    }

    public static async Task Run()
    {
        string folder = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var plain = await DnsLabResult.TestAsync(false, false, CancellationToken.None);
            Require(plain.Mode == "Redir-Host" && plain.Packets == 0 && plain.FileName == null, "Unexpected default capture");
            try
            {
                await plain.ExportAsync(folder, CancellationToken.None);
                throw new InvalidDataException("Export without a capture");
            }
            catch (InvalidOperationException) { }
            var captured = await DnsLabResult.TestAsync(true, true, CancellationToken.None);
            Require(captured.Mode == "Fake-IP" && captured.Address != plain.Address && captured.Packets == 2 &&
                captured.FileName?.EndsWith(".pcap", StringComparison.Ordinal) == true, "DNS mode or capture mismatch");
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            try
            {
                await captured.ExportAsync(folder, cancelled.Token);
                throw new InvalidDataException("Cancelled PCAP export completed");
            }
            catch (OperationCanceledException) { }
            Require(!Directory.EnumerateFileSystemEntries(folder).Any(), "Unexpected file before export");
            Require(await captured.ExportAsync(folder, CancellationToken.None), "Missing PCAP export");
            string path = Path.Combine(folder, captured.FileName!);
            CheckPackets(await File.ReadAllBytesAsync(path), IPAddress.Parse(captured.Address));
            await File.WriteAllTextAsync(path, "reserved");
            Require(!await captured.ExportAsync(folder, CancellationToken.None) && await File.ReadAllTextAsync(path) == "reserved",
                "PCAP export overwrote an existing file");
        }
        finally { Directory.Delete(folder, recursive: true); }
        Console.WriteLine("dns-lab: PASS isolated modes, no capture by default, cancelled export, RAW DNS pair and answer read back, overwrite refused");
    }

    private static void CheckPackets(ReadOnlySpan<byte> data, IPAddress address)
    {
        Require(BinaryPrimitives.ReadUInt32LittleEndian(data) == 0xa1b2c3d4 &&
            BinaryPrimitives.ReadUInt32LittleEndian(data[20..]) == 101, "Expected little-endian RAW PCAP");
        data = data[24..];
        int queryLength = BinaryPrimitives.ReadInt32LittleEndian(data[8..]);
        var request = data.Slice(16, queryLength);
        data = data[(16 + queryLength)..];
        var response = data[16..];
        Require(response.Length == BinaryPrimitives.ReadInt32LittleEndian(data[8..]) &&
            request[12..16].SequenceEqual(response[16..20]) && request[16..20].SequenceEqual(response[12..16]),
            "Missing or mismatched IPv4 packet pair");
        var query = request[((request[0] & 15) * 4)..];
        var reply = response[((response[0] & 15) * 4)..];
        Require(query[..2].SequenceEqual(reply[2..4]) && BinaryPrimitives.ReadUInt16BigEndian(query[2..]) == 53 &&
            query[2..4].SequenceEqual(reply[..2]) && query[8..10].SequenceEqual(reply[8..10]) &&
            (query[10] & 128) == 0 && (reply[10] & 128) != 0 && BinaryPrimitives.ReadUInt16BigEndian(reply[14..]) == 1 &&
            reply[20..].IndexOf(address.GetAddressBytes()) >= 0, "DNS response did not answer the recorded question with the displayed address");
    }
}
