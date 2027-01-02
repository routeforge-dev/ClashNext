using System.Buffers.Binary;

namespace ClashNext.Windows;

internal static class TunHeaderFile
{
    private static ushort Word(ReadOnlySpan<byte> data, int index) => BinaryPrimitives.ReadUInt16BigEndian(data[index..]);
    private static uint Field(ReadOnlySpan<byte> data, int index) => BinaryPrimitives.ReadUInt32LittleEndian(data[index..]);

    // Do not accept arbitrary controller-provided bytes. Each RAW record must contain
    // exactly the authorized IP + fixed transport header, even for a TCP SYN with options.
    internal static void Validate(ReadOnlySpan<byte> data, int packets, TunCaptureFilter filter)
    {
        if (packets is < 1 or > 256 || data.Length < 24 || Field(data, 0) != 0xa1b2c3d4 ||
            Field(data, 4) != 0x00040002 || Field(data, 8) != 0 || Field(data, 12) != 0 ||
            Field(data, 16) != 60 || Field(data, 20) != 101) throw new InvalidDataException();
        var peer = filter.Peer.GetAddressBytes();
        bool v4 = peer.Length == 4, udp = filter.Protocol == "udp";
        int ip = v4 ? 20 : 40;
        int size = ip + (udp ? 8 : 20);
        if (data.Length != 24 + packets * (16 + size)) throw new InvalidDataException();
        data = data[24..];
        for (int i = 0; i < packets; i++, data = data[(16 + size)..])
        {
            uint wire = Field(data, 12);
            var packet = data.Slice(16, size);
            if (Field(data, 4) >= 1_000_000 || Field(data, 8) != size || wire < size ||
                packet[v4 ? 9 : 6] != (udp ? 17 : 6) ||
                (v4 ? packet[0] != 0x45 || Word(packet, 2) != wire || (Word(packet, 6) & ~0x4000) != 0
                    : packet[0] >> 4 != 6 || Word(packet, 4) + 40 != wire)) throw new InvalidDataException();
            var transport = packet[ip..];
            int tcp = udp ? 0 : (transport[12] >> 4) * 4;
            if (udp ? Word(transport, 4) + ip != wire : tcp < 20 || tcp + ip > wire) throw new InvalidDataException();
            bool outgoing = filter.Direction != "in" && Word(transport, 2) == filter.Port &&
                packet.Slice(ip - peer.Length, peer.Length).SequenceEqual(peer);
            bool incoming = filter.Direction != "out" && Word(transport, 0) == filter.Port &&
                packet.Slice(ip - 2 * peer.Length, peer.Length).SequenceEqual(peer);
            if (!outgoing && !incoming) throw new InvalidDataException();
        }
    }

    internal const string FileName = "ClashNext-TUN.pcap";

    internal static void Save(string folder, byte[] bytes, int count, TunCaptureFilter filter)
    {
        Validate(bytes, count, filter);
        string path = Path.Combine(folder, FileName);
        if (LocalFile.PathError(path) != null || new DriveInfo(path).DriveFormat is not ("NTFS" or "ReFS"))
            throw new InvalidDataException();
        using var file = LocalFile.CreateNew(path, ownerOnly: true);
        file.Write(bytes);
    }
}
