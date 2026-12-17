using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace ClashNext.Windows;

// IP Helper creates active, interface-scoped rows only. Never edit an existing route.
internal sealed class TunRoutes : IDisposable
{
    // x64 netioapi.h: MIB_UNICASTIPADDRESS_ROW, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW.
    [StructLayout(LayoutKind.Explicit, Size = 80)]
    private struct Address
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(4)] public uint Ip;
        [FieldOffset(32)] public ulong Luid;
        [FieldOffset(60)] public byte Prefix;
        [FieldOffset(64)] public int Dad;
    }
    [StructLayout(LayoutKind.Explicit, Size = 104)]
    private struct Route
    {
        [FieldOffset(0)] public ulong Luid;
        [FieldOffset(8)] public uint Index;
        [FieldOffset(12)] public ushort Family;
        [FieldOffset(16)] public uint Ip;
        [FieldOffset(40)] public byte Prefix;
        [FieldOffset(44)] public ushort NextFamily;
        [FieldOffset(48)] public uint NextHop;
        [FieldOffset(84)] public uint Metric;
        [FieldOffset(88)] public uint Protocol;
    }
    [StructLayout(LayoutKind.Explicit, Size = 256)] // allow trailing offload fields
    private struct Link
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(8)] public ulong Luid;
        [FieldOffset(16)] public uint Index;
        [FieldOffset(144)] public byte SitePrefix;
        [FieldOffset(152)] public uint Mtu;
    }
    private const string IpHelper = "iphlpapi.dll";
    [DllImport(IpHelper)] private static extern void InitializeUnicastIpAddressEntry(out Address row);
    [DllImport(IpHelper)] private static extern uint CreateUnicastIpAddressEntry(ref Address row);
    [DllImport(IpHelper)] private static extern uint GetUnicastIpAddressEntry(ref Address row);
    [DllImport(IpHelper)] private static extern uint DeleteUnicastIpAddressEntry(ref Address row);
    [DllImport(IpHelper)] private static extern void InitializeIpForwardEntry(out Route row);
    [DllImport(IpHelper)] private static extern uint CreateIpForwardEntry2(ref Route row);
    [DllImport(IpHelper)] private static extern uint DeleteIpForwardEntry2(ref Route row);
    [DllImport(IpHelper)] private static extern uint GetIpForwardEntry2(ref Route row);
    [DllImport(IpHelper)] private static extern uint GetIpForwardTable2(ushort family, out nint rows);
    [DllImport(IpHelper)] private static extern void FreeMibTable(nint rows);
    [DllImport(IpHelper)] private static extern uint GetIpInterfaceEntry(ref Link row);
    [DllImport(IpHelper)] private static extern uint SetIpInterfaceEntry(ref Link row);
    [DllImport(IpHelper)] private static extern uint GetBestInterface(uint ip, out uint index);
    private static void Check(uint error) { if (error != 0) throw new Win32Exception((int)error); }
    private static uint Ip(string value) => BitConverter.ToUInt32(IPAddress.Parse(value).GetAddressBytes());
    private static uint Best(string ip) { Check(GetBestInterface(Ip(ip), out uint index)); return index; }
    private static Route[] Table()
    {
        Check(GetIpForwardTable2(2, out var table));
        try
        {
            var rows = new Route[Marshal.ReadInt32(table)];
            for (int i = 0; i < rows.Length; i++)
                rows[i] = Marshal.PtrToStructure<Route>(table + 8 + i * Marshal.SizeOf<Route>());
            return rows;
        }
        finally { FreeMibTable(table); }
    }

    private const string TestHost = "192.0.2.123";
    private const string Local = "198.18.0.1";
    private readonly List<Route> added = new();
    private Address address;
    private bool assigned;
    private readonly bool isolated;
    private readonly Route original;
    private readonly string adapterId;
    public uint Egress => original.Index;
    public uint Index { get; private set; }

    public TunRoutes(bool sandbox)
    {
        isolated = sandbox;
        if (!isolated && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != null)
            throw new InvalidOperationException("Production routes forbidden on CI");
        var table = Table();
        uint index = Best("1.1.1.1");
        if (index == 0 || index != Best("208.67.222.222") || table.Any(r => r.Prefix == 1 ||
            (r.Prefix == 32 && (r.Ip == Ip(Local) || (sandbox && r.Ip == Ip(TestHost))))))
            throw new InvalidOperationException("Conflicting route");
        original = table.Single(r => r.Prefix == 0 && r.Index == index && r.NextHop != 0);
        var device = NetworkInterface.GetAllNetworkInterfaces().Single(n => n.OperationalStatus == OperationalStatus.Up &&
            n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 &&
            n.GetIPProperties().GetIPv4Properties()?.Index == index);
        adapterId = device.Id;
    }

    public async Task Install(ulong luid, CancellationToken token)
    {
        if (luid == 0 || luid == original.Luid) throw new InvalidDataException();
        var link = new Link { Family = 2, Luid = luid };
        Check(GetIpInterfaceEntry(ref link));
        Index = link.Index;
        if (Index == 0 || Index == Egress) throw new InvalidDataException();
        link.SitePrefix = 0;
        link.Mtu = 1500;
        Check(SetIpInterfaceEntry(ref link));
        InitializeUnicastIpAddressEntry(out address);
        address.Family = 2; address.Ip = Ip(Local); address.Luid = luid; address.Prefix = 32;
        Check(CreateUnicastIpAddressEntry(ref address));
        assigned = true;
        do
        {
            await Task.Delay(100, token);
            Check(GetUnicastIpAddressEntry(ref address));
            if (address.Dad == 2) throw new IOException("Duplicate address");
        } while (address.Dad != 4);
        if (isolated) Add(TestHost, 32);
        else { Add("0.0.0.0", 1); Add("128.0.0.0", 1); }
        Validate();
    }
    private void Add(string network, byte prefix)
    {
        if (isolated && (network != TestHost || prefix != 32)) throw new InvalidOperationException();
        InitializeIpForwardEntry(out Route route);
        route.Luid = address.Luid; route.Family = route.NextFamily = 2;
        route.Ip = Ip(network); route.Prefix = prefix; route.Metric = 1; route.Protocol = 3;
        Check(CreateIpForwardEntry2(ref route));
        added.Add(route);
    }
    public void Validate()
    {
        var row = original;
        Check(GetIpForwardEntry2(ref row));
        if (!NetworkInterface.GetAllNetworkInterfaces().Any(n => n.Id == adapterId && n.OperationalStatus == OperationalStatus.Up &&
            n.GetIPProperties().GetIPv4Properties()?.Index == Egress)) throw new IOException("Egress changed");
        var source = address;
        Check(GetUnicastIpAddressEntry(ref source));
        if (source.Dad != 4 || (isolated ? Best(TestHost) != Index : Best("1.1.1.1") != Index || Best("208.67.222.222") != Index))
            throw new IOException("Capture route unavailable");
        foreach (var entry in added) { var copy = entry; Check(GetIpForwardEntry2(ref copy)); }
    }
    public void Dispose()
    {
        for (int i = added.Count - 1; i >= 0; i--)
        {
            var entry = added[i];
            DeleteIpForwardEntry2(ref entry);
        }
        added.Clear();
        if (assigned) DeleteUnicastIpAddressEntry(ref address);
        assigned = false;
    }
}
