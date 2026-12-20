using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace ClashNext.Windows;

// IP Helper creates active, interface-scoped rows only. Never edit an existing route.
internal sealed class TunRoutes : IDisposable
{
    private const ushort V4 = 2, V6 = 23;
    private const string Local4 = "192.0.2.2", Local6 = "2001:2:0:1::2";
    private const string Dns4 = "192.0.2.123", Dns6 = "2001:db8::123";

    // x64 SOCKADDR_INET. IPv4 starts at byte 4, IPv6 at 8, scope at 24.
    [StructLayout(LayoutKind.Explicit, Size = 28, Pack = 4)]
    private struct Ip
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(4)] public uint V4Bytes;
        [FieldOffset(8)] public ulong High;
        [FieldOffset(16)] public ulong Low;
        [FieldOffset(24)] public uint Scope;
        public static Ip Parse(string literal)
        {
            var bytes = IPAddress.Parse(literal).GetAddressBytes();
            return bytes.Length == 4 ? new Ip { Family = V4, V4Bytes = BitConverter.ToUInt32(bytes) } :
                new Ip { Family = V6, High = BitConverter.ToUInt64(bytes), Low = BitConverter.ToUInt64(bytes, 8) };
        }
        public readonly bool Unspecified => Family == V4 ? V4Bytes == 0 : High == 0 && Low == 0;
    }

    // x64 netioapi.h: MIB_UNICASTIPADDRESS_ROW, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW.
    [StructLayout(LayoutKind.Explicit, Size = 80)]
    private struct Address
    {
        [FieldOffset(0)] public Ip Local;
        [FieldOffset(32)] public ulong Luid;
        [FieldOffset(60)] public byte Prefix;
        [FieldOffset(64)] public int Dad;
    }
    [StructLayout(LayoutKind.Explicit, Size = 104)]
    private struct Route
    {
        [FieldOffset(0)] public ulong Luid;
        [FieldOffset(8)] public uint Index;
        [FieldOffset(12)] public Ip Network;
        [FieldOffset(40)] public byte Prefix;
        [FieldOffset(44)] public Ip NextHop;
        [FieldOffset(84)] public uint Metric;
        [FieldOffset(88)] public uint Protocol;
    }
    [StructLayout(LayoutKind.Explicit, Size = 256)] // allow trailing offload fields
    private struct Link
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(8)] public ulong Luid;
        [FieldOffset(16)] public uint Index;
        [FieldOffset(44)] public byte AutomaticMetric;
        [FieldOffset(144)] public byte SitePrefix;
        [FieldOffset(148)] public uint Metric;
        [FieldOffset(152)] public uint Mtu;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DnsSettings
    {
        public uint Version;
        public ulong Flags;
        public nint Domain;
        [MarshalAs(UnmanagedType.LPWStr)] public string NameServer;
        public nint SearchList;
        public uint Registration, RegisterAdapterName, EnableLLMNR, QueryAdapterName;
        public nint ProfileNameServer;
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
    [DllImport(IpHelper)] private static extern uint GetBestInterfaceEx(ref Ip ip, out uint index);
    [DllImport(IpHelper)] private static extern uint ConvertInterfaceLuidToGuid(ref ulong luid, out Guid id);
    [DllImport(IpHelper)] private static extern uint SetInterfaceDnsSettings(Guid id, ref DnsSettings settings);
    private static void Check(uint error) { if (error != 0) throw new Win32Exception((int)error); }
    private static uint Best(string ip)
    {
        var destination = Ip.Parse(ip);
        Check(GetBestInterfaceEx(ref destination, out uint index));
        return index;
    }
    private static Route[] Table(ushort family)
    {
        Check(GetIpForwardTable2(family, out var table));
        try
        {
            var rows = new Route[Marshal.ReadInt32(table)];
            for (int i = 0; i < rows.Length; i++)
                rows[i] = Marshal.PtrToStructure<Route>(table + 8 + i * Marshal.SizeOf<Route>());
            return rows;
        }
        finally { FreeMibTable(table); }
    }

    private readonly List<Route> added = new(6);
    private readonly List<Address> assigned = new(2);
    private readonly List<ushort> dnsFamilies = new(2);
    private readonly bool isolated;
    private readonly List<(Route Gateway, string Id)> originals = new(2);
    private readonly NetworkInterface[] before;
    private Guid adapter;
    private uint mtu;
    public uint Egress { get; }
    public uint Egress6 { get; }
    public uint Index { get; private set; }

    public TunRoutes(bool sandbox)
    {
        isolated = sandbox;
        if (!isolated && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != null)
            throw new InvalidOperationException("Production routes forbidden on CI");
        before = NetworkInterface.GetAllNetworkInterfaces();
        if (!isolated)
        {
            var reason = Runtime.MissingDefaultRoute(Table(V4).Any(r => r.Prefix == 0),
                Table(V6).Any(r => r.Prefix == 0));
            if (reason != null) throw new EgressUnavailable(reason);
        }
        Egress = Inspect(V4, Local4, Dns4, "1.1.1.1", "208.67.222.222");
        Egress6 = Inspect(V6, Local6, Dns6, "2606:4700:4700::1111", "2001:4860:4860::8888");
    }

    internal sealed class EgressUnavailable(string reason) : InvalidOperationException(reason) { }

    private static bool IsEgress(NetworkInterface device, ushort family, uint index) =>
        device.OperationalStatus == OperationalStatus.Up &&
        device.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 &&
        (family == V4 ? device.Supports(NetworkInterfaceComponent.IPv4) && device.GetIPProperties().GetIPv4Properties()?.Index == index :
            device.Supports(NetworkInterfaceComponent.IPv6) && device.GetIPProperties().GetIPv6Properties()?.Index == index);

    private static void CheckPreferred(Route gateway, Route[] table)
    {
        // Ignore sockaddr padding; IPv6 link-local next hops include a scope ID.
        static Runtime.Gateway Identity(Route row) => row.NextHop.Family == V4
            ? new(row.Index, row.Luid, V4, 0, row.NextHop.V4Bytes, 0)
            : new(row.Index, row.Luid, row.NextHop.Family, row.NextHop.High, row.NextHop.Low, row.NextHop.Scope);
        IEnumerable<(Runtime.Gateway Gateway, uint RouteMetric, uint LinkMetric)> Candidates()
        {
            foreach (var row in table)
            {
                if (row.Prefix != 0 || row.Luid == 0) continue;
                var link = new Link { Family = gateway.Network.Family, Luid = row.Luid };
                Check(GetIpInterfaceEntry(ref link));
                if (link.Index != row.Index) throw new IOException("Default interface changed");
                yield return (Identity(row), row.Metric, link.Metric);
            }
        }
        if (!Runtime.IsPreferredGateway(Identity(gateway), Candidates()))
            throw new EgressUnavailable("默认出口发生变化或存在等价网关，请重新确认网络");
    }

    private uint Inspect(ushort family, string local, string dns, string probe, string second)
    {
        var table = Table(family);
        var source = Ip.Parse(local); var server = Ip.Parse(dns);
        if (table.Any(r => r.Prefix == 1 || (r.Prefix == (family == V4 ? 32 : 128) &&
            (r.Network.Equals(source) || r.Network.Equals(server))))) throw new InvalidOperationException("Conflicting route");
        // Hosted machines need no IPv6 uplink for local tests. Sandbox sockets are denied in cn.
        if (isolated && family == V6 && !table.Any(r => r.Prefix == 0)) return 0;
        uint index = Best(probe);
        if (index == 0 || index != Best(second)) throw new InvalidOperationException("Ambiguous egress");
        var gateway = table.Single(r => r.Prefix == 0 && r.Index == index && r.Luid != 0 &&
            r.NextHop.Family == family && !r.NextHop.Unspecified);
        CheckPreferred(gateway, table);
        originals.Add((gateway, before.Single(n => IsEgress(n, family, index)).Id));
        return index;
    }

    public async Task Install(ulong luid, uint requestedMtu, CancellationToken token)
    {
        if (requestedMtu is < 1280 or > 9000 || luid == 0 || originals.Any(o => o.Gateway.Luid == luid))
            throw new InvalidDataException();
        mtu = requestedMtu;
        Check(ConvertInterfaceLuidToGuid(ref luid, out adapter));
        if (adapter == Guid.Empty || before.Any(n => Guid.TryParse(n.Id, out var id) && id == adapter))
            throw new InvalidDataException("Expected a new adapter");
        await Assign(luid, Local4, 32, token);
        await Assign(luid, Local6, 128, token);
        Add(luid, Dns4, 32); Add(luid, Dns6, 128);
        if (!isolated)
        {
            Add(luid, "0.0.0.0", 1); Add(luid, "128.0.0.0", 1);
            Add(luid, "::", 1); Add(luid, "8000::", 1);
            foreach (var family in new[] { V4, V6 })
            {
                Check(SetDns(family, family == V4 ? Dns4 : Dns6));
                dnsFamilies.Add(family);
            }
            while (!DnsReady(NetworkInterface.GetAllNetworkInterfaces())) await Task.Delay(100, token);
        }
        Validate();
    }

    private async Task Assign(ulong luid, string local, byte prefix, CancellationToken token)
    {
        var ip = Ip.Parse(local);
        var link = new Link { Family = ip.Family, Luid = luid };
        Check(GetIpInterfaceEntry(ref link));
        if (link.Index == 0 || link.Index == Egress || link.Index == Egress6 || (Index != 0 && Index != link.Index))
            throw new InvalidDataException();
        Index = link.Index;
        link.SitePrefix = 0;
        link.Mtu = mtu;
        if (!isolated) { link.AutomaticMetric = 0; link.Metric = 1; }
        Check(SetIpInterfaceEntry(ref link));
        InitializeUnicastIpAddressEntry(out Address address);
        address.Local = ip; address.Luid = luid; address.Prefix = prefix;
        Check(CreateUnicastIpAddressEntry(ref address));
        assigned.Add(address);
        do
        {
            await Task.Delay(100, token);
            Check(GetUnicastIpAddressEntry(ref address));
            if (address.Dad == 2) throw new IOException("Duplicate address");
        } while (address.Dad != 4);
    }

    private void Add(ulong luid, string network, byte prefix)
    {
        if (isolated && !((network == Dns4 && prefix == 32) || (network == Dns6 && prefix == 128)))
            throw new InvalidOperationException();
        InitializeIpForwardEntry(out Route route);
        route.Luid = luid; route.Network = Ip.Parse(network); route.NextHop.Family = route.Network.Family;
        route.Prefix = prefix; route.Metric = 1; route.Protocol = 3;
        Check(CreateIpForwardEntry2(ref route));
        added.Add(route);
    }

    private uint SetDns(ushort family, string server)
    {
        if (isolated || adapter == Guid.Empty) throw new InvalidOperationException();
        // DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6 (for AF_INET6 only).
        var settings = new DnsSettings { Version = 1, Flags = family == V6 ? 3UL : 2UL, NameServer = server };
        return SetInterfaceDnsSettings(adapter, ref settings);
    }
    private bool DnsReady(NetworkInterface[] devices) => devices.Any(n => Guid.TryParse(n.Id, out var id) &&
        id == adapter && n.GetIPProperties().DnsAddresses.ToHashSet().SetEquals(new[] { IPAddress.Parse(Dns4), IPAddress.Parse(Dns6) }));

    public void Validate()
    {
        var devices = NetworkInterface.GetAllNetworkInterfaces();
        foreach (var (gateway, id) in originals)
        {
            var row = gateway;
            Check(GetIpForwardEntry2(ref row));
            CheckPreferred(gateway, Table(gateway.Network.Family));
            if (row.Index != gateway.Index || row.Luid != gateway.Luid || !row.NextHop.Equals(gateway.NextHop) ||
                !devices.Any(n => n.Id == id && IsEgress(n, gateway.Network.Family, gateway.Index)))
                throw new IOException("Egress changed");
        }
        foreach (var address in assigned)
        {
            var link = new Link { Family = address.Local.Family, Luid = address.Luid };
            Check(GetIpInterfaceEntry(ref link));
            if (link.Index != Index || link.Mtu != mtu) throw new IOException("Capture interface or MTU changed");
            var source = address;
            Check(GetUnicastIpAddressEntry(ref source));
            if (source.Dad != 4 || source.Prefix != address.Prefix) throw new IOException("Capture address unavailable");
        }
        foreach (var entry in added) { var copy = entry; Check(GetIpForwardEntry2(ref copy)); }
        if (assigned.Count != 2 || Best(Dns4) != Index || Best(Dns6) != Index || (!isolated &&
            (Best("1.1.1.1") != Index || Best("208.67.222.222") != Index || Best("2606:4700:4700::1111") != Index ||
             Best("fd00::123") != Index || !DnsReady(devices)))) throw new IOException("Capture route or DNS unavailable");
    }

    public void Dispose()
    {
        for (int i = dnsFamilies.Count - 1; i >= 0; i--) SetDns(dnsFamilies[i], "");
        dnsFamilies.Clear();
        for (int i = added.Count - 1; i >= 0; i--)
        {
            var entry = added[i];
            DeleteIpForwardEntry2(ref entry);
        }
        added.Clear();
        for (int i = assigned.Count - 1; i >= 0; i--)
        {
            var address = assigned[i];
            DeleteUnicastIpAddressEntry(ref address);
        }
        assigned.Clear();
    }
}
