using System.Net;
using System.Net.Sockets;

namespace Warden.Core.Lists;

public static class IpClassifier
{
    private static readonly IPNetwork[] LocalV4 =
    {
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"),  // link-local
        IPNetwork.Parse("100.64.0.0/10"),   // CGNAT (also Tailscale)
        IPNetwork.Parse("224.0.0.0/4"),     // multicast
        IPNetwork.Parse("255.255.255.255/32"),
        IPNetwork.Parse("0.0.0.0/32"),
    };

    private static readonly IPNetwork[] LocalV6 =
    {
        IPNetwork.Parse("::1/128"),
        IPNetwork.Parse("::/128"),
        IPNetwork.Parse("fe80::/10"), // link-local
        IPNetwork.Parse("fc00::/7"),  // unique local
        IPNetwork.Parse("ff00::/8"),  // multicast
    };

    /// <summary>True when the address never leaves this machine or the local network.</summary>
    public static bool IsLocal(IPAddress? address)
    {
        if (address is null) return true;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var nets = address.AddressFamily == AddressFamily.InterNetwork ? LocalV4 : LocalV6;
        foreach (var n in nets)
        {
            if (n.Contains(address)) return true;
        }
        return false;
    }

    public static bool IsUnspecified(IPAddress address) =>
        address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
}
