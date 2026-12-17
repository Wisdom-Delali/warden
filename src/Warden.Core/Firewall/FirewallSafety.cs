using System.Net;
using Warden.Core.Lists;

namespace Warden.Core.Firewall;

/// <summary>
/// Guard rails for one-click blocking. Blocking these hosts the whole OS (DNS, DHCP, updates,
/// sign-in), which is the classic way people "secure" a PC into being unusable.
/// </summary>
public static class FirewallSafety
{
    private static readonly HashSet<string> SharedHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe",
    };

    private static readonly HashSet<string> Critical = new(StringComparer.OrdinalIgnoreCase)
    {
        "lsass.exe", "services.exe", "wininit.exe", "winlogon.exe", "csrss.exe", "smss.exe",
        "System", "dwm.exe", "spoolsv.exe", "ntoskrnl.exe",
    };

    /// <summary>Returns a reason when blocking this program outright is a bad idea; null when it's fine.</summary>
    public static string? CheckProgramBlock(string processName, string? path)
    {
        if (SharedHosts.Contains(processName))
            return "svchost.exe hosts dozens of Windows services (DNS, DHCP, Windows Update, ...). Blocking it would cut off networking for most of Windows. Block the specific service instead.";
        if (Critical.Contains(processName))
            return $"{processName} is a core Windows component. Blocking it can break sign-in, networking or boot.";
        if (path is null)
            return "The program path could not be resolved, so a program rule cannot be created.";
        return null;
    }

    public static string? CheckAddressBlock(IPAddress? address)
    {
        if (address is null) return "No remote address to block.";
        if (IPAddress.IsLoopback(address)) return "Blocking loopback traffic breaks local inter-process communication.";
        return null;
    }

    /// <summary>A non-fatal warning to show in the confirmation dialog.</summary>
    public static string? WarnAddressBlock(IPAddress address, string? host)
    {
        if (IpClassifier.IsLocal(address))
            return "This is a local-network address (router, NAS, printer...). Blocking it may break DNS or LAN access.";
        if (host is not null)
            return $"Only this IP is blocked. Large services ({host}) use many rotating IPs, so blocking one rarely blocks the service. Block the program for a reliable result.";
        return null;
    }
}
