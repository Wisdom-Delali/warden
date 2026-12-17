using Warden.Core.Threats;

namespace Warden.Core.Lists;

/// <summary>
/// Loads the built-in telemetry list plus user lists from a folder:
///   telemetry*.txt → extra telemetry/analytics destinations
///   blocklist*.txt → destinations you consider hostile (e.g. a downloaded threat feed)
///   allowlist*.txt → destinations you reviewed and accept (moves them out of "Unclassified")
/// </summary>
public static class ListLoader
{
    public static ThreatLists Load(string? userListDirectory)
    {
        var telemetry = HostList.FromEmbedded("telemetry", "telemetry.txt");
        var blocklist = new HostList("blocklist");
        var allowlist = new HostList("allowlist");

        if (userListDirectory is not null && Directory.Exists(userListDirectory))
        {
            LoadInto(telemetry, userListDirectory, "telemetry*.txt");
            LoadInto(blocklist, userListDirectory, "blocklist*.txt");
            LoadInto(allowlist, userListDirectory, "allowlist*.txt");
        }
        return new ThreatLists(telemetry, blocklist, allowlist);
    }

    private static void LoadInto(HostList list, string dir, string pattern)
    {
        foreach (var file in Directory.EnumerateFiles(dir, pattern))
        {
            var info = new FileInfo(file);
            if (info.Length > 64L * 1024 * 1024) continue; // guard against absurd inputs
            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
            using var reader = new StreamReader(file);
            list.Load(reader);
        }
    }
}
