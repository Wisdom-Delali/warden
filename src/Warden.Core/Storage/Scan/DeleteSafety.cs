namespace Warden.Core.Storage.Scan;

/// <summary>
/// Guard rails for one-click file deletion, the storage counterpart of
/// <see cref="Warden.Core.Firewall.FirewallSafety"/>.
///
/// Warden runs elevated, so a careless delete here can remove things the user could not
/// remove themselves and leave Windows unbootable. The rule is that the OS owns its own
/// files: anything under Windows or Program Files is reported but never deletable from
/// Warden, and paging/hibernation files are refused outright because the kernel holds
/// them open and the space does not come back.
///
/// Pure string logic, so it is unit-testable off Windows.
/// </summary>
public static class DeleteSafety
{
    /// <summary>Path segments that make a whole subtree off limits. Compared segment-wise, not as substrings.</summary>
    private static readonly string[] ProtectedSubtrees =
    {
        @"Windows\System32",
        @"Windows\SysWOW64",
        @"Windows\WinSxS",
        @"Windows\servicing",
        @"Windows\Boot",
        @"Windows\Fonts",
        @"Windows\assembly",
        @"Windows\Microsoft.NET",
        @"Program Files",
        @"Program Files (x86)",
        @"ProgramData\Microsoft\Windows Defender",
        @"System Volume Information",
        @"$Recycle.Bin",
        @"Recovery",
        @"$WinREAgent",
        @"EFI",
        @"Boot",
        @"PerfLogs",
    };

    /// <summary>
    /// Subtrees under an otherwise protected root that ARE safe to clear. Checked first,
    /// so Windows\Temp stays deletable while the rest of Windows does not.
    /// </summary>
    private static readonly string[] AllowedExceptions =
    {
        @"Windows\Temp",
        @"Windows\Prefetch",
        @"Windows\SoftwareDistribution\Download",
        @"Windows\Logs",
        @"Windows\Minidump",
        @"Windows\LiveKernelReports",
    };

    /// <summary>Files the kernel owns. Deleting them fails, or frees nothing, or breaks resume-from-sleep.</summary>
    private static readonly HashSet<string> ProtectedFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "pagefile.sys", "hiberfil.sys", "swapfile.sys", "DumpStack.log",
        "DumpStack.log.tmp", "bootmgr", "BOOTNXT", "ntldr", "NTUSER.DAT",
    };

    /// <summary>Extensions whose files are part of a live registry hive or system state.</summary>
    private static readonly HashSet<string> ProtectedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".sys",
    };

    /// <summary>
    /// Returns why this path must not be deleted, or null when deletion is allowed.
    /// <paramref name="extraProtected"/> carries runtime paths the caller owns, such as
    /// Warden's own install and data directories.
    /// </summary>
    public static string? CheckDelete(string path, IEnumerable<string>? extraProtected = null)
    {
        if (string.IsNullOrWhiteSpace(path))
            return "Empty path.";

        var full = PathRules.Normalize(path);

        if (PathRules.IsDriveRoot(full))
            return "That is a drive root, not a file.";

        var name = PathRules.FileName(full);
        if (ProtectedFileNames.Contains(name))
            return $"{name} is managed by Windows itself. Deleting it is refused by the kernel, or frees nothing, or breaks sleep and crash reporting. Change it in System > About > Advanced system settings instead.";

        foreach (var allowed in AllowedExceptions)
            if (PathRules.ContainsSegments(full, allowed))
                return null;

        foreach (var blocked in ProtectedSubtrees)
            if (PathRules.ContainsSegments(full, blocked))
                return $"This file is inside {blocked}, which belongs to Windows or an installed program. Removing it can break the OS or that program. Uninstall the program instead.";

        // Everything directly under \Windows that the exceptions above did not clear.
        if (PathRules.ContainsSegments(full, "Windows") && !PathRules.ContainsSegments(full, @"Windows\Temp"))
            return "This file is inside the Windows folder. Warden does not delete OS files: use Settings > System > Storage > Cleanup recommendations.";

        if (ProtectedExtensions.Contains(PathRules.Extension(name)))
            return "Driver and system files (.sys) are not removed by Warden.";

        if (extraProtected is not null)
            foreach (var p in extraProtected)
                if (!string.IsNullOrWhiteSpace(p) && PathRules.IsUnder(full, PathRules.Normalize(p)))
                    return "This file belongs to Warden itself.";

        return null;
    }

    /// <summary>
    /// A non-fatal warning for the confirmation dialog, or null when there is nothing to add.
    /// </summary>
    public static string? WarnDelete(FileFinding f)
    {
        if (f.Category == StorageCategory.VirtualDisk)
            return "This is a virtual machine disk. Deleting it destroys everything inside that VM, and the VM will not start again.";
        if (f.Category == StorageCategory.Media && f.Bytes > 1L * 1024 * 1024 * 1024)
            return "Large media files are usually not recoverable from anywhere else. Check you have a copy.";
        if (f.Category == StorageCategory.BuildOutput)
            return "Rebuildable from source, but the next build will be a full one.";
        if (f.Category == StorageCategory.Unknown && !f.IsStale)
            return "Warden does not recognise this file and it was used recently, so something may still need it.";
        return null;
    }

    /// <summary>
    /// How freely a category may be deleted, before path protection is applied.
    /// </summary>
    public static DeleteRisk RiskOf(StorageCategory category) => category switch
    {
        StorageCategory.Temporary or StorageCategory.Cache or StorageCategory.CrashDump
            or StorageCategory.Log or StorageCategory.WindowsUpdate => DeleteRisk.Safe,
        StorageCategory.Installer or StorageCategory.BuildOutput => DeleteRisk.Review,
        _ => DeleteRisk.Caution,
    };
}

/// <summary>
/// Windows-shaped path comparisons that do not depend on the host OS, so the same rules
/// can be unit-tested on Linux CI.
/// </summary>
public static class PathRules
{
    /// <summary>Collapses separators to backslash and strips a trailing one.</summary>
    public static string Normalize(string path)
    {
        var s = path.Replace('/', '\\').Trim();
        while (s.Length > 3 && s.EndsWith('\\')) s = s[..^1];
        return s;
    }

    public static string FileName(string normalized)
    {
        var i = normalized.LastIndexOf('\\');
        return i < 0 ? normalized : normalized[(i + 1)..];
    }

    public static string Extension(string name)
    {
        var i = name.LastIndexOf('.');
        return i <= 0 ? "" : name[i..];
    }

    /// <summary>True for "C:", "C:\" and "\\server\share".</summary>
    public static bool IsDriveRoot(string normalized)
    {
        if (normalized.Length <= 3 && normalized.Length >= 2 && normalized[1] == ':') return true;
        return false;
    }

    /// <summary>True when every segment of <paramref name="segments"/> appears consecutively in the path.</summary>
    public static bool ContainsSegments(string normalizedPath, string segments)
    {
        var want = segments.Replace('/', '\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var have = normalizedPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (want.Length == 0 || want.Length > have.Length) return false;

        for (int i = 0; i + want.Length <= have.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < want.Length; j++)
            {
                if (!string.Equals(have[i + j], want[j], StringComparison.OrdinalIgnoreCase)) { match = false; break; }
            }
            if (match) return true;
        }
        return false;
    }

    /// <summary>True when <paramref name="path"/> is <paramref name="ancestor"/> or sits beneath it.</summary>
    public static bool IsUnder(string path, string ancestor)
    {
        if (ancestor.Length == 0) return false;
        if (string.Equals(path, ancestor, StringComparison.OrdinalIgnoreCase)) return true;
        var prefix = ancestor.EndsWith('\\') ? ancestor : ancestor + '\\';
        return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }
}
