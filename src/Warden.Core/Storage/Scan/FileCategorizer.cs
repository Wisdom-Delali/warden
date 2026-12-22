namespace Warden.Core.Storage.Scan;

/// <summary>
/// Decides what a file is, from its path and name alone: no file is opened.
/// Folder evidence outranks the extension, because "Cache\f_0001a3" with no extension is
/// still a cache and "setup.exe" under Program Files is not a leftover installer.
/// </summary>
public static class FileCategorizer
{
    private static readonly string[] CacheFolders =
    {
        "Cache", "cache2", "Code Cache", "GPUCache", "GrShaderCache", "ShaderCache", "DawnCache",
        "Service Worker", "CacheStorage", "INetCache", "WebCache", "Media Cache", "Application Cache",
        "ScriptCache", "D3DSCache", "NativeCache", "PackageCache", "BrowserMetrics", "blob_storage",
        "ms-playwright", "puppeteer", "Crashpad",
    };

    private static readonly string[] TempFolders =
    {
        "Temp", "tmp", "AppData\\Local\\Temp", "INetCookies", "Downloaded Installations",
    };

    private static readonly string[] BuildFolders =
    {
        "node_modules", "bower_components", ".gradle", ".nuget", "target", "__pycache__",
        ".venv", "venv", "env\\Lib\\site-packages", ".tox", ".pytest_cache", ".mypy_cache",
        "Debug", "Release", "x64", "cmake-build-debug", "cmake-build-release", ".next",
        ".nuxt", ".parcel-cache", ".turbo", ".angular", "DerivedData", "Pods",
    };

    private static readonly string[] DumpFolders =
    {
        "Minidump", "CrashDumps", "WER", "ReportQueue", "ReportArchive", "LiveKernelReports", "Crash Reports",
    };

    private static readonly HashSet<string> MediaExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v", ".mpg", ".mpeg", ".ts", ".m2ts",
        ".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a", ".wma", ".aiff",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".raw", ".cr2", ".nef", ".arw", ".dng", ".heic", ".psd", ".ai",
    };

    private static readonly HashSet<string> ArchiveExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".zst", ".tgz", ".cab", ".pkg", ".jar", ".war",
    };

    private static readonly HashSet<string> InstallerExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ".msi", ".msix", ".msixbundle", ".appx", ".appxbundle", ".iso", ".img", ".dmg", ".deb", ".rpm",
    };

    private static readonly HashSet<string> VirtualDiskExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ".vhd", ".vhdx", ".vmdk", ".vdi", ".qcow2", ".hdd", ".avhdx", ".ova", ".vmem", ".vswp",
    };

    private static readonly HashSet<string> DocumentExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".csv",
        ".txt", ".md", ".json", ".xml", ".sql", ".db", ".sqlite", ".bak", ".pst", ".ost",
    };

    private static readonly HashSet<string> TempExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp", ".temp", ".~tmp", ".partial", ".crdownload", ".part", ".download",
    };

    private static readonly HashSet<string> DumpExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ".dmp", ".mdmp", ".hdmp", ".crash",
    };

    /// <summary>Classifies a file. <paramref name="path"/> may use either separator.</summary>
    public static StorageCategory Categorize(string path)
    {
        var full = PathRules.Normalize(path);
        var name = PathRules.FileName(full);
        var ext = PathRules.Extension(name);

        // --- folder evidence first: it describes why the file exists.
        if (PathRules.ContainsSegments(full, "Windows\\SoftwareDistribution")
            || PathRules.ContainsSegments(full, "Windows.old")
            || PathRules.ContainsSegments(full, "$WINDOWS.~BT")
            || PathRules.ContainsSegments(full, "$WINDOWS.~WS"))
            return StorageCategory.WindowsUpdate;

        foreach (var f in DumpFolders)
            if (PathRules.ContainsSegments(full, f)) return StorageCategory.CrashDump;

        foreach (var f in CacheFolders)
            if (PathRules.ContainsSegments(full, f)) return StorageCategory.Cache;

        foreach (var f in TempFolders)
            if (PathRules.ContainsSegments(full, f)) return StorageCategory.Temporary;

        foreach (var f in BuildFolders)
            if (PathRules.ContainsSegments(full, f)) return StorageCategory.BuildOutput;

        // --- then the name and extension.
        if (DumpExt.Contains(ext) || name.Equals("memory.dmp", StringComparison.OrdinalIgnoreCase))
            return StorageCategory.CrashDump;
        if (TempExt.Contains(ext)) return StorageCategory.Temporary;
        if (ext.Equals(".log", StringComparison.OrdinalIgnoreCase) || ext.Equals(".etl", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".evtx", StringComparison.OrdinalIgnoreCase)) return StorageCategory.Log;
        if (VirtualDiskExt.Contains(ext)) return StorageCategory.VirtualDisk;

        // An .exe or .msi sitting in Downloads is a spent installer; elsewhere it is a program.
        if (InstallerExt.Contains(ext)) return StorageCategory.Installer;
        if (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) && PathRules.ContainsSegments(full, "Downloads"))
            return StorageCategory.Installer;

        if (MediaExt.Contains(ext)) return StorageCategory.Media;
        if (ArchiveExt.Contains(ext)) return StorageCategory.Archive;
        if (DocumentExt.Contains(ext)) return StorageCategory.Document;

        return StorageCategory.Unknown;
    }

    /// <summary>A short sentence explaining the category, for the "Why" column.</summary>
    public static string Explain(StorageCategory category, bool stale, int daysSinceAccess) => category switch
    {
        StorageCategory.Temporary => "Temporary file: whatever made it has moved on.",
        StorageCategory.Cache => "Application cache: the app rebuilds it when needed.",
        StorageCategory.CrashDump => "Crash dump from a program that stopped responding.",
        StorageCategory.Installer => "Installer: the program is already installed, or was never wanted.",
        StorageCategory.WindowsUpdate => "Superseded Windows update files.",
        StorageCategory.BuildOutput => "Build output or downloaded packages: rebuildable from source.",
        StorageCategory.Log => "Log file.",
        StorageCategory.VirtualDisk => "Virtual machine disk: holds an entire guest OS.",
        StorageCategory.Media => stale ? $"Large media file, not opened in {Months(daysSinceAccess)}." : "Large media file.",
        StorageCategory.Archive => stale ? $"Archive, not opened in {Months(daysSinceAccess)}." : "Archive.",
        StorageCategory.Document => stale ? $"Not opened in {Months(daysSinceAccess)}." : "Large document or data file.",
        _ => stale ? $"Large file, not opened in {Months(daysSinceAccess)}." : "Large file.",
    };

    private static string Months(int days)
    {
        var m = days / 30;
        return m switch
        {
            < 2 => $"{days} days",
            < 24 => $"{m} months",
            _ => $"{m / 12} years",
        };
    }

    public static string Label(StorageCategory c) => c switch
    {
        StorageCategory.Temporary => "Temp",
        StorageCategory.Cache => "Cache",
        StorageCategory.CrashDump => "Crash dump",
        StorageCategory.Installer => "Installer",
        StorageCategory.WindowsUpdate => "Windows update",
        StorageCategory.BuildOutput => "Build output",
        StorageCategory.Log => "Log",
        StorageCategory.VirtualDisk => "VM disk",
        StorageCategory.Media => "Media",
        StorageCategory.Archive => "Archive",
        StorageCategory.Document => "Document",
        _ => "Other",
    };
}
