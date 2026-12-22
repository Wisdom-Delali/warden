namespace Warden.Core.Storage.Scan;

/// <summary>
/// What a file looks like to a human deciding whether to delete it. This is a hint about
/// intent, never a verdict: <see cref="DeleteSafety"/> decides what may actually be removed.
/// </summary>
public enum StorageCategory
{
    /// <summary>Nothing recognisable: judge it by size, age and location.</summary>
    Unknown = 0,
    /// <summary>%TEMP%, *.tmp, Windows temp. Regenerated on demand.</summary>
    Temporary,
    /// <summary>Browser and application caches. Safe to drop; apps refetch.</summary>
    Cache,
    /// <summary>Crash dumps, minidumps, memory.dmp, WER reports.</summary>
    CrashDump,
    /// <summary>Downloaded installers (.msi, .exe, .iso) that have served their purpose.</summary>
    Installer,
    /// <summary>Superseded Windows update payloads and the old-Windows backup.</summary>
    WindowsUpdate,
    /// <summary>node_modules, bin, obj, target, .gradle and friends. Rebuildable from source.</summary>
    BuildOutput,
    /// <summary>Log files.</summary>
    Log,
    /// <summary>Virtual machine disks and container images: huge, and usually still wanted.</summary>
    VirtualDisk,
    /// <summary>Media: video, audio, photos. Big and rarely reproducible.</summary>
    Media,
    /// <summary>Archives: zip, 7z, tar, rar.</summary>
    Archive,
    /// <summary>Documents and data files.</summary>
    Document,
}

/// <summary>How freely a finding may be deleted. Drives both the UI colour and the confirmation text.</summary>
public enum DeleteRisk
{
    /// <summary>Regenerated automatically. Deleting costs nothing but a slower next start.</summary>
    Safe = 0,
    /// <summary>Rebuildable or re-downloadable with effort.</summary>
    Review,
    /// <summary>Irreplaceable user data as far as Warden can tell.</summary>
    Caution,
    /// <summary>Warden refuses: OS-owned or in use. <see cref="FileFinding.BlockedReason"/> says why.</summary>
    Protected,
}

/// <summary>One file worth showing the user. Immutable: a rescan produces new findings.</summary>
public sealed record FileFinding
{
    public required string Path { get; init; }
    public required string Name { get; init; }
    public required string Directory { get; init; }
    public required long Bytes { get; init; }
    public required DateTimeOffset Modified { get; init; }

    /// <summary>
    /// Last read. Windows disables last-access updates by default (NtfsDisableLastAccessUpdate),
    /// in which case this tracks <see cref="Modified"/> and <see cref="IsStale"/> leans on that instead.
    /// </summary>
    public required DateTimeOffset Accessed { get; init; }

    public StorageCategory Category { get; init; } = StorageCategory.Unknown;
    public DeleteRisk Risk { get; init; } = DeleteRisk.Caution;

    /// <summary>Non-null when deletion is refused outright.</summary>
    public string? BlockedReason { get; init; }

    /// <summary>Short human reason this file is listed ("Browser cache", "Not opened in 14 months").</summary>
    public string Reason { get; init; } = "";

    public bool IsStale { get; init; }

    /// <summary>
    /// True when this row stands for a whole folder rather than one file. A node_modules tree
    /// is 40,000 files of 4 KB each: as rows it is noise, as one 900 MB entry it is a decision.
    /// </summary>
    public bool IsDirectory { get; init; }

    /// <summary>Files inside, when <see cref="IsDirectory"/>; otherwise 1.</summary>
    public int FileCount { get; init; } = 1;

    public string Extension => System.IO.Path.GetExtension(Name);
    public bool CanDelete => BlockedReason is null;
    public int DaysSinceAccess => (int)(DateTimeOffset.UtcNow - Accessed).TotalDays;
}

/// <summary>A folder in the size tree. Children are filled lazily by the UI as the user drills in.</summary>
public sealed class FolderNode
{
    public required string Path { get; init; }
    public required string Name { get; init; }

    /// <summary>Total bytes in this folder and everything beneath it.</summary>
    public long Bytes { get; set; }

    /// <summary>Files directly in this folder, excluding subfolders.</summary>
    public long OwnBytes { get; set; }

    public int FileCount { get; set; }
    public List<FolderNode> Children { get; } = new();

    /// <summary>Share of the parent's total, 0-1. Set once the tree is complete.</summary>
    public double Share { get; set; }
}

/// <summary>Files with identical content. <see cref="Reclaimable"/> keeps one copy.</summary>
public sealed record DuplicateGroup
{
    public required string Hash { get; init; }
    public required long BytesEach { get; init; }
    public required IReadOnlyList<FileFinding> Files { get; init; }

    public int Count => Files.Count;
    public long Reclaimable => BytesEach * (Count - 1);
}

public sealed record ScanOptions
{
    /// <summary>Folders to walk. Empty means nothing is scanned.</summary>
    public IReadOnlyList<string> Roots { get; init; } = Array.Empty<string>();

    /// <summary>Files smaller than this never appear in the large-file list.</summary>
    public long MinimumFileBytes { get; init; } = 100L * 1024 * 1024;

    /// <summary>Junk is worth reporting at a much lower size than ordinary files.</summary>
    public long MinimumJunkBytes { get; init; } = 10L * 1024 * 1024;

    /// <summary>Not read in this long counts as stale.</summary>
    public TimeSpan StaleAfter { get; init; } = TimeSpan.FromDays(180);

    /// <summary>Cap on rows kept, so a scan of a packed drive cannot exhaust memory.</summary>
    public int MaxFindings { get; init; } = 5000;

    /// <summary>Extra paths the user has excluded, in addition to the always-protected set.</summary>
    public IReadOnlyList<string> Excluded { get; init; } = Array.Empty<string>();

    public bool FindDuplicates { get; init; } = true;

    /// <summary>Files below this are not considered for duplicate detection: the hashing is not worth it.</summary>
    public long MinimumDuplicateBytes { get; init; } = 1L * 1024 * 1024;
}

public sealed record ScanProgress(string CurrentPath, int FilesSeen, long BytesSeen, string Phase);

public sealed record StorageScanResult
{
    public IReadOnlyList<FileFinding> Findings { get; init; } = Array.Empty<FileFinding>();
    public IReadOnlyList<DuplicateGroup> Duplicates { get; init; } = Array.Empty<DuplicateGroup>();
    public FolderNode? Tree { get; init; }

    public int FilesScanned { get; init; }
    public long BytesScanned { get; init; }
    public DateTimeOffset CompletedAt { get; init; } = DateTimeOffset.Now;
    public TimeSpan Duration { get; init; }

    /// <summary>Folders skipped because they could not be read, with the reason.</summary>
    public IReadOnlyList<string> Skipped { get; init; } = Array.Empty<string>();

    /// <summary>True when <see cref="ScanOptions.MaxFindings"/> cut the list short.</summary>
    public bool Truncated { get; init; }

    public long ReclaimableBytes => Findings.Where(f => f.CanDelete && f.Risk == DeleteRisk.Safe).Sum(f => f.Bytes)
                                    + Duplicates.Sum(d => d.Reclaimable);
}
