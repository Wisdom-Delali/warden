namespace Warden.Core.Storage.Scan;

/// <summary>
/// Walks the configured roots and reports what is taking up space.
///
/// Three things make this harder than a recursive directory listing:
///   * Reparse points. A junction (and OneDrive, and every "Documents" shortcut in a user
///     profile) can point back up the tree. Following them double counts at best and loops
///     forever at worst, so directory reparse points are never entered.
///   * Access. An elevated process can read almost everything, but not quite: files held
///     exclusively, and paths whose ACLs deny even SYSTEM. Those are recorded and skipped.
///   * Volume. A packed drive has millions of files. Findings are capped and trimmed as we
///     go so memory stays flat no matter the drive.
///
/// Platform-neutral on purpose: it uses nothing but System.IO, so the traversal and the
/// category rules are tested on Linux CI alongside Windows.
/// </summary>
public sealed class DiskScanner
{
    /// <summary>
    /// Folders reported as a single row instead of their contents. Each is a cache or a
    /// rebuildable tree: thousands of small files whose only interesting property is the total.
    /// </summary>
    private static readonly HashSet<string> CollapsibleFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", "bower_components", "__pycache__", ".gradle", ".cargo", "target",
        ".next", ".nuxt", ".parcel-cache", ".turbo", ".angular", ".pytest_cache", ".mypy_cache",
        "Cache", "cache2", "Code Cache", "GPUCache", "GrShaderCache", "ShaderCache", "DawnCache",
        "INetCache", "WebCache", "Media Cache", "Application Cache", "ScriptCache", "D3DSCache",
        "Service Worker", "CacheStorage", "blob_storage", "Crashpad", "PackageCache",
        "ms-playwright", "DerivedData", "Pods", "site-packages",
    };

    /// <summary>Never entered, whatever the roots say: these are not storage the user can act on.</summary>
    private static readonly HashSet<string> NeverEnter = new(StringComparer.OrdinalIgnoreCase)
    {
        "$Recycle.Bin", "System Volume Information", "$WinREAgent", "WinSxS", "servicing",
        "Config.Msi", "$SysReset", "OneDriveTemp",
    };

    private const int MaxDepth = 48;

    private readonly IReadOnlyList<string> _selfOwned;

    /// <param name="selfOwnedPaths">Warden's own install and data directories, never offered for deletion.</param>
    public DiskScanner(IEnumerable<string>? selfOwnedPaths = null)
        => _selfOwned = selfOwnedPaths?.Where(p => !string.IsNullOrWhiteSpace(p)).ToList() ?? new List<string>();

    public StorageScanResult Scan(ScanOptions options, IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
    {
        var started = DateTimeOffset.Now;
        var state = new ScanState(options, progress, _selfOwned);

        var tree = new FolderNode { Path = "", Name = "All scanned folders" };

        foreach (var root in options.Roots)
        {
            ct.ThrowIfCancellationRequested();
            string full;
            try { full = Path.GetFullPath(root); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                state.Skipped.Add($"{root}: not a usable path");
                continue;
            }
            if (!Directory.Exists(full))
            {
                state.Skipped.Add($"{full}: not found");
                continue;
            }

            var node = Walk(new DirectoryInfo(full), state, depth: 0, collapsed: false, ct);
            if (node is not null)
            {
                tree.Children.Add(node);
                tree.Bytes += node.Bytes;
                tree.FileCount += node.FileCount;
            }
        }

        SetShares(tree);

        var findings = state.TakeFindings();
        var duplicates = options.FindDuplicates
            ? new DuplicateFinder().Find(state.DuplicateCandidates, progress, ct)
            : Array.Empty<DuplicateGroup>();

        return new StorageScanResult
        {
            Findings = findings,
            Duplicates = duplicates,
            Tree = tree,
            FilesScanned = state.FilesSeen,
            BytesScanned = state.BytesSeen,
            Skipped = state.Skipped,
            Truncated = state.Truncated,
            CompletedAt = DateTimeOffset.Now,
            Duration = DateTimeOffset.Now - started,
        };
    }

    /// <summary>
    /// Returns the node for this directory, or null when it could not be read.
    /// <paramref name="collapsed"/> means an ancestor is already reported as one row, so
    /// files below it are counted but not listed individually.
    /// </summary>
    private FolderNode? Walk(DirectoryInfo dir, ScanState state, int depth, bool collapsed, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (depth > MaxDepth)
        {
            state.Skipped.Add($"{dir.FullName}: nested deeper than {MaxDepth} folders");
            return null;
        }

        var node = new FolderNode { Path = dir.FullName, Name = dir.Name.Length > 0 ? dir.Name : dir.FullName };

        FileSystemInfo[] entries;
        try
        {
            entries = dir.GetFileSystemInfos();
        }
        catch (UnauthorizedAccessException)
        {
            state.Skipped.Add($"{dir.FullName}: access denied");
            return null;
        }
        catch (Exception ex) when (ex is IOException or System.Security.SecurityException)
        {
            state.Skipped.Add($"{dir.FullName}: {ex.Message}");
            return null;
        }

        state.ReportDirectory(dir.FullName);

        foreach (var entry in entries)
        {
            ct.ThrowIfCancellationRequested();

            if (entry is DirectoryInfo sub)
            {
                if (NeverEnter.Contains(sub.Name)) continue;
                if (state.IsExcluded(sub.FullName)) continue;

                // Junctions and symlinks: counting through them double counts the target
                // and can cycle. The target is scanned on its own if it is under a root.
                if (sub.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;

                var collapseHere = !collapsed && CollapsibleFolders.Contains(sub.Name);
                var child = Walk(sub, state, depth + 1, collapsed || collapseHere, ct);
                if (child is null) continue;

                node.Bytes += child.Bytes;
                node.FileCount += child.FileCount;
                node.Children.Add(child);

                if (collapseHere) state.AddFolderFinding(child);
            }
            else if (entry is FileInfo file)
            {
                long length;
                DateTimeOffset modified, accessed;
                try
                {
                    if (file.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                    length = file.Length;
                    modified = file.LastWriteTimeUtc;
                    accessed = file.LastAccessTimeUtc;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                node.Bytes += length;
                node.OwnBytes += length;
                node.FileCount++;
                state.CountFile(length);

                if (!collapsed && !state.IsExcluded(file.FullName))
                    state.ConsiderFile(file.FullName, file.Name, dir.FullName, length, modified, accessed);
            }
        }

        return node;
    }

    /// <summary>Fills in each node's share of its parent, so the treemap can size its blocks.</summary>
    private static void SetShares(FolderNode node)
    {
        node.Children.Sort((a, b) => b.Bytes.CompareTo(a.Bytes));
        foreach (var c in node.Children)
        {
            c.Share = node.Bytes > 0 ? (double)c.Bytes / node.Bytes : 0;
            SetShares(c);
        }
    }

    /// <summary>Mutable bookkeeping for one scan. Not thread-safe: one scan, one thread.</summary>
    private sealed class ScanState
    {
        private readonly ScanOptions _options;
        private readonly IProgress<ScanProgress>? _progress;
        private readonly IReadOnlyList<string> _selfOwned;
        private readonly List<string> _excluded;
        private readonly List<FileFinding> _findings = new();
        // Duplicate candidates are tracked separately: a 3 MB file is far below the
        // large-file floor but two copies of it still waste 3 MB.
        private readonly List<FileFinding> _dupCandidates = new();
        private DateTimeOffset _lastReport = DateTimeOffset.MinValue;

        /// <summary>Ceiling on tracked candidates: path plus metadata, so roughly 150 bytes each.</summary>
        private const int MaxDuplicateCandidates = 400_000;

        public ScanState(ScanOptions options, IProgress<ScanProgress>? progress, IReadOnlyList<string> selfOwned)
        {
            _options = options;
            _progress = progress;
            _selfOwned = selfOwned;
            _excluded = options.Excluded.Select(PathRules.Normalize).ToList();
        }

        public List<string> Skipped { get; } = new();
        public int FilesSeen { get; private set; }
        public long BytesSeen { get; private set; }
        public bool Truncated { get; private set; }

        public bool IsExcluded(string path)
        {
            var n = PathRules.Normalize(path);
            foreach (var e in _excluded)
                if (PathRules.IsUnder(n, e)) return true;
            return false;
        }

        public void CountFile(long bytes)
        {
            FilesSeen++;
            BytesSeen += bytes;
        }

        public void ReportDirectory(string path)
        {
            if (_progress is null) return;
            var now = DateTimeOffset.UtcNow;
            if (now - _lastReport < TimeSpan.FromMilliseconds(120)) return;
            _lastReport = now;
            _progress.Report(new ScanProgress(path, FilesSeen, BytesSeen, "Scanning"));
        }

        public void ConsiderFile(string path, string name, string directory, long bytes, DateTimeOffset modified, DateTimeOffset accessed)
        {
            var category = FileCategorizer.Categorize(path);
            var isJunk = DeleteSafety.RiskOf(category) == DeleteRisk.Safe;
            var floor = isJunk ? _options.MinimumJunkBytes : _options.MinimumFileBytes;
            var wantDuplicate = _options.FindDuplicates && bytes >= _options.MinimumDuplicateBytes
                                && _dupCandidates.Count < MaxDuplicateCandidates;
            if (bytes < floor && !wantDuplicate) return;

            // Last-access tracking is off by default on NTFS, in which case it mirrors the
            // write time. Taking the later of the two keeps a recently written file from
            // being called stale, at the cost of under-reporting staleness on such volumes.
            var effectiveAccess = accessed > modified ? accessed : modified;
            var stale = DateTimeOffset.UtcNow - effectiveAccess > _options.StaleAfter;

            var finding = new FileFinding
            {
                Path = path,
                Name = name,
                Directory = directory,
                Bytes = bytes,
                Modified = modified,
                Accessed = effectiveAccess,
                Category = category,
                Risk = RiskFor(path, category),
                BlockedReason = DeleteSafety.CheckDelete(path, _selfOwned),
                Reason = FileCategorizer.Explain(category, stale, (int)(DateTimeOffset.UtcNow - effectiveAccess).TotalDays),
                IsStale = stale,
            };

            if (wantDuplicate) _dupCandidates.Add(finding);
            if (bytes >= floor) Add(finding);
        }

        public IReadOnlyList<FileFinding> DuplicateCandidates => _dupCandidates;

        public void AddFolderFinding(FolderNode folder)
        {
            if (folder.Bytes < _options.MinimumJunkBytes) return;

            var category = FileCategorizer.Categorize(folder.Path + "\\x");
            DateTimeOffset modified;
            try { modified = Directory.GetLastWriteTimeUtc(folder.Path); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { modified = DateTimeOffset.UtcNow; }

            var stale = DateTimeOffset.UtcNow - modified > _options.StaleAfter;

            Add(new FileFinding
            {
                Path = folder.Path,
                Name = folder.Name,
                Directory = Path.GetDirectoryName(folder.Path) ?? folder.Path,
                Bytes = folder.Bytes,
                Modified = modified,
                Accessed = modified,
                Category = category,
                Risk = RiskFor(folder.Path, category),
                BlockedReason = DeleteSafety.CheckDelete(folder.Path, _selfOwned),
                Reason = $"{FileCategorizer.Explain(category, stale, (int)(DateTimeOffset.UtcNow - modified).TotalDays)} {folder.FileCount:N0} files in this folder.",
                IsStale = stale,
                IsDirectory = true,
                FileCount = folder.FileCount,
            });
        }

        private DeleteRisk RiskFor(string path, StorageCategory category)
            => DeleteSafety.CheckDelete(path, _selfOwned) is not null ? DeleteRisk.Protected : DeleteSafety.RiskOf(category);

        private void Add(FileFinding f)
        {
            _findings.Add(f);
            // Trim at twice the cap so a drive with a million large files costs bounded memory.
            if (_findings.Count < _options.MaxFindings * 2) return;
            _findings.Sort((a, b) => b.Bytes.CompareTo(a.Bytes));
            _findings.RemoveRange(_options.MaxFindings, _findings.Count - _options.MaxFindings);
            Truncated = true;
        }

        public IReadOnlyList<FileFinding> TakeFindings()
        {
            _findings.Sort((a, b) => b.Bytes.CompareTo(a.Bytes));
            if (_findings.Count > _options.MaxFindings)
            {
                _findings.RemoveRange(_options.MaxFindings, _findings.Count - _options.MaxFindings);
                Truncated = true;
            }
            return _findings;
        }
    }
}
