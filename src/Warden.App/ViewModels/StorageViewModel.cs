using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Warden.App.Services;
using Warden.Core.Storage;
using Warden.Core.Storage.Scan;

namespace Warden.App.ViewModels;

/// <summary>
/// The Storage module: what is taking up the disk, and what can safely go.
///
/// The scan runs on a worker thread and reports progress through <see cref="IProgress{T}"/>,
/// which marshals back to the UI thread for us. Results are applied in one batch rather than
/// row by row: a scan can produce thousands of findings and adding them individually to a
/// bound collection would freeze the window.
/// </summary>
public sealed partial class StorageViewModel : ObservableObject
{
    private readonly IFileActions _actions;
    private readonly IDialogs _dialogs;
    private readonly StorageSettings _settings;
    private readonly string _settingsPath;
    private readonly DiskScanner _scanner;
    private readonly Dispatcher _dispatcher;

    private CancellationTokenSource? _cts;

    public StorageViewModel(IFileActions actions, IDialogs dialogs, StorageSettings settings, string settingsPath,
        IEnumerable<string> selfOwnedPaths)
    {
        _actions = actions;
        _dialogs = dialogs;
        _settings = settings;
        _settingsPath = settingsPath;
        _scanner = new DiskScanner(selfOwnedPaths);
        _dispatcher = Dispatcher.CurrentDispatcher;

        foreach (var r in settings.Roots) Roots.Add(r);
        MinimumSizeMb = (int)(settings.MinimumFileBytes / (1024 * 1024));
        StaleAfterDays = settings.StaleAfterDays;
        FindDuplicates = settings.FindDuplicates;

        FindingsView = (ListCollectionView)CollectionViewSource.GetDefaultView(Findings);
        FindingsView.Filter = FilterFinding;
        FindingsView.SortDescriptions.Add(new SortDescription(nameof(FindingRow.Bytes), ListSortDirection.Descending));

        LoadDrives();
    }

    // ------------------------------------------------------------------ state

    public ObservableCollection<string> Roots { get; } = new();
    public ObservableCollection<FindingRow> Findings { get; } = new();
    public ListCollectionView FindingsView { get; }
    public ObservableCollection<DuplicateRow> Duplicates { get; } = new();
    public ObservableCollection<FolderRow> Tree { get; } = new();
    public ObservableCollection<DriveRow> Drives { get; } = new();
    public ObservableCollection<CategoryRow> ByCategory { get; } = new();
    public ObservableCollection<string> Skipped { get; } = new();

    [ObservableProperty] private bool _isScanning;
    [ObservableProperty] private string _progressText = "";
    [ObservableProperty] private string _statusText = "No scan yet. Choose what to look at, then Scan.";
    [ObservableProperty] private bool _hasResults;
    [ObservableProperty] private bool _truncated;

    [ObservableProperty] private long _reclaimableBytes;
    [ObservableProperty] private long _foundBytes;
    [ObservableProperty] private int _foundCount;
    [ObservableProperty] private long _duplicateBytes;
    [ObservableProperty] private int _staleCount;
    [ObservableProperty] private long _staleBytes;
    [ObservableProperty] private DateTimeOffset? _lastScan;
    [ObservableProperty] private FindingRow? _selectedFinding;

    public string ReclaimableText => Fmt.Bytes(ReclaimableBytes);
    public string FoundText => Fmt.Bytes(FoundBytes);
    public string DuplicateText => Fmt.Bytes(DuplicateBytes);
    public string StaleText => Fmt.Bytes(StaleBytes);
    public string LastScanText => LastScan is null ? "never" : LastScan.Value.ToLocalTime().ToString("HH:mm, d MMM");

    partial void OnReclaimableBytesChanged(long value) => OnPropertyChanged(nameof(ReclaimableText));
    partial void OnFoundBytesChanged(long value) => OnPropertyChanged(nameof(FoundText));
    partial void OnDuplicateBytesChanged(long value) => OnPropertyChanged(nameof(DuplicateText));
    partial void OnStaleBytesChanged(long value) => OnPropertyChanged(nameof(StaleText));
    partial void OnLastScanChanged(DateTimeOffset? value) => OnPropertyChanged(nameof(LastScanText));

    // ------------------------------------------------------------------ options

    [ObservableProperty] private int _minimumSizeMb = 100;
    [ObservableProperty] private int _staleAfterDays = 180;
    [ObservableProperty] private bool _findDuplicates = true;

    partial void OnMinimumSizeMbChanged(int value) { _settings.MinimumFileBytes = Math.Max(1, value) * 1024L * 1024; SaveSettings(); }
    partial void OnStaleAfterDaysChanged(int value) { _settings.StaleAfterDays = Math.Max(1, value); SaveSettings(); }
    partial void OnFindDuplicatesChanged(bool value) { _settings.FindDuplicates = value; SaveSettings(); }

    // ------------------------------------------------------------------ filters

    public string[] CategoryFilters { get; } =
        new[] { "All", "Safe to delete only" }.Concat(Enum.GetValues<StorageCategory>().Select(FileCategorizer.Label)).ToArray();

    [ObservableProperty] private string _categoryFilter = "All";
    [ObservableProperty] private string _searchText = "";
    [ObservableProperty] private bool _staleOnly;
    [ObservableProperty] private bool _hideProtected = true;

    partial void OnCategoryFilterChanged(string value) => FindingsView.Refresh();
    partial void OnSearchTextChanged(string value) => FindingsView.Refresh();
    partial void OnStaleOnlyChanged(bool value) => FindingsView.Refresh();
    partial void OnHideProtectedChanged(bool value) => FindingsView.Refresh();

    private bool FilterFinding(object o)
    {
        if (o is not FindingRow r) return false;
        if (HideProtected && !r.CanDelete) return false;
        if (StaleOnly && !r.IsStale) return false;
        if (CategoryFilter == "Safe to delete only" && r.Risk != DeleteRisk.Safe) return false;
        if (CategoryFilter is not ("All" or "Safe to delete only") && r.CategoryText != CategoryFilter) return false;
        if (string.IsNullOrWhiteSpace(SearchText)) return true;
        var q = SearchText.Trim();
        return r.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
               || r.Path.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------------ scanning

    [RelayCommand(CanExecute = nameof(CanScan))]
    private async Task Scan()
    {
        if (Roots.Count == 0)
        {
            _dialogs.Info("Nothing to scan", "Add at least one folder or drive first.");
            return;
        }

        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;

        IsScanning = true;
        ScanCommand.NotifyCanExecuteChanged();
        HasResults = false;
        ProgressText = "Starting…";
        StatusText = "Scanning…";

        var options = _settings.ToOptions() with { Roots = Roots.ToList() };
        var progress = new Progress<ScanProgress>(p =>
            ProgressText = $"{p.Phase}: {Shorten(p.CurrentPath)} · {p.FilesSeen:N0} files · {Fmt.Bytes(p.BytesSeen)}");

        try
        {
            var result = await Task.Run(() => _scanner.Scan(options, progress, ct), ct);
            Apply(result);
            StatusText = $"Scanned {result.FilesScanned:N0} files ({Fmt.Bytes(result.BytesScanned)}) in {result.Duration.TotalSeconds:0.#}s."
                         + (result.Skipped.Count > 0 ? $" {result.Skipped.Count} folders skipped." : "");
        }
        catch (OperationCanceledException)
        {
            StatusText = "Scan cancelled.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _dialogs.Error("Scan failed", ex.Message);
            StatusText = "Scan failed.";
        }
        finally
        {
            IsScanning = false;
            ProgressText = "";
            ScanCommand.NotifyCanExecuteChanged();
        }
    }

    private bool CanScan() => !IsScanning;

    [RelayCommand]
    private void CancelScan() => _cts?.Cancel();

    private void Apply(StorageScanResult result)
    {
        Findings.Clear();
        foreach (var f in result.Findings) Findings.Add(new FindingRow(f));

        Duplicates.Clear();
        foreach (var d in result.Duplicates.Take(500)) Duplicates.Add(new DuplicateRow(d));

        Tree.Clear();
        if (result.Tree is not null)
            foreach (var child in result.Tree.Children)
                Tree.Add(new FolderRow(child, result.Tree.Bytes) { IsExpanded = result.Tree.Children.Count == 1 });

        Skipped.Clear();
        foreach (var s in result.Skipped.Take(200)) Skipped.Add(s);

        ByCategory.Clear();
        foreach (var g in result.Findings.GroupBy(f => f.Category).OrderByDescending(g => g.Sum(f => f.Bytes)))
            ByCategory.Add(new CategoryRow(FileCategorizer.Label(g.Key), g.Sum(f => f.Bytes), g.Count(),
                DeleteSafety.RiskOf(g.Key) == DeleteRisk.Safe));

        FoundCount = result.Findings.Count;
        FoundBytes = result.Findings.Where(f => f.CanDelete).Sum(f => f.Bytes);
        DuplicateBytes = result.Duplicates.Sum(d => d.Reclaimable);
        ReclaimableBytes = result.ReclaimableBytes;
        StaleCount = result.Findings.Count(f => f.IsStale && f.CanDelete);
        StaleBytes = result.Findings.Where(f => f.IsStale && f.CanDelete).Sum(f => f.Bytes);
        Truncated = result.Truncated;
        LastScan = result.CompletedAt;
        HasResults = true;

        LoadDrives();
        FindingsView.Refresh();
    }

    private static string Shorten(string path) => path.Length <= 70 ? path : "…" + path[^69..];

    // ------------------------------------------------------------------ roots

    [RelayCommand]
    private void AddFolder()
    {
        if (_dialogs.PickFolder("Choose a folder to scan") is not { } folder) return;
        if (Roots.Any(r => string.Equals(r, folder, StringComparison.OrdinalIgnoreCase))) return;
        Roots.Add(folder);
        PersistRoots();
    }

    [RelayCommand]
    private void AddDrive(object? drive)
    {
        var path = drive as string ?? (drive as DriveRow)?.Path;
        if (string.IsNullOrWhiteSpace(path)) return;
        if (Roots.Any(r => string.Equals(r, path, StringComparison.OrdinalIgnoreCase))) return;
        if (!_dialogs.Confirm("Scan a whole drive",
                $"Scan all of {path}?\n\nThis covers Windows and Program Files. Those are listed for information only: Warden will not delete anything inside them."))
            return;
        Roots.Add(path);
        PersistRoots();
    }

    [RelayCommand]
    private void RemoveRoot(object? root)
    {
        if (root is not string s) return;
        Roots.Remove(s);
        PersistRoots();
    }

    private void PersistRoots()
    {
        _settings.Roots = Roots.ToList();
        SaveSettings();
    }

    private void SaveSettings()
    {
        try { _settings.Save(_settingsPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            StatusText = $"Settings not saved: {ex.Message}";
        }
    }

    private void LoadDrives()
    {
        Drives.Clear();
        foreach (var d in SafeDrives())
            Drives.Add(d);
    }

    private static IEnumerable<DriveRow> SafeDrives()
    {
        DriveInfo[] all;
        try { all = DriveInfo.GetDrives(); }
        catch (IOException) { yield break; }

        foreach (var d in all)
        {
            bool ok;
            long total = 0, free = 0;
            try
            {
                ok = d.IsReady && d.DriveType == DriveType.Fixed;
                if (ok) { total = d.TotalSize; free = d.AvailableFreeSpace; }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { ok = false; }
            if (ok && total > 0) yield return new DriveRow(d.Name, d.VolumeLabel, total, free);
        }
    }

    // ------------------------------------------------------------------ actions

    [RelayCommand]
    private void OpenLocation(object? target)
    {
        if (PathOf(target) is not { } path) return;
        try { _actions.OpenLocation(path); }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            _dialogs.Error("Could not open the folder", ex.Message);
        }
    }

    [RelayCommand]
    private void OpenFile(object? target)
    {
        if (PathOf(target) is not { } path) return;
        if (Directory.Exists(path)) { OpenLocation(target); return; }
        try { _actions.OpenFile(path); }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            _dialogs.Error("Could not open the file", ex.Message);
        }
    }

    [RelayCommand]
    private void CopyPath(object? target)
    {
        if (PathOf(target) is not { } path) return;
        _dialogs.CopyText(path);
        StatusText = $"Copied: {path}";
    }

    /// <summary>Stops a folder appearing in future scans, without deleting anything.</summary>
    [RelayCommand]
    private void ExcludeFolder(object? target)
    {
        if (target is not FindingRow r) return;
        var folder = r.IsDirectory ? r.Path : r.Directory;
        if (!_dialogs.Confirm("Ignore this folder",
                $"Leave {folder} out of future scans?\n\nNothing is deleted. Remove it from the exclusion list in Storage settings to undo this."))
            return;
        _settings.Excluded.Add(folder);
        SaveSettings();
        StatusText = $"Future scans will skip {folder}.";
    }

    [RelayCommand]
    private void Recycle(object? target) => Delete(Targets(target), permanent: false);

    [RelayCommand]
    private void DeletePermanently(object? target) => Delete(Targets(target), permanent: true);

    [RelayCommand]
    private void RecycleChecked() => Delete(CheckedRows(), permanent: false);

    [RelayCommand]
    private void DeleteCheckedPermanently() => Delete(CheckedRows(), permanent: true);

    [RelayCommand]
    private void CheckAllSafe()
    {
        foreach (var r in FindingsView.Cast<FindingRow>())
            r.IsChecked = r.CanDelete && r.Risk == DeleteRisk.Safe;
        StatusText = $"{CheckedRows().Count} safe items ticked.";
    }

    [RelayCommand]
    private void ClearChecks()
    {
        foreach (var r in Findings) r.IsChecked = false;
        foreach (var g in Duplicates) foreach (var c in g.Copies) c.IsChecked = false;
    }

    private List<FindingRow> CheckedRows()
        => Findings.Where(r => r.IsChecked)
            .Concat(Duplicates.SelectMany(g => g.Copies).Where(c => c.IsChecked))
            .DistinctBy(r => r.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static List<FindingRow> Targets(object? target) => target switch
    {
        FindingRow r => new List<FindingRow> { r },
        IEnumerable<object> many => many.OfType<FindingRow>().ToList(),
        _ => new List<FindingRow>(),
    };

    private static string? PathOf(object? target) => target switch
    {
        FindingRow r => r.Path,
        FolderRow f => f.Path,
        string s => s,
        _ => null,
    };

    private void Delete(IReadOnlyList<FindingRow> rows, bool permanent)
    {
        var deletable = rows.Where(r => r.CanDelete).ToList();
        if (deletable.Count == 0)
        {
            var blocked = rows.FirstOrDefault(r => !r.CanDelete);
            if (blocked is not null) _dialogs.Error("Warden will not delete this", blocked.Finding.BlockedReason!);
            else _dialogs.Info("Nothing selected", "Tick the files you want to remove first.");
            return;
        }

        var total = deletable.Sum(r => r.Bytes);
        var folders = deletable.Count(r => r.IsDirectory);
        var warnings = deletable.Select(r => DeleteSafety.WarnDelete(r.Finding)).Where(w => w is not null).Distinct().ToList();

        var what = deletable.Count == 1
            ? $"{deletable[0].Name}\n{deletable[0].Path}"
            : $"{deletable.Count} items" + (folders > 0 ? $", including {folders} folder(s) and everything inside" : "");

        var body = $"{what}\n\nFrees {Fmt.Bytes(total)}."
                   + (warnings.Count > 0 ? "\n\n" + string.Join("\n", warnings) : "");

        bool confirmed = permanent
            ? _dialogs.ConfirmTyped("Delete permanently", body +
                "\n\nThis cannot be undone. The files do not go to the Recycle Bin.", "DELETE")
            : _dialogs.Confirm("Move to Recycle Bin", body + "\n\nYou can restore these from the Recycle Bin.");

        if (!confirmed) return;

        var paths = deletable.Select(r => r.Path).ToList();
        IReadOnlyList<FileActionResult> results;
        try
        {
            results = permanent ? _actions.DeletePermanently(paths) : _actions.Recycle(paths);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            _dialogs.Error("Delete failed", ex.Message);
            return;
        }

        var byPath = results.ToDictionary(r => r.Path, StringComparer.OrdinalIgnoreCase);
        long freed = 0;
        foreach (var row in deletable)
        {
            if (!byPath.TryGetValue(row.Path, out var res) || !res.Succeeded) continue;
            freed += row.Bytes;
            Findings.Remove(row);
            foreach (var g in Duplicates.ToList())
            {
                g.Copies.Remove(row);
                if (g.Copies.Count < 2) Duplicates.Remove(g);
            }
        }

        var failures = results.Where(r => !r.Succeeded).ToList();
        ReclaimableBytes = Math.Max(0, ReclaimableBytes - freed);
        FoundBytes = Math.Max(0, FoundBytes - freed);
        FoundCount = Findings.Count;
        DuplicateBytes = Duplicates.Sum(d => d.Reclaimable);
        LoadDrives();

        StatusText = $"Freed {Fmt.Bytes(freed)} ({results.Count(r => r.Succeeded)} of {results.Count}).";
        if (failures.Count > 0)
            _dialogs.Error("Some items were not deleted",
                string.Join("\n\n", failures.Take(8).Select(f => $"{f.Path}\n{f.Error}"))
                + (failures.Count > 8 ? $"\n\n…and {failures.Count - 8} more." : ""));
    }
}

public sealed record DriveRow(string Path, string Label, long TotalBytes, long FreeBytes)
{
    public long UsedBytes => TotalBytes - FreeBytes;
    public string FreeText => Fmt.Bytes(FreeBytes);
    public string TotalText => Fmt.Bytes(TotalBytes);
    public double UsedShare => TotalBytes > 0 ? (double)UsedBytes / TotalBytes : 0;
    public int UsedPercent => (int)Math.Round(UsedShare * 100);
    public string Caption => string.IsNullOrWhiteSpace(Label) ? Path : $"{Path} ({Label})";
    public bool IsLow => TotalBytes > 0 && FreeBytes < TotalBytes * 0.10;
    public double BarWidth => Math.Max(2, Math.Round(UsedShare * 220));
}

public sealed record CategoryRow(string Name, long Bytes, int Count, bool IsSafe)
{
    public string SizeText => Fmt.Bytes(Bytes);
    public string CountText => $"{Count:N0} items";
}
