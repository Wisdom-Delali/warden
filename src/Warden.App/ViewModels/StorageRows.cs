using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Warden.Core.Storage.Scan;

namespace Warden.App.ViewModels;

/// <summary>One file or folder in the Large files grid.</summary>
public sealed partial class FindingRow : ObservableObject
{
    public FindingRow(FileFinding finding) => Finding = finding;

    public FileFinding Finding { get; }

    /// <summary>Ticked for a bulk action. Protected rows cannot be ticked.</summary>
    [ObservableProperty] private bool _isChecked;

    partial void OnIsCheckedChanged(bool value)
    {
        if (value && !Finding.CanDelete) IsChecked = false;
    }

    public string Path => Finding.Path;
    public string Name => Finding.Name;
    public string Directory => Finding.Directory;
    public long Bytes => Finding.Bytes;
    public string SizeText => Fmt.Bytes(Finding.Bytes);
    public string CategoryText => FileCategorizer.Label(Finding.Category);
    public StorageCategory Category => Finding.Category;
    public DeleteRisk Risk => Finding.Risk;
    public string RiskText => Finding.Risk switch
    {
        DeleteRisk.Safe => "Safe",
        DeleteRisk.Review => "Review",
        DeleteRisk.Caution => "Caution",
        _ => "Protected",
    };
    public string Reason => Finding.BlockedReason ?? Finding.Reason;
    public string ModifiedText => Finding.Modified.ToLocalTime().ToString("yyyy-MM-dd");
    public string AccessedText => Finding.Accessed.ToLocalTime().ToString("yyyy-MM-dd");
    public bool IsStale => Finding.IsStale;
    public bool IsDirectory => Finding.IsDirectory;
    public bool CanDelete => Finding.CanDelete;
    public string KindText => Finding.IsDirectory ? $"Folder · {Finding.FileCount:N0} files" : Finding.Extension;
}

/// <summary>A set of identical files, with its copies as children.</summary>
public sealed partial class DuplicateRow : ObservableObject
{
    public DuplicateRow(DuplicateGroup group)
    {
        Group = group;
        foreach (var f in group.Files) Copies.Add(new FindingRow(f));
        // The first copy by path is the one kept by default, so a careless "delete ticked"
        // never removes every copy of something.
        for (int i = 1; i < Copies.Count; i++) Copies[i].IsChecked = Copies[i].CanDelete;
    }

    public DuplicateGroup Group { get; }
    public ObservableCollection<FindingRow> Copies { get; } = new();

    public string Name => Group.Files[0].Name;
    public int Count => Group.Count;
    public string EachText => Fmt.Bytes(Group.BytesEach);
    public string ReclaimableText => Fmt.Bytes(Group.Reclaimable);
    public long Reclaimable => Group.Reclaimable;
    public string Summary => $"{Group.Count} copies · {Fmt.Bytes(Group.BytesEach)} each · {Fmt.Bytes(Group.Reclaimable)} recoverable";
}

/// <summary>A folder in the drill-down size view.</summary>
public sealed partial class FolderRow : ObservableObject
{
    private readonly FolderNode _node;
    private bool _childrenLoaded;

    public FolderRow(FolderNode node, long parentBytes)
    {
        _node = node;
        ParentBytes = parentBytes;
        // One placeholder child so the TreeView draws an expander without us walking the
        // whole subtree up front.
        if (node.Children.Count > 0) Children.Add(Placeholder);
    }

    private static readonly FolderRow Placeholder = new(new FolderNode { Path = "", Name = "…" }, 0);

    public ObservableCollection<FolderRow> Children { get; } = new();
    public long ParentBytes { get; }

    public string Path => _node.Path;
    public string Name => _node.Name;
    public long Bytes => _node.Bytes;
    public string SizeText => Fmt.Bytes(_node.Bytes);
    public string FileCountText => $"{_node.FileCount:N0} files";
    public double Share => ParentBytes > 0 ? (double)_node.Bytes / ParentBytes : 1;

    /// <summary>Width of the inline bar, in device pixels, out of a 160 px track.</summary>
    public double BarWidth => Math.Max(1, Math.Round(Share * 160));

    [ObservableProperty] private bool _isExpanded;

    partial void OnIsExpandedChanged(bool value)
    {
        if (!value || _childrenLoaded) return;
        _childrenLoaded = true;
        Children.Clear();
        foreach (var c in _node.Children.Where(c => c.Bytes > 0).Take(200))
            Children.Add(new FolderRow(c, _node.Bytes));
    }
}
