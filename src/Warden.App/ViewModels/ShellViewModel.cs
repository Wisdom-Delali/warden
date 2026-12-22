using System.Collections.ObjectModel;
using System.ComponentModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Warden.App.ViewModels;

/// <summary>
/// The window's frame: which module is on screen, and the one-line summaries the Home page
/// shows for each. Modules do not know about each other or about the navigation; the shell
/// owns both, so adding one is a nav entry and a page rather than a change to existing code.
/// </summary>
public sealed partial class ShellViewModel : ObservableObject
{
    public ShellViewModel(MainViewModel security, StorageViewModel storage)
    {
        Security = security;
        Storage = storage;

        Pages = new ObservableCollection<NavItem>
        {
            new(Page.Home,            "Home",            "Everything at a glance",            group: null),
            new(Page.SecurityHome,    "Overview",        "Risk summary and live threats",     group: "Security"),
            new(Page.Connections,     "Connections",     "Every socket and flow"),
            new(Page.Apps,            "Apps",            "Programs on the network"),
            new(Page.Services,        "Services",        "Windows services and collectors"),
            new(Page.Rules,           "Firewall rules",  "Rules Warden has created"),
            new(Page.Export,          "Review export",   "Package unknowns for analysis"),
            new(Page.StorageHome,     "Overview",        "Drives and reclaimable space",      group: "Storage"),
            new(Page.LargeFiles,      "Large files",     "Biggest files and junk"),
            new(Page.Duplicates,      "Duplicates",      "Identical copies"),
            new(Page.FolderSizes,     "Folder sizes",    "Where the space went"),
        };

        foreach (var p in Pages) p.Activate = Navigate;
        Pages[0].IsSelected = true;

        // The status bar always reflects the module on screen.
        Security.PropertyChanged += OnModuleChanged;
        Storage.PropertyChanged += OnModuleChanged;

        // The Security module sends the user to its own rules page after prefilling a rule.
        Security.NavigateToRules = () => Navigate(Pages.First(p => p.Page == Page.Rules));
    }

    public MainViewModel Security { get; }
    public StorageViewModel Storage { get; }
    public ObservableCollection<NavItem> Pages { get; }

    /// <summary>Index into <see cref="Pages"/>, which is also the index of the hosting TabControl.</summary>
    [ObservableProperty] private int _selectedIndex;

    [ObservableProperty] private string _versionText = "";
    [ObservableProperty] private string _updateText = "";
    [ObservableProperty] private string? _installWarning;
    [ObservableProperty] private bool _navCollapsed;

    public string StatusText => CurrentPage switch
    {
        Page.StorageHome or Page.LargeFiles or Page.Duplicates or Page.FolderSizes => Storage.StatusText,
        Page.Home => Storage.IsScanning ? Storage.StatusText : Security.StatusText,
        _ => Security.StatusText,
    };

    public Page CurrentPage => Current?.Page ?? Page.Home;
    public string CurrentTitle => Current is null ? "Warden" : Current.Group is null ? Current.Title : $"{Current.Group} · {Current.Title}";
    public string CurrentDescription => Current?.Description ?? "";

    private NavItem? Current => SelectedIndex >= 0 && SelectedIndex < Pages.Count ? Pages[SelectedIndex] : null;

    partial void OnSelectedIndexChanged(int value)
    {
        for (int i = 0; i < Pages.Count; i++) Pages[i].IsSelected = i == value;
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(CurrentPage));
        OnPropertyChanged(nameof(CurrentTitle));
        OnPropertyChanged(nameof(CurrentDescription));
    }

    private void OnModuleChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(MainViewModel.StatusText) or nameof(StorageViewModel.IsScanning))
            OnPropertyChanged(nameof(StatusText));
    }

    [RelayCommand]
    private void Navigate(NavItem? item)
    {
        if (item is null) return;
        SelectedIndex = Pages.IndexOf(item);
    }

    [RelayCommand]
    private void GoTo(string? page)
    {
        if (page is null || !Enum.TryParse<Page>(page, out var target)) return;
        var item = Pages.FirstOrDefault(p => p.Page == target);
        if (item is not null) Navigate(item);
    }

    [RelayCommand]
    private void ToggleNav() => NavCollapsed = !NavCollapsed;
}

/// <summary>
/// Every page the shell can show. The order matches <see cref="ShellViewModel.Pages"/> and the
/// TabControl in MainWindow, so a page added here is added in both.
/// </summary>
public enum Page
{
    Home,
    SecurityHome,
    Connections,
    Apps,
    Services,
    Rules,
    Export,
    StorageHome,
    LargeFiles,
    Duplicates,
    FolderSizes,
}

/// <summary>One entry in the sidebar. <see cref="Group"/> prints a heading above it.</summary>
public sealed partial class NavItem : ObservableObject
{
    public NavItem(Page page, string title, string description, string? group = null)
    {
        Page = page;
        Title = title;
        Description = description;
        Group = group;
    }

    public Page Page { get; }
    public string Title { get; }
    public string Description { get; }

    /// <summary>Section heading shown above this item, or null to continue the current section.</summary>
    public string? Group { get; }

    public bool HasGroup => Group is not null;

    [ObservableProperty] private bool _isSelected;

    /// <summary>Badge text, such as a risk count. Empty hides the badge.</summary>
    [ObservableProperty] private string _badge = "";

    [ObservableProperty] private bool _badgeIsAlert;

    public bool HasBadge => Badge.Length > 0;
    partial void OnBadgeChanged(string value) => OnPropertyChanged(nameof(HasBadge));

    /// <summary>Set by the shell so the sidebar template can invoke navigation without a parent binding.</summary>
    public Action<NavItem>? Activate { get; set; }
}
