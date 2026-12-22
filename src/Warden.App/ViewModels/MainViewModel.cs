using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Warden.App.Services;
using Warden.Core.Engine;
using Warden.Core.Firewall;
using Warden.Core.Lists;
using Warden.Core.Models;
using Warden.Core.Storage;
using Warden.Core.Threats;

namespace Warden.App.ViewModels;

/// <summary>
/// The Security module: who on this PC is talking to the network, and whether they should be.
/// Hosted by <see cref="ShellViewModel"/>, which owns navigation and the window chrome.
/// </summary>
public sealed partial class MainViewModel : ObservableObject
{
    private readonly MonitorService _monitor;
    private readonly IFirewallManager _firewall;
    private readonly IDialogs _dialogs;
    private readonly ThreatLists _lists;
    private readonly string _listsDir;
    private readonly Dispatcher _dispatcher;

    private readonly Dictionary<ConnectionKey, ConnectionRow> _connIndex = new();
    private readonly Dictionary<string, AppRow> _appIndex = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ServiceRow> _svcIndex = new(StringComparer.OrdinalIgnoreCase);

    private MonitorSnapshot? _pending;
    private int _uiScheduled;

    public MainViewModel(MonitorService monitor, IFirewallManager firewall, IDialogs dialogs, ThreatLists lists,
        string listsDir, RulesViewModel rules, ExportViewModel export)
    {
        _monitor = monitor;
        _firewall = firewall;
        _dialogs = dialogs;
        _lists = lists;
        _listsDir = listsDir;
        _dispatcher = Dispatcher.CurrentDispatcher;
        Rules = rules;
        Export = export;

        ConnectionsView = (ListCollectionView)CollectionViewSource.GetDefaultView(Connections);
        ConnectionsView.Filter = FilterConnection;
        ConnectionsView.IsLiveFiltering = true;
        ConnectionsView.LiveFilteringProperties.Add(nameof(ConnectionRow.Classification));
        ConnectionsView.SortDescriptions.Add(new SortDescription(nameof(ConnectionRow.Score), ListSortDirection.Descending));

        ServicesView = (ListCollectionView)CollectionViewSource.GetDefaultView(Services);
        ServicesView.Filter = o => o is ServiceRow r
            && (!CollectorsOnly || r.IsDataCollector)
            && (!RunningOnly || r.Running);
        ServicesView.SortDescriptions.Add(new SortDescription(nameof(ServiceRow.Connections), ListSortDirection.Descending));
        ServicesView.SortDescriptions.Add(new SortDescription(nameof(ServiceRow.IsDataCollector), ListSortDirection.Descending));

        _monitor.SnapshotReady += OnSnapshot;
        _monitor.TickFailed += ex => _dispatcher.InvokeAsync(() => StatusText = $"Monitor error: {ex.Message}");
    }

    public RulesViewModel Rules { get; }
    public ExportViewModel Export { get; }

    /// <summary>Set by the shell: takes the user to the Firewall rules page.</summary>
    public Action? NavigateToRules { get; set; }

    public ObservableCollection<ConnectionRow> Connections { get; } = new();
    public ListCollectionView ConnectionsView { get; }
    public ObservableCollection<AppRow> Apps { get; } = new();
    public ObservableCollection<ServiceRow> Services { get; } = new();
    public ListCollectionView ServicesView { get; }

    [ObservableProperty] private bool _collectorsOnly;
    [ObservableProperty] private bool _runningOnly = true;
    partial void OnCollectorsOnlyChanged(bool value) => ServicesView.Refresh();
    partial void OnRunningOnlyChanged(bool value) => ServicesView.Refresh();

    // Dashboard
    public ObservableCollection<ConnectionRow> TopRisks { get; } = new();
    public ObservableCollection<AppRow> TopUploaders { get; } = new();
    public ObservableCollection<ServiceRow> ActiveCollectors { get; } = new();

    [ObservableProperty] private int _statActive;
    [ObservableProperty] private int _statApps;
    [ObservableProperty] private int _statHigh;
    [ObservableProperty] private int _statMedium;
    [ObservableProperty] private int _statUnclassified;
    [ObservableProperty] private int _statTelemetry;
    [ObservableProperty] private string _statSent = "—";
    [ObservableProperty] private string _statReceived = "—";
    [ObservableProperty] private string _statusText = "Starting…";
    [ObservableProperty] private bool _trafficOk;

    [ObservableProperty] private ConnectionRow? _selectedConnection;
    [ObservableProperty] private AppRow? _selectedApp;
    [ObservableProperty] private ServiceRow? _selectedService;

    // Connection filters
    [ObservableProperty] private string _searchText = "";
    [ObservableProperty] private string _classificationFilter = "All";
    [ObservableProperty] private bool _hideLocal = true;
    public string[] ClassificationFilters { get; } = new[] { "All" }.Concat(Enum.GetNames<Classification>()).ToArray();

    partial void OnSearchTextChanged(string value) => ConnectionsView.Refresh();
    partial void OnClassificationFilterChanged(string value) => ConnectionsView.Refresh();
    partial void OnHideLocalChanged(bool value) => ConnectionsView.Refresh();

    private bool FilterConnection(object o)
    {
        if (o is not ConnectionRow r) return false;
        if (HideLocal && r.IsLocalOrListening) return false;
        if (ClassificationFilter != "All" && r.Classification.ToString() != ClassificationFilter) return false;
        if (string.IsNullOrWhiteSpace(SearchText)) return true;
        var q = SearchText.Trim();
        return r.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase)
               || r.Remote.Contains(q, StringComparison.OrdinalIgnoreCase)
               || r.RemoteEndpoint.Contains(q, StringComparison.OrdinalIgnoreCase)
               || r.ServicesText.Contains(q, StringComparison.OrdinalIgnoreCase)
               || (r.ProcessPath?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    // ------------------------------------------------------------ snapshot plumbing

    /// <summary>Background thread. Coalesces snapshots so a busy UI never builds a backlog.</summary>
    private void OnSnapshot(MonitorSnapshot snapshot)
    {
        Export.OnSnapshotBackground(snapshot);
        Interlocked.Exchange(ref _pending, snapshot);
        if (Interlocked.Exchange(ref _uiScheduled, 1) == 0)
            _dispatcher.InvokeAsync(ApplyPending, DispatcherPriority.Background);
    }

    private void ApplyPending()
    {
        Interlocked.Exchange(ref _uiScheduled, 0);
        if (Interlocked.Exchange(ref _pending, null) is { } s) Apply(s);
    }

    private void Apply(MonitorSnapshot s)
    {
        CollectionSync.Sync(Connections, _connIndex, s.Connections, c => c.Key, k => new ConnectionRow(k), (r, c) => r.Update(c));

        var byApp = s.Connections.GroupBy(c => c.Process.Path ?? c.Process.Name, StringComparer.OrdinalIgnoreCase);
        CollectionSync.Sync(Apps, _appIndex, byApp, g => g.Key, k => new AppRow(k), (r, g) => r.Update(g));

        ApplyServices(s);

        var st = s.Stats;
        StatActive = st.ActiveConnections;
        StatApps = st.ProcessesOnNetwork;
        StatHigh = st.HighRisk;
        StatMedium = st.MediumRisk;
        StatUnclassified = st.Unclassified;
        StatTelemetry = st.Telemetry;
        StatSent = Fmt.Bytes(st.TotalBytesSent);
        StatReceived = Fmt.Bytes(st.TotalBytesReceived);

        Replace(TopRisks, Connections.Where(c => c.Score > 0 || c.Classification == Classification.Unclassified)
            .OrderByDescending(c => c.Score).ThenByDescending(c => c.BytesSent).Take(12));
        Replace(TopUploaders, Apps.Where(a => a.BytesSent > 0).OrderByDescending(a => a.BytesSent).Take(8));
        Replace(ActiveCollectors, Services.Where(x => x.IsDataCollector && x.Running)
            .OrderByDescending(x => x.Connections).ThenBy(x => x.Name).Take(12));

        TrafficOk = s.TrafficMonitorRunning;
        StatusText = s.TrafficMonitorRunning
            ? $"Monitoring · {s.Connections.Count} sockets/flows · updated {s.Timestamp:HH:mm:ss}"
            : $"Limited mode: {s.TrafficMonitorError} · updated {s.Timestamp:HH:mm:ss}";
    }

    private void ApplyServices(MonitorSnapshot s)
    {
        var remoteByPid = s.Connections
            .Where(c => !c.IsListening && !IpClassifier.IsLocal(c.RemoteAddress))
            .GroupBy(c => c.Process.Pid)
            .ToDictionary(g => g.Key, g => g.ToList());
        var servicesPerPid = s.Services.Where(x => x.Running && x.ProcessId > 0).GroupBy(x => x.ProcessId).ToDictionary(g => g.Key, g => g.Count());

        CollectionSync.Sync(Services, _svcIndex, s.Services, x => x.Name, k => new ServiceRow(k), (row, svc) =>
        {
            row.DisplayName = svc.DisplayName;
            row.Running = svc.Running;
            row.Pid = svc.ProcessId;
            row.SharedHost = servicesPerPid.TryGetValue(svc.ProcessId, out var n) && n > 1;
            if (svc.Running && remoteByPid.TryGetValue(svc.ProcessId, out var conns))
            {
                row.Connections = conns.Count;
                row.BytesSent = conns.Sum(c => c.BytesSent);
                row.BytesReceived = conns.Sum(c => c.BytesReceived);
                row.Destinations = string.Join(", ", conns.Select(c => c.RemoteDisplay).Distinct().Take(4));
            }
            else
            {
                row.Connections = 0;
                row.BytesSent = row.BytesReceived = 0;
                row.Destinations = "";
            }
        });
    }

    private static void Replace<T>(ObservableCollection<T> target, IEnumerable<T> items)
    {
        var list = items.ToList();
        if (list.SequenceEqual(target)) return;
        target.Clear();
        foreach (var i in list) target.Add(i);
    }

    // ------------------------------------------------------------ actions

    private static ConnectionSnapshot? SnapshotOf(object? o) => o switch
    {
        ConnectionRow r => r.Snapshot,
        AppRow a => a.Sample,
        _ => null,
    };

    [RelayCommand]
    private async Task BlockApp(object? target)
    {
        if (SnapshotOf(target) is not { } c) return;
        if (FirewallSafety.CheckProgramBlock(c.Process.Name, c.Process.Path) is { } why)
        {
            _dialogs.Error("Can't block this program", why);
            return;
        }
        if (!_dialogs.Confirm("Block program",
                $"Block ALL outbound network access for:\n\n{c.Process.Path}\n\nThe app will stop working online until you remove the rule (Firewall Rules tab)."))
            return;

        await CreateRule(new FirewallRuleSpec
        {
            DisplayName = $"Block {c.Process.Name}",
            Description = $"Outbound block for {c.Process.Path}",
            ProgramPath = c.Process.Path,
        });
    }

    [RelayCommand]
    private async Task BlockRemote(object? target)
    {
        if (SnapshotOf(target) is not { } c) return;
        if (FirewallSafety.CheckAddressBlock(c.RemoteAddress) is { } why)
        {
            _dialogs.Error("Can't block this address", why);
            return;
        }
        var warn = FirewallSafety.WarnAddressBlock(c.RemoteAddress!, c.RemoteHost);
        if (!_dialogs.Confirm("Block destination",
                $"Block all outbound traffic from every program to {c.RemoteAddress}{(c.RemoteHost is null ? "" : $" ({c.RemoteHost})")}?" +
                (warn is null ? "" : $"\n\nNote: {warn}")))
            return;

        await CreateRule(new FirewallRuleSpec
        {
            DisplayName = $"Block {c.RemoteHost ?? c.RemoteAddress!.ToString()}",
            Description = $"Outbound block for {c.RemoteAddress} seen from {c.Process.Name}",
            RemoteAddresses = c.RemoteAddress!.ToString(),
        });
    }

    [RelayCommand]
    private async Task BlockService(object? target)
    {
        var names = target switch
        {
            ServiceRow s => new[] { s.Name },
            ConnectionRow r => r.Snapshot.Process.Services.Select(x => x.Name).ToArray(),
            AppRow a => a.Sample.Process.Services.Select(x => x.Name).ToArray(),
            _ => Array.Empty<string>(),
        };
        if (names.Length == 0)
        {
            _dialogs.Info("No service", "This process does not host a Windows service. Use 'Block app' instead.");
            return;
        }
        var critical = names.Where(n => n is "Dnscache" or "Dhcp" or "NlaSvc" or "nsi" or "BFE" or "mpssvc" or "RpcSs" or "LanmanWorkstation").ToList();
        if (!_dialogs.Confirm("Block service network access",
                $"Create outbound block rules for these services?\n\n  {string.Join("\n  ", names)}" +
                (critical.Count > 0 ? $"\n\nWARNING: {string.Join(", ", critical)} are core networking services. Blocking them will break your internet connection." : "")))
            return;

        foreach (var n in names)
        {
            await CreateRule(new FirewallRuleSpec
            {
                DisplayName = $"Block service {n}",
                Description = $"Outbound block for Windows service {n}",
                ServiceName = n,
            }, refresh: false);
        }
        await Rules.RefreshCommand.ExecuteAsync(null);
    }

    [RelayCommand]
    private void TrustDestination(object? target)
    {
        if (SnapshotOf(target) is not { } c || c.RemoteAddress is null) return;
        var entry = c.RemoteHost ?? c.RemoteAddress.ToString();
        if (!_dialogs.Confirm("Trust destination",
                $"Mark '{entry}' as expected? It will no longer be reported as Unclassified (it's still checked against blocklists and heuristics)."))
            return;
        try
        {
            SafeFile.AppendLine(Path.Combine(_listsDir, "allowlist.txt"), entry);
            _monitor.Enqueue(() => _lists.Allowlist.AddDomain(entry));
            if (c.RemoteHost is null)
                _monitor.Enqueue(() => _lists.Allowlist.AddNetwork(new System.Net.IPNetwork(c.RemoteAddress, c.RemoteAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128)));
        }
        catch (IOException ex)
        {
            _dialogs.Error("Could not update allowlist", ex.Message);
        }
    }

    [RelayCommand]
    private void CustomRule(object? target)
    {
        if (SnapshotOf(target) is { } c) Rules.Prefill(c);
        NavigateToRules?.Invoke();
    }

    private async Task CreateRule(FirewallRuleSpec spec, bool refresh = true)
    {
        try
        {
            var name = await Task.Run(() => _firewall.AddRule(spec));
            StatusText = $"Rule created: {name}";
            if (refresh) await Rules.RefreshCommand.ExecuteAsync(null);
        }
        catch (FirewallValidationException ex)
        {
            _dialogs.Error("Invalid rule", ex.Message);
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            _dialogs.Error("Firewall error", ex.Message);
        }
    }
}
