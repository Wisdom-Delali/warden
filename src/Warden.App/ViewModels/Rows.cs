using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Warden.Core.Lists;
using Warden.Core.Models;

namespace Warden.App.ViewModels;

public static class Fmt
{
    public static string Bytes(long b) => b switch
    {
        0 => "—",
        < 1024 => $"{b} B",
        < 1024 * 1024 => $"{b / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{b / (1024.0 * 1024):0.#} MB",
        _ => $"{b / (1024.0 * 1024 * 1024):0.##} GB",
    };

    public static string Signature(SignatureStatus s, string? signer) => s switch
    {
        SignatureStatus.Signed => signer is null ? "Signed" : $"Signed: {signer}",
        SignatureStatus.CatalogSigned => "Windows (catalog)",
        SignatureStatus.Unsigned => "UNSIGNED",
        SignatureStatus.Invalid => "INVALID SIGNATURE",
        _ => "Unknown",
    };
}

public static class CollectionSync
{
    /// <summary>
    /// Reconciles an ObservableCollection against fresh data by key: update existing rows in place,
    /// add new, remove gone. Keeps selection, scroll position and sort stable across refreshes.
    /// </summary>
    public static void Sync<TKey, TRow, TSource>(
        ObservableCollection<TRow> rows, Dictionary<TKey, TRow> index, IEnumerable<TSource> source,
        Func<TSource, TKey> key, Func<TKey, TRow> create, Action<TRow, TSource> update)
        where TKey : notnull
    {
        var seen = new HashSet<TKey>();
        foreach (var item in source)
        {
            var k = key(item);
            if (!seen.Add(k)) continue;
            if (!index.TryGetValue(k, out var row))
            {
                row = create(k);
                index[k] = row;
                update(row, item);
                rows.Add(row);
            }
            else
            {
                update(row, item);
            }
        }
        foreach (var gone in index.Keys.Where(k => !seen.Contains(k)).ToList())
        {
            rows.Remove(index[gone]);
            index.Remove(gone);
        }
    }
}

public sealed partial class ConnectionRow : ObservableObject
{
    public ConnectionRow(ConnectionKey key) => Key = key;

    public ConnectionKey Key { get; }
    public ConnectionSnapshot Snapshot { get; private set; } = null!;

    [ObservableProperty] private string _processName = "";
    [ObservableProperty] private int _pid;
    [ObservableProperty] private string? _processPath;
    [ObservableProperty] private string _servicesText = "";
    [ObservableProperty] private string _signatureText = "";
    [ObservableProperty] private string _remote = "";
    [ObservableProperty] private string _remoteEndpoint = "";
    [ObservableProperty] private string _protocol = "";
    [ObservableProperty] private string _state = "";
    [ObservableProperty] private long _bytesSent;
    [ObservableProperty] private long _bytesReceived;
    [ObservableProperty] private int _score;
    [ObservableProperty] private RiskLevel _level;
    [ObservableProperty] private Classification _classification;
    [ObservableProperty] private string _findingsText = "";
    [ObservableProperty] private DateTimeOffset _lastSeen;
    [ObservableProperty] private bool _isActive;

    public string SentText => Fmt.Bytes(BytesSent);
    public string ReceivedText => Fmt.Bytes(BytesReceived);
    public bool IsLocalOrListening => Classification is Classification.Local or Classification.Listening;

    partial void OnBytesSentChanged(long value) => OnPropertyChanged(nameof(SentText));
    partial void OnBytesReceivedChanged(long value) => OnPropertyChanged(nameof(ReceivedText));
    partial void OnClassificationChanged(Classification value) => OnPropertyChanged(nameof(IsLocalOrListening));

    public void Update(ConnectionSnapshot c)
    {
        Snapshot = c;
        ProcessName = c.Process.Name;
        Pid = c.Process.Pid;
        ProcessPath = c.Process.Path;
        ServicesText = string.Join(", ", c.Process.Services.Select(s => s.Name));
        SignatureText = Fmt.Signature(c.Process.Signature, c.Process.Signer);
        Remote = c.RemoteDisplay;
        RemoteEndpoint = c.RemoteEndpoint;
        Protocol = c.Protocol.ToString().ToUpperInvariant();
        State = c.State;
        BytesSent = c.BytesSent;
        BytesReceived = c.BytesReceived;
        Score = c.Threat.Score;
        Level = c.Threat.Level;
        Classification = c.Threat.Classification;
        FindingsText = c.Threat.Summary;
        LastSeen = c.LastSeen;
        IsActive = c.IsActive;
    }
}

public sealed partial class AppRow : ObservableObject
{
    public AppRow(string key) => Key = key;
    public string Key { get; }

    [ObservableProperty] private string _name = "";
    [ObservableProperty] private string? _path;
    [ObservableProperty] private string _signatureText = "";
    [ObservableProperty] private string _servicesText = "";
    [ObservableProperty] private int _connections;
    [ObservableProperty] private int _destinations;
    [ObservableProperty] private long _bytesSent;
    [ObservableProperty] private long _bytesReceived;
    [ObservableProperty] private int _maxScore;
    [ObservableProperty] private RiskLevel _level;
    [ObservableProperty] private int _unclassified;

    public ConnectionSnapshot Sample { get; private set; } = null!;
    public string SentText => Fmt.Bytes(BytesSent);
    public string ReceivedText => Fmt.Bytes(BytesReceived);
    partial void OnBytesSentChanged(long value) => OnPropertyChanged(nameof(SentText));
    partial void OnBytesReceivedChanged(long value) => OnPropertyChanged(nameof(ReceivedText));

    public void Update(IGrouping<string, ConnectionSnapshot> g)
    {
        var first = g.MaxBy(c => c.Threat.Score)!;
        Sample = first;
        Name = first.Process.Name;
        Path = first.Process.Path;
        SignatureText = Fmt.Signature(first.Process.Signature, first.Process.Signer);
        ServicesText = string.Join(", ", g.SelectMany(c => c.Process.Services).Select(s => s.Name).Distinct());
        Connections = g.Count(c => !c.IsListening);
        Destinations = g.Where(c => !c.IsListening).Select(c => c.RemoteHost ?? c.RemoteAddress?.ToString()).Distinct().Count();
        BytesSent = g.Sum(c => c.BytesSent);
        BytesReceived = g.Sum(c => c.BytesReceived);
        MaxScore = first.Threat.Score;
        Level = first.Threat.Level;
        Unclassified = g.Count(c => c.Threat.Classification == Classification.Unclassified);
    }
}

public sealed partial class ServiceRow : ObservableObject
{
    public ServiceRow(string name)
    {
        Name = name;
        var note = KnownServices.Lookup(name);
        Category = note?.Category ?? "";
        Purpose = note?.Description ?? "";
        IsDataCollector = KnownServices.IsDataCollector(name);
    }

    public string Name { get; }
    public string Category { get; }
    public string Purpose { get; }
    public bool IsDataCollector { get; }

    [ObservableProperty] private string _displayName = "";
    [ObservableProperty] private bool _running;
    [ObservableProperty] private int _pid;
    [ObservableProperty] private bool _sharedHost;
    [ObservableProperty] private int _connections;
    [ObservableProperty] private string _destinations = "";
    [ObservableProperty] private long _bytesSent;
    [ObservableProperty] private long _bytesReceived;

    public string SentText => Fmt.Bytes(BytesSent);
    public string ReceivedText => Fmt.Bytes(BytesReceived);
    public bool IsOnNetwork => Connections > 0;
    partial void OnBytesSentChanged(long value) => OnPropertyChanged(nameof(SentText));
    partial void OnBytesReceivedChanged(long value) => OnPropertyChanged(nameof(ReceivedText));
    partial void OnConnectionsChanged(int value) => OnPropertyChanged(nameof(IsOnNetwork));
}
