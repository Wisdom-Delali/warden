using System.Collections.Concurrent;
using System.Net;

namespace Warden.Core.Engine;

/// <summary>
/// IP → most recent hostname that resolved to it. Fed by DNS-Client ETW events (passive). We never
/// issue reverse lookups ourselves: that would leak your connection list to your DNS provider
/// and return useless CDN names anyway.
/// </summary>
public sealed class DnsMap : IDnsCache
{
    private const int MaxEntries = 50_000;
    private readonly ConcurrentDictionary<IPAddress, (string Host, DateTimeOffset At)> _map = new();

    public void Record(string queryName, IEnumerable<IPAddress> addresses, DateTimeOffset at)
    {
        if (string.IsNullOrWhiteSpace(queryName)) return;
        var host = queryName.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var ip in addresses)
        {
            var key = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
            _map[key] = (host, at);
        }
        if (_map.Count > MaxEntries) Trim();
    }

    public string? Lookup(IPAddress address)
    {
        var key = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return _map.TryGetValue(key, out var v) ? v.Host : null;
    }

    public int Count => _map.Count;

    private void Trim()
    {
        foreach (var old in _map.OrderBy(kv => kv.Value.At).Take(_map.Count - MaxEntries * 3 / 4).Select(kv => kv.Key).ToList())
            _map.TryRemove(old, out _);
    }

    /// <summary>
    /// Parses the DNS-Client event 3008 "QueryResults" field, e.g.
    /// "type:  5 edge.example.net;::ffff:93.184.216.34;2606:2800::1;".
    /// CNAME entries ("type: N name") are skipped; only addresses are returned.
    /// </summary>
    public static IReadOnlyList<IPAddress> ParseQueryResults(string? results)
    {
        if (string.IsNullOrWhiteSpace(results)) return Array.Empty<IPAddress>();
        var list = new List<IPAddress>();
        foreach (var raw in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (raw.StartsWith("type:", StringComparison.OrdinalIgnoreCase)) continue;
            if (IPAddress.TryParse(raw, out var ip))
                list.Add(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip);
        }
        return list;
    }
}
