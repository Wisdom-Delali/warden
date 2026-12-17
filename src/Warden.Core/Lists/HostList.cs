using System.Net;
using System.Reflection;

namespace Warden.Core.Lists;

/// <summary>
/// A set of domains (matched exactly or by parent domain) and IPs/CIDR ranges.
/// Accepts plain domain lists and hosts-file format ("0.0.0.0 example.com"), so the common public
/// blocklists (StevenBlack, OISD, etc.) can be loaded without conversion.
/// </summary>
public sealed class HostList
{
    private readonly HashSet<string> _domains = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<IPNetwork> _networks = new();

    public HostList(string name) => Name = name;

    public string Name { get; }
    public int Count => _domains.Count + _networks.Count;

    public void AddDomain(string domain)
    {
        var d = NormalizeDomain(domain);
        if (d is not null) _domains.Add(d);
    }

    public void AddNetwork(IPNetwork network) => _networks.Add(network);

    /// <summary>Parse a list. Unknown lines are skipped; returns the number of entries added.</summary>
    public int Load(TextReader reader)
    {
        int added = 0;
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var hash = line.IndexOf('#');
            if (hash >= 0) line = line[..hash];
            line = line.Trim();
            if (line.Length == 0) continue;

            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            // hosts format: "<sink-ip> domain [domain...]"
            if (parts.Length >= 2 && IPAddress.TryParse(parts[0], out _))
            {
                foreach (var p in parts.Skip(1))
                {
                    if (TryAddEntry(p)) added++;
                }
                continue;
            }
            // Anything else must be exactly one token; "bad domain!" is garbage, not the domain "bad".
            if (parts.Length == 1 && TryAddEntry(parts[0])) added++;
        }
        return added;
    }

    private bool TryAddEntry(string entry)
    {
        if (entry.Contains('/') && IPNetwork.TryParse(entry, out var net))
        {
            _networks.Add(net);
            return true;
        }
        if (IPAddress.TryParse(entry, out var ip))
        {
            _networks.Add(new IPNetwork(ip, ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128));
            return true;
        }
        var d = NormalizeDomain(entry);
        if (d is null || !d.Contains('.') || d is "localhost.localdomain") return false; // single-label names aren't internet domains
        return _domains.Add(d);
    }

    public bool MatchesHost(string? host)
    {
        var h = NormalizeDomain(host);
        if (h is null) return false;
        // Walk up the labels: a.b.example.com → b.example.com → example.com
        var span = h;
        while (true)
        {
            if (_domains.Contains(span)) return true;
            var dot = span.IndexOf('.');
            if (dot < 0 || dot == span.Length - 1) return false;
            span = span[(dot + 1)..];
        }
    }

    public bool MatchesAddress(IPAddress? address)
    {
        if (address is null || _networks.Count == 0) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        foreach (var n in _networks)
        {
            if (n.BaseAddress.AddressFamily == address.AddressFamily && n.Contains(address)) return true;
        }
        return false;
    }

    public bool Matches(string? host, IPAddress? address) => MatchesHost(host) || MatchesAddress(address);

    internal static string? NormalizeDomain(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain)) return null;
        var d = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (d.StartsWith("*.", StringComparison.Ordinal)) d = d[2..];
        if (d.Length is 0 or > 253) return null;
        foreach (var c in d)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_')) return null;
        }
        return d;
    }

    public static HostList FromEmbedded(string name, string resourceFile)
    {
        var list = new HostList(name);
        var asm = typeof(HostList).Assembly;
        var res = asm.GetManifestResourceNames().FirstOrDefault(n => n.EndsWith(resourceFile, StringComparison.OrdinalIgnoreCase))
                  ?? throw new InvalidOperationException($"Embedded list {resourceFile} not found");
        using var stream = asm.GetManifestResourceStream(res)!;
        using var reader = new StreamReader(stream);
        list.Load(reader);
        return list;
    }
}
