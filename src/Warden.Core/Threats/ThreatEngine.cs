using System.Net;
using Warden.Core.Lists;
using Warden.Core.Models;

namespace Warden.Core.Threats;

/// <summary>The facts a rule sees. Kept separate from the snapshot so rules stay pure and testable.</summary>
public sealed record ThreatInput(
    NetProtocol Protocol,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress? RemoteAddress,
    int RemotePort,
    string? RemoteHost,
    ProcessIdentity Process,
    long BytesSent,
    long BytesReceived,
    DateTimeOffset? ProcessFirstSeen,
    DateTimeOffset Now)
{
    public bool IsListening => RemoteAddress is null;
    public bool IsRemoteLocal => IpClassifier.IsLocal(RemoteAddress);
}

public sealed class ThreatLists
{
    public ThreatLists(HostList telemetry, HostList blocklist, HostList allowlist)
    {
        Telemetry = telemetry;
        Blocklist = blocklist;
        Allowlist = allowlist;
    }

    public HostList Telemetry { get; }
    public HostList Blocklist { get; }
    /// <summary>Destinations you have reviewed and accept. They move from Unclassified to Expected.</summary>
    public HostList Allowlist { get; }

    public static ThreatLists Empty() => new(new HostList("telemetry"), new HostList("blocklist"), new HostList("allowlist"));
}

public interface IThreatRule
{
    Finding? Evaluate(ThreatInput input, ThreatLists lists);
}

public sealed class ThreatEngine
{
    public const int SuspiciousThreshold = 50;

    private readonly IReadOnlyList<IThreatRule> _rules;
    private readonly ThreatLists _lists;

    public ThreatEngine(ThreatLists lists, IReadOnlyList<IThreatRule>? rules = null)
    {
        _lists = lists;
        _rules = rules ?? DefaultRules();
    }

    public ThreatLists Lists => _lists;

    public static IReadOnlyList<IThreatRule> DefaultRules() => new IThreatRule[]
    {
        new SignatureRule(),
        new SuspiciousPathRule(),
        new SuspiciousPortRule(),
        new BlocklistRule(),
        new TelemetryRule(),
        new DirectIpRule(),
        new HighUploadRule(),
        new ExposedListenerRule(),
        new NewProcessRule(),
    };

    public ThreatAssessment Assess(ThreatInput input)
    {
        var findings = new List<Finding>();
        foreach (var rule in _rules)
        {
            if (rule.Evaluate(input, _lists) is { } f) findings.Add(f);
        }

        var score = Math.Clamp(findings.Sum(f => f.Weight), 0, 100);
        var level = score switch
        {
            >= 60 => RiskLevel.High,
            >= 35 => RiskLevel.Medium,
            >= 15 => RiskLevel.Low,
            _ => RiskLevel.None,
        };
        return new ThreatAssessment(score, level, Classify(input, score, findings), findings);
    }

    /// <summary>
    /// Order matters: an explicit list match beats heuristics, heuristics beat "looks fine".
    /// "Unclassified" is deliberately the fallback: if we can't explain it, a human should see it.
    /// </summary>
    private Classification Classify(ThreatInput input, int score, List<Finding> findings)
    {
        if (findings.Any(f => f.RuleId == BlocklistRule.Id)) return Classification.Blocklisted;
        if (input.IsListening) return score >= SuspiciousThreshold ? Classification.Suspicious : Classification.Listening;
        if (input.IsRemoteLocal) return score >= SuspiciousThreshold ? Classification.Suspicious : Classification.Local;
        if (score >= SuspiciousThreshold) return Classification.Suspicious;
        if (findings.Any(f => f.RuleId == TelemetryRule.Id)) return Classification.Telemetry;
        if (_lists.Allowlist.Matches(input.RemoteHost, input.RemoteAddress)) return Classification.Expected;

        bool trustedBinary = input.Process.Signature is SignatureStatus.Signed or SignatureStatus.CatalogSigned;
        bool knownDestination = input.RemoteHost is not null;
        if (trustedBinary && knownDestination && score < 15) return Classification.Expected;

        return Classification.Unclassified;
    }
}

// ---------------------------------------------------------------- rules

public sealed class SignatureRule : IThreatRule
{
    public Finding? Evaluate(ThreatInput i, ThreatLists _) => i.Process.Signature switch
    {
        SignatureStatus.Invalid => new("signature.invalid", 50, "Binary has an INVALID or tampered signature"),
        SignatureStatus.Unsigned => new("signature.unsigned", 25, "Binary is not digitally signed"),
        SignatureStatus.Unknown when i.Process.Path is null && i.Process.Pid > 4 =>
            new("process.unresolved", 10, "Process path could not be resolved"),
        _ => null,
    };
}

public sealed class SuspiciousPathRule : IThreatRule
{
    private static readonly string[] Markers =
    {
        @"\appdata\local\temp\", @"\windows\temp\", @"\users\public\", @"\downloads\",
        @"\$recycle.bin\", @"\appdata\roaming\microsoft\windows\start menu\programs\startup\",
        @"\perflogs\",
    };

    public Finding? Evaluate(ThreatInput i, ThreatLists _)
    {
        var path = i.Process.Path;
        if (path is null) return null;
        var lower = path.ToLowerInvariant();
        foreach (var m in Markers)
        {
            if (lower.Contains(m, StringComparison.Ordinal))
                return new("path.suspicious", 25, $"Runs from an unusual location ({m.Trim('\\')})");
        }
        // Executable directly in ProgramData root: a classic malware drop location.
        // String ops, not Path.GetDirectoryName: these are Windows paths regardless of where the engine runs (tests).
        var lastSep = lower.LastIndexOf('\\');
        if (lastSep > 0 && lower[..lastSep].EndsWith(@":\programdata", StringComparison.Ordinal))
            return new("path.suspicious", 25, "Runs from the ProgramData root");
        return null;
    }
}

public sealed class SuspiciousPortRule : IThreatRule
{
    // Ports strongly associated with shells, botnets, Tor and remote access.
    private static readonly Dictionary<int, string> BadPorts = new()
    {
        [23] = "Telnet", [1337] = "common backdoor", [31337] = "common backdoor", [4444] = "Metasploit default",
        [5555] = "ADB / RAT", [6666] = "IRC/botnet", [6667] = "IRC/botnet", [6697] = "IRC over TLS",
        [9001] = "Tor relay", [9030] = "Tor directory", [9050] = "Tor SOCKS", [9150] = "Tor Browser SOCKS",
        [3389] = "outbound RDP", [5900] = "outbound VNC", [1080] = "SOCKS proxy",
    };

    private static readonly HashSet<int> Common = new()
    {
        53, 80, 123, 443, 853, 993, 995, 465, 587, 5222, 5228, 3478, 3479, 7680, 8080, 8443, 1900, 5353, 5355, 137, 138, 445,
    };

    public Finding? Evaluate(ThreatInput i, ThreatLists _)
    {
        if (i.IsListening || i.IsRemoteLocal) return null;
        if (BadPorts.TryGetValue(i.RemotePort, out var what))
            return new("port.suspicious", 30, $"Remote port {i.RemotePort} ({what})");
        if (!Common.Contains(i.RemotePort) && i.RemotePort < 49152)
            return new("port.uncommon", 5, $"Uncommon remote port {i.RemotePort}");
        return null;
    }
}

public sealed class BlocklistRule : IThreatRule
{
    public const string Id = "list.blocklist";

    public Finding? Evaluate(ThreatInput i, ThreatLists lists) =>
        !i.IsListening && lists.Blocklist.Matches(i.RemoteHost, i.RemoteAddress)
            ? new(Id, 70, $"Destination is on your blocklist ({i.RemoteHost ?? i.RemoteAddress?.ToString()})")
            : null;
}

public sealed class TelemetryRule : IThreatRule
{
    public const string Id = "list.telemetry";

    public Finding? Evaluate(ThreatInput i, ThreatLists lists) =>
        !i.IsListening && lists.Telemetry.Matches(i.RemoteHost, i.RemoteAddress)
            ? new(Id, 5, $"Known telemetry/analytics endpoint ({i.RemoteHost})")
            : null;
}

public sealed class DirectIpRule : IThreatRule
{
    // Browsers increasingly use DNS-over-HTTPS, so we can't see their lookups; don't punish them for it.
    private static readonly HashSet<string> DohClients = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
    };

    public Finding? Evaluate(ThreatInput i, ThreatLists _)
    {
        if (i.IsListening || i.IsRemoteLocal || i.RemoteHost is not null) return null;
        if (DohClients.Contains(i.Process.Name)) return null;
        return new("dns.none", 10, "Connected to a raw IP with no DNS lookup seen");
    }
}

public sealed class HighUploadRule : IThreatRule
{
    private const long Threshold = 25L * 1024 * 1024;

    public Finding? Evaluate(ThreatInput i, ThreatLists _)
    {
        if (i.IsListening || i.IsRemoteLocal || i.BytesSent < Threshold) return null;
        if (i.BytesSent < i.BytesReceived * 3) return null;
        return new("traffic.upload", 20, $"Uploaded {i.BytesSent / (1024 * 1024)} MB, far more than it received");
    }
}

public sealed class ExposedListenerRule : IThreatRule
{
    public Finding? Evaluate(ThreatInput i, ThreatLists _)
    {
        if (!i.IsListening || !IpClassifier.IsUnspecified(i.LocalAddress)) return null;
        // Listening on all interfaces is normal for system services; unsigned listeners are not.
        return i.Process.Signature is SignatureStatus.Unsigned or SignatureStatus.Invalid
            ? new("listen.exposed", 30, $"Unsigned program accepting connections on all interfaces (port {i.LocalPort})")
            : null;
    }
}

public sealed class NewProcessRule : IThreatRule
{
    public Finding? Evaluate(ThreatInput i, ThreatLists _)
    {
        if (i.IsListening || i.IsRemoteLocal || i.ProcessFirstSeen is not { } first) return null;
        return i.Now - first < TimeSpan.FromHours(24)
            ? new("process.new", 10, "Program first seen on the network in the last 24h")
            : null;
    }
}
