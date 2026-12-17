using System.Net;
using System.Text.RegularExpressions;

namespace Warden.Core.Firewall;

public enum RuleDirection { Outbound, Inbound }
public enum RuleAction { Block, Allow }
public enum RuleProtocol { Any, Tcp, Udp }

/// <summary>
/// A firewall rule as the user asked for it. Validated before it ever reaches the OS, so a malformed
/// field fails with a readable message here instead of as an opaque COM exception (or worse, a rule
/// that silently matches more than intended).
/// </summary>
public sealed record FirewallRuleSpec
{
    public const string NamePrefix = "Warden: ";
    public const string Group = "Warden";

    public required string DisplayName { get; init; }
    public string? Description { get; init; }
    public RuleDirection Direction { get; init; } = RuleDirection.Outbound;
    public RuleAction Action { get; init; } = RuleAction.Block;
    public RuleProtocol Protocol { get; init; } = RuleProtocol.Any;
    public string? ProgramPath { get; init; }
    public string? ServiceName { get; init; }
    /// <summary>Comma-separated IPs or CIDRs. Empty = any.</summary>
    public string? RemoteAddresses { get; init; }
    /// <summary>Comma-separated ports or ranges ("443", "8000-8100"). Requires TCP or UDP.</summary>
    public string? RemotePorts { get; init; }
    public string? LocalPorts { get; init; }
    public bool Enabled { get; init; } = true;

    private static readonly Regex ServiceNameRx = new(@"^[A-Za-z0-9_.\-]{1,256}$", RegexOptions.Compiled);
    private static readonly Regex DisplayNameRx = new(@"^[\p{L}\p{N} _.,:()\-\[\]/@'+]{1,200}$", RegexOptions.Compiled);

    /// <summary>The rule name as stored in Windows Firewall. Unique, so a rule can be removed precisely.</summary>
    public string BuildRuleName(string uniqueSuffix) => $"{NamePrefix}{DisplayName} [{uniqueSuffix}]";

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();

        if (string.IsNullOrWhiteSpace(DisplayName) || !DisplayNameRx.IsMatch(DisplayName))
            errors.Add("Name is required (letters, digits, spaces and basic punctuation, max 200).");

        if (Description is { Length: > 1000 })
            errors.Add("Description is too long (max 1000).");

        if (!string.IsNullOrWhiteSpace(ProgramPath))
        {
            if (ProgramPath.IndexOfAny(new[] { '"', '|', '<', '>', '*', '?' }) >= 0 || ProgramPath.Contains(".."))
                errors.Add("Program path contains invalid characters.");
            else if (!IsAbsoluteWindowsPath(ProgramPath))
                errors.Add("Program path must be an absolute path such as C:\\Program Files\\App\\app.exe.");
        }

        if (!string.IsNullOrWhiteSpace(ServiceName) && !ServiceNameRx.IsMatch(ServiceName))
            errors.Add("Service name may only contain letters, digits, '_', '-' and '.'.");

        if (!TryParseAddresses(RemoteAddresses, out var addrError))
            errors.Add(addrError!);

        bool hasPorts = !string.IsNullOrWhiteSpace(RemotePorts) || !string.IsNullOrWhiteSpace(LocalPorts);
        if (hasPorts && Protocol == RuleProtocol.Any)
            errors.Add("Ports can only be set when the protocol is TCP or UDP.");
        if (!TryParsePorts(RemotePorts, out var rpErr)) errors.Add($"Remote ports: {rpErr}");
        if (!TryParsePorts(LocalPorts, out var lpErr)) errors.Add($"Local ports: {lpErr}");

        bool targetsSomething = !string.IsNullOrWhiteSpace(ProgramPath) || !string.IsNullOrWhiteSpace(ServiceName)
                                || !string.IsNullOrWhiteSpace(RemoteAddresses) || hasPorts;
        if (!targetsSomething)
            errors.Add("A rule must target at least a program, service, address or port. A rule matching everything would cut off the whole machine.");

        return errors;
    }

    /// <summary>Canonical form for the firewall API: trimmed, de-duplicated, comma-joined.</summary>
    public static string? NormalizeList(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var parts = value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase);
        return string.Join(",", parts);
    }

    internal static bool IsAbsoluteWindowsPath(string p) =>
        p.Length > 3 && char.IsAsciiLetter(p[0]) && p[1] == ':' && p[2] == '\\'
        || p.StartsWith(@"%SystemRoot%\", StringComparison.OrdinalIgnoreCase)
        || p.StartsWith(@"%ProgramFiles%\", StringComparison.OrdinalIgnoreCase);

    internal static bool TryParseAddresses(string? value, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(value)) return true;
        foreach (var part in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            bool ok = part.Contains('/') ? IPNetwork.TryParse(part, out _) : IPAddress.TryParse(part, out _);
            if (!ok)
            {
                error = $"'{part}' is not a valid IP address or CIDR range.";
                return false;
            }
        }
        return true;
    }

    internal static bool TryParsePorts(string? value, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(value)) return true;
        foreach (var part in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var range = part.Split('-', StringSplitOptions.TrimEntries);
            if (range.Length > 2 || !range.All(IsPort) || (range.Length == 2 && int.Parse(range[0], System.Globalization.CultureInfo.InvariantCulture) > int.Parse(range[1], System.Globalization.CultureInfo.InvariantCulture)))
            {
                error = $"'{part}' is not a port (1-65535) or range (low-high).";
                return false;
            }
        }
        return true;

        static bool IsPort(string s) => int.TryParse(s, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) && n is >= 1 and <= 65535;
    }
}

public sealed record FirewallRuleInfo(
    string Name,
    string? Description,
    RuleDirection Direction,
    RuleAction Action,
    RuleProtocol Protocol,
    string? ProgramPath,
    string? ServiceName,
    string? RemoteAddresses,
    string? RemotePorts,
    string? LocalPorts,
    bool Enabled);

public interface IFirewallManager
{
    /// <summary>Rules created by Warden (identified by group). Other rules are never touched.</summary>
    IReadOnlyList<FirewallRuleInfo> ListRules();
    string AddRule(FirewallRuleSpec spec);
    void RemoveRule(string ruleName);
    void SetEnabled(string ruleName, bool enabled);
}

public sealed class FirewallValidationException(IReadOnlyList<string> errors)
    : Exception(string.Join(Environment.NewLine, errors))
{
    public IReadOnlyList<string> Errors { get; } = errors;
}
