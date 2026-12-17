using System.Collections;
using System.Runtime.InteropServices;
using Warden.Core.Firewall;

namespace Warden.Windows;

/// <summary>
/// Manages Warden's rules in Windows Defender Firewall through the INetFwPolicy2 COM API.
/// Design choices:
///  * Every rule is tagged with Grouping = "Warden". We only ever list, change or delete rules in
///    that group, so the user's and Windows' own rules can't be touched by a bug here.
///  * No netsh/PowerShell shelling: no command-line injection surface, and real errors come back.
///  * Block rules beat allow rules in Windows Firewall, so a Warden block wins even if an app
///    installed its own allow rule.
/// </summary>
public sealed class WindowsFirewallManager : IFirewallManager
{
    private const int NET_FW_RULE_DIR_IN = 1;
    private const int NET_FW_RULE_DIR_OUT = 2;
    private const int NET_FW_ACTION_BLOCK = 0;
    private const int NET_FW_ACTION_ALLOW = 1;
    private const int NET_FW_IP_PROTOCOL_TCP = 6;
    private const int NET_FW_IP_PROTOCOL_UDP = 17;
    private const int NET_FW_IP_PROTOCOL_ANY = 256;
    private const int NET_FW_PROFILE2_ALL = 0x7FFFFFFF;

    public IReadOnlyList<FirewallRuleInfo> ListRules()
    {
        dynamic policy = CreatePolicy();
        var result = new List<FirewallRuleInfo>();
        foreach (dynamic rule in (IEnumerable)policy.Rules)
        {
            try
            {
                if ((string?)rule.Grouping != FirewallRuleSpec.Group) continue;
                result.Add(new FirewallRuleInfo(
                    (string)rule.Name,
                    (string?)rule.Description,
                    (int)rule.Direction == NET_FW_RULE_DIR_IN ? RuleDirection.Inbound : RuleDirection.Outbound,
                    (int)rule.Action == NET_FW_ACTION_ALLOW ? RuleAction.Allow : RuleAction.Block,
                    (int)rule.Protocol switch { NET_FW_IP_PROTOCOL_TCP => RuleProtocol.Tcp, NET_FW_IP_PROTOCOL_UDP => RuleProtocol.Udp, _ => RuleProtocol.Any },
                    NullIfStar((string?)rule.ApplicationName),
                    NullIfStar((string?)rule.serviceName),
                    NullIfStar((string?)rule.RemoteAddresses),
                    NullIfStar((string?)rule.RemotePorts),
                    NullIfStar((string?)rule.LocalPorts),
                    (bool)rule.Enabled));
            }
            finally
            {
                Marshal.FinalReleaseComObject(rule);
            }
        }
        return result.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public string AddRule(FirewallRuleSpec spec)
    {
        var errors = spec.Validate();
        if (errors.Count > 0) throw new FirewallValidationException(errors);

        var name = spec.BuildRuleName(Guid.NewGuid().ToString("N")[..8]);
        dynamic policy = CreatePolicy();
        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!)!;

        rule.Name = name;
        rule.Description = spec.Description ?? "Created by Warden";
        rule.Grouping = FirewallRuleSpec.Group;
        rule.Direction = spec.Direction == RuleDirection.Inbound ? NET_FW_RULE_DIR_IN : NET_FW_RULE_DIR_OUT;
        rule.Action = spec.Action == RuleAction.Allow ? NET_FW_ACTION_ALLOW : NET_FW_ACTION_BLOCK;
        // Protocol must be set before ports, or the API rejects the ports.
        rule.Protocol = spec.Protocol switch
        {
            RuleProtocol.Tcp => NET_FW_IP_PROTOCOL_TCP,
            RuleProtocol.Udp => NET_FW_IP_PROTOCOL_UDP,
            _ => NET_FW_IP_PROTOCOL_ANY,
        };
        if (FirewallRuleSpec.NormalizeList(spec.RemotePorts) is { } rp) rule.RemotePorts = rp;
        if (FirewallRuleSpec.NormalizeList(spec.LocalPorts) is { } lp) rule.LocalPorts = lp;
        if (FirewallRuleSpec.NormalizeList(spec.RemoteAddresses) is { } ra) rule.RemoteAddresses = ra;
        if (!string.IsNullOrWhiteSpace(spec.ProgramPath)) rule.ApplicationName = spec.ProgramPath.Trim();
        if (!string.IsNullOrWhiteSpace(spec.ServiceName)) rule.serviceName = spec.ServiceName.Trim();
        rule.Profiles = NET_FW_PROFILE2_ALL;
        rule.InterfaceTypes = "All";
        rule.Enabled = spec.Enabled;

        policy.Rules.Add(rule);
        return name;
    }

    public void RemoveRule(string ruleName)
    {
        EnsureOwned(ruleName);
        dynamic policy = CreatePolicy();
        policy.Rules.Remove(ruleName);
    }

    public void SetEnabled(string ruleName, bool enabled)
    {
        EnsureOwned(ruleName);
        dynamic policy = CreatePolicy();
        dynamic rule = policy.Rules.Item(ruleName);
        rule.Enabled = enabled;
    }

    /// <summary>Defence in depth: refuse to touch anything that isn't verifiably ours.</summary>
    private static void EnsureOwned(string ruleName)
    {
        if (!ruleName.StartsWith(FirewallRuleSpec.NamePrefix, StringComparison.Ordinal))
            throw new InvalidOperationException("Warden only modifies rules it created.");
        dynamic policy = CreatePolicy();
        dynamic rule = policy.Rules.Item(ruleName);
        if ((string?)rule.Grouping != FirewallRuleSpec.Group)
            throw new InvalidOperationException("Rule is not in the Warden group.");
    }

    private static dynamic CreatePolicy() =>
        Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!)!;

    private static string? NullIfStar(string? s) => string.IsNullOrEmpty(s) || s == "*" ? null : s;
}
