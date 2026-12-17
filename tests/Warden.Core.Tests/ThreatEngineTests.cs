using Warden.Core.Models;
using Warden.Core.Threats;
using Xunit;

namespace Warden.Core.Tests;

public class ThreatEngineTests
{
    private static ThreatEngine Engine(Action<ThreatLists>? configure = null)
    {
        var lists = ThreatLists.Empty();
        lists.Telemetry.AddDomain("events.data.microsoft.com");
        lists.Blocklist.AddDomain("evil.example");
        configure?.Invoke(lists);
        return new ThreatEngine(lists);
    }

    [Fact]
    public void Signed_app_to_named_host_is_expected()
    {
        var a = Engine().Assess(Make.Input());
        Assert.Equal(Classification.Expected, a.Classification);
        Assert.Equal(RiskLevel.None, a.Level);
    }

    [Fact]
    public void Signed_app_to_raw_ip_without_dns_is_unclassified()
    {
        var a = Engine().Assess(Make.Input(host: null));
        Assert.Equal(Classification.Unclassified, a.Classification);
        Assert.Contains(a.Findings, f => f.RuleId == "dns.none");
    }

    [Fact]
    public void Browser_raw_ip_is_not_penalised_because_of_doh()
    {
        var a = Engine().Assess(Make.Input(Make.Proc("chrome.exe"), host: null));
        Assert.DoesNotContain(a.Findings, f => f.RuleId == "dns.none");
    }

    [Fact]
    public void Unsigned_binary_in_temp_on_backdoor_port_is_high_and_suspicious()
    {
        var p = Make.Proc("x.exe", @"C:\Users\bob\AppData\Local\Temp\x.exe", SignatureStatus.Unsigned);
        var a = Engine().Assess(Make.Input(p, port: 4444, host: null));
        Assert.Equal(RiskLevel.High, a.Level);
        Assert.Equal(Classification.Suspicious, a.Classification);
        Assert.Contains(a.Findings, f => f.RuleId == "path.suspicious");
        Assert.Contains(a.Findings, f => f.RuleId == "port.suspicious");
        Assert.Contains(a.Findings, f => f.RuleId == "signature.unsigned");
    }

    [Fact]
    public void Telemetry_subdomain_matches_by_suffix()
    {
        var a = Engine().Assess(Make.Input(host: "v10.events.data.microsoft.com"));
        Assert.Equal(Classification.Telemetry, a.Classification);
    }

    [Fact]
    public void Blocklist_wins_over_everything()
    {
        var a = Engine().Assess(Make.Input(host: "cdn.evil.example"));
        Assert.Equal(Classification.Blocklisted, a.Classification);
        Assert.True(a.Score >= 60);
    }

    [Fact]
    public void Allowlist_moves_unclassified_to_expected()
    {
        var engine = Engine(l => l.Allowlist.AddDomain("internal.example"));
        var p = Make.Proc(sig: SignatureStatus.Unknown, path: null, pid: 2);
        var a = engine.Assess(Make.Input(p, host: "api.internal.example"));
        Assert.Equal(Classification.Expected, a.Classification);
    }

    [Fact]
    public void Lan_traffic_is_local_not_unclassified()
    {
        var a = Engine().Assess(Make.Input(remote: "192.168.1.1", host: null, port: 53));
        Assert.Equal(Classification.Local, a.Classification);
        Assert.DoesNotContain(a.Findings, f => f.RuleId == "dns.none");
    }

    [Fact]
    public void Large_one_way_upload_is_flagged()
    {
        var a = Engine().Assess(Make.Input(sent: 200L * 1024 * 1024, recv: 1024 * 1024));
        Assert.Contains(a.Findings, f => f.RuleId == "traffic.upload");
    }

    [Fact]
    public void Balanced_large_transfer_is_not_flagged_as_upload()
    {
        var a = Engine().Assess(Make.Input(sent: 200L * 1024 * 1024, recv: 300L * 1024 * 1024));
        Assert.DoesNotContain(a.Findings, f => f.RuleId == "traffic.upload");
    }

    [Fact]
    public void Unsigned_listener_on_all_interfaces_is_flagged()
    {
        var p = Make.Proc(sig: SignatureStatus.Unsigned);
        var a = Engine().Assess(Make.Input(p, listening: true, local: "0.0.0.0"));
        Assert.Contains(a.Findings, f => f.RuleId == "listen.exposed");
        // unsigned (25) + exposed listener (30) crosses the suspicious threshold: worth a human look
        Assert.Equal(Classification.Suspicious, a.Classification);
    }

    [Fact]
    public void Program_new_in_last_day_gets_small_bump()
    {
        var now = new DateTimeOffset(2026, 1, 10, 12, 0, 0, TimeSpan.Zero);
        var fresh = Engine().Assess(Make.Input(firstSeen: now.AddHours(-1)));
        var old = Engine().Assess(Make.Input(firstSeen: now.AddDays(-3)));
        Assert.Contains(fresh.Findings, f => f.RuleId == "process.new");
        Assert.DoesNotContain(old.Findings, f => f.RuleId == "process.new");
    }

    [Fact]
    public void Invalid_signature_alone_is_suspicious()
    {
        var a = Engine().Assess(Make.Input(Make.Proc(sig: SignatureStatus.Invalid)));
        Assert.Equal(Classification.Suspicious, a.Classification);
    }

    [Fact]
    public void ProgramData_root_is_suspicious_but_subfolder_is_not()
    {
        var root = Engine().Assess(Make.Input(Make.Proc(path: @"C:\ProgramData\updater.exe")));
        var sub = Engine().Assess(Make.Input(Make.Proc(path: @"C:\ProgramData\Vendor\updater.exe")));
        Assert.Contains(root.Findings, f => f.RuleId == "path.suspicious");
        Assert.DoesNotContain(sub.Findings, f => f.RuleId == "path.suspicious");
    }
}
