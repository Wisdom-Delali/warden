using System.Net;
using Warden.Core.Engine;
using Warden.Core.Firewall;
using Warden.Core.Lists;
using Xunit;

namespace Warden.Core.Tests;

public class HostListTests
{
    [Fact]
    public void Parses_hosts_format_plain_domains_comments_and_cidrs()
    {
        var list = new HostList("t");
        var added = list.Load(new StringReader("""
            # comment
            0.0.0.0 ads.example.com tracker.example.net
            127.0.0.1 localhost
            plain.example.org   # trailing comment
            10.66.0.0/16
            203.0.113.7
            *.wild.example
            bad domain!
            """));
        Assert.Equal(6, added);
        Assert.True(list.MatchesHost("ads.example.com"));
        Assert.True(list.MatchesHost("x.tracker.example.net"));
        Assert.True(list.MatchesHost("PLAIN.example.org."));
        Assert.True(list.MatchesHost("a.b.wild.example"));
        Assert.False(list.MatchesHost("localhost"));
        Assert.False(list.MatchesHost("example.com"));
        Assert.True(list.MatchesAddress(IPAddress.Parse("10.66.200.1")));
        Assert.True(list.MatchesAddress(IPAddress.Parse("::ffff:203.0.113.7")));
        Assert.False(list.MatchesAddress(IPAddress.Parse("10.67.0.1")));
    }

    [Fact]
    public void Suffix_match_does_not_match_partial_labels()
    {
        var list = new HostList("t");
        list.AddDomain("evil.com");
        Assert.False(list.MatchesHost("notevil.com"));
        Assert.True(list.MatchesHost("very.evil.com"));
    }

    [Fact]
    public void Embedded_telemetry_list_loads()
    {
        var lists = ListLoader.Load(null);
        Assert.True(lists.Telemetry.Count > 20);
        Assert.True(lists.Telemetry.MatchesHost("v10.events.data.microsoft.com"));
    }

    [Theory]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.20.0.1", true)]
    [InlineData("172.32.0.1", false)]
    [InlineData("8.8.8.8", false)]
    [InlineData("::1", true)]
    [InlineData("fe80::1", true)]
    [InlineData("2606:4700::1111", false)]
    [InlineData("::ffff:192.168.0.5", true)]
    public void Ip_locality(string ip, bool local) => Assert.Equal(local, IpClassifier.IsLocal(IPAddress.Parse(ip)));
}

public class DnsMapTests
{
    [Fact]
    public void Parses_query_results_skipping_cnames_and_unmapping_v4()
    {
        var ips = DnsMap.ParseQueryResults("type:  5 edge.example.net;::ffff:93.184.216.34;2606:2800:220:1::1;");
        Assert.Equal(2, ips.Count);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), ips[0]);
    }

    [Fact]
    public void Records_and_looks_up_normalized()
    {
        var map = new DnsMap();
        map.Record("WWW.Example.com.", new[] { IPAddress.Parse("93.184.216.34") }, DateTimeOffset.Now);
        Assert.Equal("www.example.com", map.Lookup(IPAddress.Parse("::ffff:93.184.216.34")));
    }
}

public class FirewallRuleSpecTests
{
    [Fact]
    public void Valid_program_block()
    {
        var spec = new FirewallRuleSpec { DisplayName = "Block app", ProgramPath = @"C:\Program Files\App\app.exe" };
        Assert.Empty(spec.Validate());
    }

    [Fact]
    public void Rule_matching_everything_is_rejected()
    {
        Assert.Contains(new FirewallRuleSpec { DisplayName = "All" }.Validate(), e => e.Contains("at least"));
    }

    [Fact]
    public void Ports_require_tcp_or_udp()
    {
        var spec = new FirewallRuleSpec { DisplayName = "x", RemotePorts = "443" };
        Assert.Contains(spec.Validate(), e => e.Contains("TCP or UDP"));
        Assert.Empty((spec with { Protocol = RuleProtocol.Tcp }).Validate());
    }

    [Theory]
    [InlineData("443")]
    [InlineData("80, 443,8000-8100")]
    public void Good_ports(string ports) => Assert.True(FirewallRuleSpec.TryParsePorts(ports, out _));

    [Theory]
    [InlineData("0")]
    [InlineData("70000")]
    [InlineData("100-50")]
    [InlineData("1-2-3")]
    [InlineData("abc")]
    [InlineData("+443")]
    public void Bad_ports(string ports) => Assert.False(FirewallRuleSpec.TryParsePorts(ports, out _));

    [Theory]
    [InlineData("1.2.3.4", true)]
    [InlineData("10.0.0.0/8, 2001:db8::/32", true)]
    [InlineData("1.2.3.999", false)]
    [InlineData("LocalSubnet", false)]
    public void Addresses(string value, bool ok) => Assert.Equal(ok, FirewallRuleSpec.TryParseAddresses(value, out _));

    [Theory]
    [InlineData(@"app.exe")]
    [InlineData(@"C:\a\..\Windows\evil.exe")]
    [InlineData("C:\\a\\\"x.exe")]
    [InlineData(@"\\server\share\x.exe")]
    public void Rejects_bad_program_paths(string path) =>
        Assert.NotEmpty(new FirewallRuleSpec { DisplayName = "x", ProgramPath = path }.Validate());

    [Fact]
    public void Rejects_service_name_injection() =>
        Assert.NotEmpty(new FirewallRuleSpec { DisplayName = "x", ServiceName = "svc\" & calc" }.Validate());

    [Fact]
    public void Normalizes_list_values() =>
        Assert.Equal("443,80", FirewallRuleSpec.NormalizeList(" 443 , 80,443 ,"));
}

public class FirewallSafetyTests
{
    [Theory]
    [InlineData("svchost.exe")]
    [InlineData("lsass.exe")]
    [InlineData("SVCHOST.EXE")]
    public void Refuses_blocking_critical_programs(string name) =>
        Assert.NotNull(FirewallSafety.CheckProgramBlock(name, @"C:\Windows\System32\" + name));

    [Fact]
    public void Allows_blocking_normal_programs() =>
        Assert.Null(FirewallSafety.CheckProgramBlock("app.exe", @"C:\Program Files\App\app.exe"));

    [Fact]
    public void Refuses_loopback() => Assert.NotNull(FirewallSafety.CheckAddressBlock(IPAddress.Loopback));
}

public class KnownServicesTests
{
    [Fact]
    public void Per_user_service_suffix_is_stripped()
    {
        Assert.NotNull(KnownServices.Lookup("CDPUserSvc_3f2a1"));
        Assert.True(KnownServices.IsDataCollector("DiagTrack"));
        Assert.False(KnownServices.IsDataCollector("wuauserv"));
        Assert.Null(KnownServices.Lookup("SomethingElse"));
    }
}
