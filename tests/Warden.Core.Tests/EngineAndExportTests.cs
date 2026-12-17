using System.Net;
using System.Text.Json;
using Warden.Core.Engine;
using Warden.Core.Export;
using Warden.Core.Models;
using Warden.Core.Storage;
using Warden.Core.Threats;
using Xunit;

namespace Warden.Core.Tests;

public class MonitorEngineTests
{
    private readonly FakeSockets _sockets = new();
    private readonly FakeTraffic _traffic = new();
    private readonly FakeResolver _resolver = new();
    private readonly DnsMap _dns = new();
    private readonly FakeClock _clock = new();

    private MonitorEngine Engine() =>
        new(_sockets, _traffic, _dns, _resolver, new ThreatEngine(ThreatLists.Empty()), new InMemorySeenStore(), _clock);

    [Fact]
    public void Merges_flow_bytes_into_open_socket()
    {
        _resolver.Map[100] = Make.Proc(pid: 100);
        _sockets.Sockets.Add(new RawSocket(NetProtocol.Tcp, IPAddress.Parse("192.168.1.10"), 50001, IPAddress.Parse("93.184.216.34"), 443, "ESTABLISHED", 100));
        _traffic.Flows.Add(new FlowCounters(NetProtocol.Tcp, 100, 50001, IPAddress.Parse("93.184.216.34"), 443, 1000, 5000, _clock.Now, _clock.Now));
        _dns.Record("example.com", new[] { IPAddress.Parse("93.184.216.34") }, _clock.Now);

        var snap = Engine().Tick();

        var c = Assert.Single(snap.Connections);
        Assert.Equal(1000, c.BytesSent);
        Assert.Equal(5000, c.BytesReceived);
        Assert.Equal("example.com", c.RemoteHost);
        Assert.True(c.IsActive);
    }

    [Fact]
    public void Flow_without_socket_appears_as_closed_or_udp()
    {
        _resolver.Map[100] = Make.Proc(pid: 100);
        _traffic.Flows.Add(new FlowCounters(NetProtocol.Udp, 100, 5353, IPAddress.Parse("8.8.8.8"), 53, 60, 120, _clock.Now, _clock.Now));
        _traffic.Flows.Add(new FlowCounters(NetProtocol.Tcp, 100, 50002, IPAddress.Parse("1.1.1.1"), 443, 10, 10, _clock.Now.AddMinutes(-2), _clock.Now.AddMinutes(-1)));

        var snap = Engine().Tick();

        Assert.Equal(2, snap.Connections.Count);
        Assert.Contains(snap.Connections, c => c.Protocol == NetProtocol.Udp && c.State == "ACTIVE");
        Assert.Contains(snap.Connections, c => c.Protocol == NetProtocol.Tcp && c.State == "CLOSED" && !c.IsActive);
    }

    [Fact]
    public void Skips_pid0_and_time_wait()
    {
        _sockets.Sockets.Add(new RawSocket(NetProtocol.Tcp, IPAddress.Any, 1, IPAddress.Parse("1.1.1.1"), 443, "TIME_WAIT", 0));
        _sockets.Sockets.Add(new RawSocket(NetProtocol.Tcp, IPAddress.Any, 1, IPAddress.Parse("1.1.1.1"), 443, "TIME_WAIT", 55));
        Assert.Empty(Engine().Tick().Connections);
    }

    [Fact]
    public void Process_identity_is_resolved_once_per_connection()
    {
        _resolver.Map[100] = Make.Proc(pid: 100);
        _sockets.Sockets.Add(new RawSocket(NetProtocol.Tcp, IPAddress.Parse("192.168.1.10"), 50001, IPAddress.Parse("93.184.216.34"), 443, "ESTABLISHED", 100));
        var engine = Engine();
        engine.Tick();
        engine.Tick();
        engine.Tick();
        Assert.Equal(1, _resolver.Calls);
    }

    [Fact]
    public void Listener_is_reported_with_null_remote()
    {
        _resolver.Map[7] = Make.Proc(pid: 7, sig: SignatureStatus.Unsigned);
        _sockets.Sockets.Add(new RawSocket(NetProtocol.Tcp, IPAddress.Any, 8080, null, 0, "LISTEN", 7));
        var c = Assert.Single(Engine().Tick().Connections);
        Assert.True(c.IsListening);
        Assert.Contains(c.Threat.Findings, f => f.RuleId == "listen.exposed");
    }
}

public class ExportTests
{
    private static ConnectionSnapshot Conn(string ip, int localPort, string? host, ProcessIdentity p, Classification cls = Classification.Unclassified, int score = 10)
    {
        var addr = IPAddress.Parse(ip);
        var key = new ConnectionKey(NetProtocol.Tcp, p.Pid, "0.0.0.0", localPort, ip, 443);
        var threat = new ThreatAssessment(score, RiskLevel.None, cls, new[] { new Finding("dns.none", 10, "raw ip") });
        var t = new DateTimeOffset(2026, 1, 10, 12, 0, 0, TimeSpan.Zero);
        return new ConnectionSnapshot(key, NetProtocol.Tcp, IPAddress.Any, localPort, addr, 443, host, "ESTABLISHED", true, p, 100, 50, t, t, threat);
    }

    private static readonly ProcessIdentity Proc =
        Make.Proc("tool.exe", @"C:\Users\alice\AppData\Roaming\Tool\tool.exe", SignatureStatus.Unsigned, 9, "SvcA");

    private static UnclassifiedExporter Exporter() => new(new FakeHasher(), new Redactor(@"C:\Users\alice", "alice"));

    [Fact]
    public void Deduplicates_by_program_and_destination_across_local_ports()
    {
        var conns = new[]
        {
            Conn("203.0.113.5", 50001, null, Proc),
            Conn("203.0.113.5", 50002, null, Proc),
            Conn("203.0.113.9", 50003, null, Proc),
            Conn("203.0.113.10", 50004, "ok.example", Proc, Classification.Expected),
        };
        var doc = Exporter().BuildDocument(conns, new ExportOptions(), DateTimeOffset.Now);
        Assert.Equal(2, doc.Entries.Count);
        var merged = doc.Entries.Single(e => e.Destination.Ip == "203.0.113.5");
        Assert.Equal(2, merged.Occurrences);
        Assert.Equal(200, merged.BytesSent);
    }

    [Fact]
    public void Redacts_user_profile_and_includes_hash_and_services()
    {
        var doc = Exporter().BuildDocument(new[] { Conn("203.0.113.5", 1, null, Proc) }, new ExportOptions(), DateTimeOffset.Now);
        var e = Assert.Single(doc.Entries);
        Assert.Equal(@"%USERPROFILE%\AppData\Roaming\Tool\tool.exe", e.Process.Path);
        Assert.NotNull(e.Process.Sha256);
        Assert.Equal("SvcA", Assert.Single(e.Process.Services).Name);
        Assert.DoesNotContain("alice", JsonSerializer.Serialize(doc), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Suspicious_included_only_when_requested()
    {
        var conns = new[] { Conn("203.0.113.5", 1, null, Proc, Classification.Suspicious, 70) };
        Assert.Single(Exporter().BuildDocument(conns, new ExportOptions { IncludeSuspicious = true }, DateTimeOffset.Now).Entries);
        Assert.Empty(Exporter().BuildDocument(conns, new ExportOptions { IncludeSuspicious = false }, DateTimeOffset.Now).Entries);
    }

    [Fact]
    public void Writes_snapshot_and_claude_guide_and_autolog_dedupes_per_day()
    {
        var dir = Path.Combine(Path.GetTempPath(), "warden-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var exporter = Exporter();
            var now = new DateTimeOffset(2026, 1, 10, 12, 0, 0, TimeSpan.Zero);
            var conns = new[] { Conn("203.0.113.5", 1, null, Proc) };

            var path = exporter.WriteSnapshot(dir, conns, new ExportOptions(), now);
            using (var json = JsonDocument.Parse(File.ReadAllText(path)))
                Assert.Equal(UnclassifiedExporter.SchemaId, json.RootElement.GetProperty("schema").GetString());
            Assert.True(File.Exists(Path.Combine(dir, "CLAUDE.md")));

            var log = new UnclassifiedAutoLogger(exporter, dir);
            Assert.Equal(1, log.Append(conns, new ExportOptions(), now));
            Assert.Equal(0, log.Append(conns, new ExportOptions(), now.AddMinutes(5)));
            Assert.Equal(1, log.Append(conns, new ExportOptions(), now.AddDays(1)));
            Assert.Single(File.ReadAllLines(Path.Combine(dir, "unclassified-log-2026-01-10.jsonl")));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Safe_file_refuses_symlinked_target()
    {
        var dir = Path.Combine(Path.GetTempPath(), "warden-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var outside = Path.Combine(dir, "outside.txt");
            File.WriteAllText(outside, "original");
            var link = Path.Combine(dir, "log.jsonl");
            File.CreateSymbolicLink(link, outside);

            Assert.Throws<IOException>(() => SafeFile.AppendLine(link, "attacker-controlled write"));
            Assert.Equal("original", File.ReadAllText(outside));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}

public class FlowTableTests
{
    [Fact]
    public void Accumulates_and_prunes()
    {
        var t = new FlowTable();
        var now = DateTimeOffset.Now;
        t.Add(NetProtocol.Tcp, 1, 5000, IPAddress.Parse("::ffff:1.2.3.4"), 443, 100, true, now);
        t.Add(NetProtocol.Tcp, 1, 5000, IPAddress.Parse("1.2.3.4"), 443, 40, false, now);
        var f = Assert.Single(t.Snapshot());
        Assert.Equal(100, f.BytesSent);
        Assert.Equal(40, f.BytesReceived);
        t.Prune(TimeSpan.FromMinutes(1), now.AddMinutes(5));
        Assert.Empty(t.Snapshot());
    }
}
