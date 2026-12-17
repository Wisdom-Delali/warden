using System.Net;
using Warden.Core.Lists;
using Warden.Core.Models;
using Warden.Core.Storage;
using Warden.Core.Threats;

namespace Warden.Core.Engine;

/// <summary>
/// Merges two views of the network into one list of connections:
///  * socket tables: what is open right now (owner PID, TCP state, listeners)
///  * ETW flows: byte counts, plus short-lived TCP and UDP flows the tables never show
/// and scores every connection. Not thread-safe: call <see cref="Tick"/> from one thread.
/// </summary>
public sealed class MonitorEngine
{
    private static readonly TimeSpan Retention = TimeSpan.FromMinutes(10);

    private readonly ISocketSource _sockets;
    private readonly ITrafficMonitor _traffic;
    private readonly IDnsCache _dns;
    private readonly IProcessResolver _processes;
    private readonly ThreatEngine _threats;
    private readonly ISeenStore _seen;
    private readonly IClock _clock;

    private readonly Dictionary<ConnectionKey, Tracked> _tracked = new();

    private sealed class Tracked
    {
        public required DateTimeOffset FirstSeen;
        public DateTimeOffset LastSeen;
        public ProcessIdentity? Process; // retained after the process exits
        public string? RemoteHost;
    }

    public MonitorEngine(
        ISocketSource sockets, ITrafficMonitor traffic, IDnsCache dns, IProcessResolver processes,
        ThreatEngine threats, ISeenStore seen, IClock? clock = null)
    {
        _sockets = sockets;
        _traffic = traffic;
        _dns = dns;
        _processes = processes;
        _threats = threats;
        _seen = seen;
        _clock = clock ?? SystemClock.Instance;
    }

    public MonitorSnapshot Tick()
    {
        var now = _clock.Now;
        var sockets = _sockets.GetSockets();
        var flows = _traffic.GetFlows();

        // Index flows so sockets can pick up their byte counts. Key without local address:
        // ETW reports the concrete local IP, the table can too, but the port + PID + remote is unique enough.
        var flowIndex = new Dictionary<(NetProtocol, int, int, string, int), FlowCounters>();
        foreach (var f in flows)
            flowIndex[(f.Protocol, f.Pid, f.LocalPort, Normalize(f.RemoteAddress).ToString(), f.RemotePort)] = f;

        var result = new List<ConnectionSnapshot>(sockets.Count + flows.Count);
        var usedFlows = new HashSet<(NetProtocol, int, int, string, int)>();

        foreach (var s in sockets)
        {
            if (s.Pid == 0) continue; // TIME_WAIT etc. belong to no process
            if (s.State is "TIME_WAIT" or "CLOSED" or "DELETE_TCB") continue;

            var remote = s.RemoteAddress is { } r && !IpClassifier.IsUnspecified(r) && s.State != "LISTEN" ? Normalize(r) : null;
            long sent = 0, recv = 0;
            if (remote is not null)
            {
                var fk = (s.Protocol, s.Pid, s.LocalPort, remote.ToString(), s.RemotePort);
                if (flowIndex.TryGetValue(fk, out var flow))
                {
                    sent = flow.BytesSent;
                    recv = flow.BytesReceived;
                    usedFlows.Add(fk);
                }
            }
            var key = new ConnectionKey(s.Protocol, s.Pid, s.LocalAddress.ToString(), s.LocalPort, remote?.ToString(), remote is null ? 0 : s.RemotePort);
            result.Add(Build(key, s.Protocol, s.LocalAddress, s.LocalPort, remote, s.RemotePort, remote is null ? "LISTEN" : s.State, true, sent, recv, now));
        }

        // Flows with no matching open socket: UDP traffic and TCP connections that already closed.
        foreach (var f in flows)
        {
            var remote = Normalize(f.RemoteAddress);
            var fk = (f.Protocol, f.Pid, f.LocalPort, remote.ToString(), f.RemotePort);
            if (usedFlows.Contains(fk) || f.Pid <= 0) continue;
            bool active = now - f.LastSeen < TimeSpan.FromSeconds(15);
            var key = new ConnectionKey(f.Protocol, f.Pid, "flow", f.LocalPort, remote.ToString(), f.RemotePort);
            var state = f.Protocol == NetProtocol.Udp ? (active ? "ACTIVE" : "IDLE") : "CLOSED";
            result.Add(Build(key, f.Protocol, IPAddress.Any, f.LocalPort, remote, f.RemotePort, state, active, f.BytesSent, f.BytesReceived, now, f.FirstSeen, f.LastSeen));
        }

        Prune(now);
        _traffic.Prune(Retention);

        return new MonitorSnapshot(now, result, _processes.GetAllServices(), ComputeStats(result), _traffic.IsRunning, _traffic.LastError);
    }

    private ConnectionSnapshot Build(
        ConnectionKey key, NetProtocol protocol, IPAddress local, int localPort, IPAddress? remote, int remotePort,
        string state, bool active, long sent, long recv, DateTimeOffset now,
        DateTimeOffset? flowFirst = null, DateTimeOffset? flowLast = null)
    {
        if (!_tracked.TryGetValue(key, out var t))
        {
            t = new Tracked { FirstSeen = flowFirst ?? now };
            _tracked[key] = t;
        }
        t.LastSeen = active ? now : (flowLast ?? t.LastSeen);

        // Resolve once per connection. PIDs get reused, and a connection never changes owner.
        t.Process ??= _processes.Resolve(key.Pid);
        if (remote is not null) t.RemoteHost ??= _dns.Lookup(remote);

        DateTimeOffset? processFirstSeen = t.Process.Path is { } path && remote is not null && !IpClassifier.IsLocal(remote)
            ? _seen.GetOrAddFirstSeen(path, now)
            : null;

        var threat = _threats.Assess(new ThreatInput(
            protocol, local, localPort, remote, remotePort, t.RemoteHost, t.Process, sent, recv, processFirstSeen, now));

        return new ConnectionSnapshot(key, protocol, local, localPort, remote, remotePort, t.RemoteHost, state, active,
            t.Process, sent, recv, t.FirstSeen, t.LastSeen, threat);
    }

    private void Prune(DateTimeOffset now)
    {
        List<ConnectionKey>? stale = null;
        foreach (var (k, v) in _tracked)
        {
            if (now - v.LastSeen > Retention) (stale ??= new()).Add(k);
        }
        if (stale is not null)
            foreach (var k in stale) _tracked.Remove(k);
    }

    private static MonitorStats ComputeStats(List<ConnectionSnapshot> list)
    {
        var outbound = list.Where(c => !c.IsListening).ToList();
        return new MonitorStats(
            ActiveConnections: outbound.Count(c => c.IsActive),
            ProcessesOnNetwork: outbound.Where(c => !IpClassifier.IsLocal(c.RemoteAddress)).Select(c => c.Process.Path ?? c.Process.Name).Distinct().Count(),
            HighRisk: list.Count(c => c.Threat.Level == RiskLevel.High),
            MediumRisk: list.Count(c => c.Threat.Level == RiskLevel.Medium),
            Unclassified: list.Count(c => c.Threat.Classification == Classification.Unclassified),
            Telemetry: list.Count(c => c.Threat.Classification == Classification.Telemetry),
            TotalBytesSent: list.Sum(c => c.BytesSent),
            TotalBytesReceived: list.Sum(c => c.BytesReceived));
    }

    private static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
}
