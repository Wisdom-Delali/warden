using System.Net;
using Warden.Core.Models;

namespace Warden.Core.Engine;

/// <summary>
/// Thread-safe byte accounting. ETW callbacks call <see cref="Add"/> at high frequency from the
/// event thread; the UI tick reads a copy via <see cref="Snapshot"/>.
/// </summary>
public sealed class FlowTable
{
    private const int MaxFlows = 20_000;
    private readonly object _gate = new();
    private readonly Dictionary<(NetProtocol, int, int, IPAddress, int), Entry> _flows = new();

    private sealed class Entry
    {
        public long Sent, Received;
        public DateTimeOffset First, Last;
    }

    public void Add(NetProtocol protocol, int pid, int localPort, IPAddress remote, int remotePort, long bytes, bool outbound, DateTimeOffset at)
    {
        if (remote.IsIPv4MappedToIPv6) remote = remote.MapToIPv4();
        var key = (protocol, pid, localPort, remote, remotePort);
        lock (_gate)
        {
            if (!_flows.TryGetValue(key, out var e))
            {
                if (_flows.Count >= MaxFlows) return; // backpressure: a flood of flows must not exhaust memory
                e = new Entry { First = at };
                _flows[key] = e;
            }
            if (outbound) e.Sent += bytes; else e.Received += bytes;
            e.Last = at;
        }
    }

    public IReadOnlyList<FlowCounters> Snapshot()
    {
        lock (_gate)
        {
            return _flows.Select(kv => new FlowCounters(kv.Key.Item1, kv.Key.Item2, kv.Key.Item3, kv.Key.Item4, kv.Key.Item5,
                kv.Value.Sent, kv.Value.Received, kv.Value.First, kv.Value.Last)).ToList();
        }
    }

    public void Prune(TimeSpan maxIdle, DateTimeOffset now)
    {
        lock (_gate)
        {
            foreach (var k in _flows.Where(kv => now - kv.Value.Last > maxIdle).Select(kv => kv.Key).ToList())
                _flows.Remove(k);
        }
    }
}
