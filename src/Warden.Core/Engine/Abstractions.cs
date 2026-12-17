using System.Net;
using Warden.Core.Models;

namespace Warden.Core.Engine;

/// <summary>Point-in-time view of the OS socket tables.</summary>
public interface ISocketSource
{
    IReadOnlyList<RawSocket> GetSockets();
}

/// <summary>Byte-level flow accounting (ETW on Windows). Catches short-lived and UDP flows the socket tables miss.</summary>
public interface ITrafficMonitor : IDisposable
{
    bool IsRunning { get; }
    string? LastError { get; }
    void Start();
    IReadOnlyList<FlowCounters> GetFlows();
    /// <summary>Drop flows idle for longer than <paramref name="maxIdle"/> to bound memory.</summary>
    void Prune(TimeSpan maxIdle);
}

/// <summary>IP → hostname, learned passively from DNS resolutions on this machine (no lookups are made).</summary>
public interface IDnsCache
{
    string? Lookup(IPAddress address);
}

public interface IProcessResolver
{
    ProcessIdentity Resolve(int pid);
    IReadOnlyList<ServiceInfo> GetAllServices();
}

public interface IClock
{
    DateTimeOffset Now { get; }
}

public sealed class SystemClock : IClock
{
    public static readonly SystemClock Instance = new();
    public DateTimeOffset Now => DateTimeOffset.Now;
}

public sealed class NullTrafficMonitor : ITrafficMonitor
{
    public bool IsRunning => false;
    public string? LastError => "Traffic monitoring disabled";
    public void Start() { }
    public IReadOnlyList<FlowCounters> GetFlows() => Array.Empty<FlowCounters>();
    public void Prune(TimeSpan maxIdle) { }
    public void Dispose() { }
}

public sealed class NullDnsCache : IDnsCache
{
    public string? Lookup(IPAddress address) => null;
}
