using System.Net;
using Warden.Core.Engine;
using Warden.Core.Export;
using Warden.Core.Models;

namespace Warden.Core.Tests;

internal static class Make
{
    public static ProcessIdentity Proc(string name = "app.exe", string? path = @"C:\Program Files\App\app.exe",
        SignatureStatus sig = SignatureStatus.Signed, int pid = 1234, params string[] services) =>
        new(pid, name, path, sig, sig == SignatureStatus.Signed ? "Vendor Inc" : null,
            services.Select(s => new ServiceInfo(s, s + " display", pid, true)).ToList());

    public static Threats.ThreatInput Input(
        ProcessIdentity? p = null, string remote = "93.184.216.34", int port = 443, string? host = "example.com",
        long sent = 0, long recv = 0, DateTimeOffset? firstSeen = null, bool listening = false, string local = "192.168.1.10") =>
        new(NetProtocol.Tcp, IPAddress.Parse(local), 50000, listening ? null : IPAddress.Parse(remote), listening ? 0 : port,
            listening ? null : host, p ?? Proc(), sent, recv, firstSeen, new DateTimeOffset(2026, 1, 10, 12, 0, 0, TimeSpan.Zero));
}

internal sealed class FakeSockets : ISocketSource
{
    public List<RawSocket> Sockets { get; } = new();
    public IReadOnlyList<RawSocket> GetSockets() => Sockets;
}

internal sealed class FakeTraffic : ITrafficMonitor
{
    public List<FlowCounters> Flows { get; } = new();
    public bool IsRunning => true;
    public string? LastError => null;
    public void Start() { }
    public IReadOnlyList<FlowCounters> GetFlows() => Flows;
    public void Prune(TimeSpan maxIdle) { }
    public void Dispose() { }
}

internal sealed class FakeResolver : IProcessResolver
{
    public Dictionary<int, ProcessIdentity> Map { get; } = new();
    public int Calls { get; private set; }
    public ProcessIdentity Resolve(int pid)
    {
        Calls++;
        return Map.TryGetValue(pid, out var p) ? p : ProcessIdentity.Unknown(pid);
    }
    public IReadOnlyList<ServiceInfo> GetAllServices() => Map.Values.SelectMany(p => p.Services).ToList();
}

internal sealed class FakeClock : IClock
{
    public DateTimeOffset Now { get; set; } = new(2026, 1, 10, 12, 0, 0, TimeSpan.Zero);
}

internal sealed class FakeHasher : IFileHasher
{
    public string? Sha256(string path) => "ab" + path.Length.ToString("x2", System.Globalization.CultureInfo.InvariantCulture);
}
