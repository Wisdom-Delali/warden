using System.Net;

namespace Warden.Core.Models;

public enum NetProtocol { Tcp, Udp }

public enum SignatureStatus
{
    /// <summary>Could not be checked (protected process, file gone, access denied).</summary>
    Unknown,
    /// <summary>Embedded Authenticode signature that chains to a trusted root.</summary>
    Signed,
    /// <summary>Signed via a Windows security catalog (most built-in Windows binaries).</summary>
    CatalogSigned,
    Unsigned,
    /// <summary>A signature exists but is invalid, expired-untrusted, or tampered with. Treat as hostile.</summary>
    Invalid,
}

public enum RiskLevel { None, Low, Medium, High }

/// <summary>
/// What the engine believes about a connection. <see cref="Unclassified"/> means: no rule produced
/// a confident verdict either way. Those are exported for human (or Claude) review.
/// </summary>
public enum Classification
{
    Local,        // loopback / LAN / link-local traffic
    Listening,    // a socket accepting inbound connections
    Expected,     // signed binary, resolved hostname, nothing suspicious
    Telemetry,    // destination matches a known telemetry / analytics list
    Blocklisted,  // destination matches a user or malicious blocklist
    Suspicious,   // heuristics score above the suspicious threshold
    Unclassified, // the engine cannot tell. Review it.
}

public sealed record ServiceInfo(string Name, string DisplayName, int ProcessId, bool Running);

public sealed record ProcessIdentity(
    int Pid,
    string Name,
    string? Path,
    SignatureStatus Signature,
    string? Signer,
    IReadOnlyList<ServiceInfo> Services)
{
    public static ProcessIdentity Unknown(int pid) =>
        new(pid, pid == 4 ? "System" : $"pid {pid}", null, SignatureStatus.Unknown, null, Array.Empty<ServiceInfo>());

    public bool IsServiceHost => Services.Count > 0;
}

/// <summary>A socket as reported by the OS socket tables (point-in-time).</summary>
public sealed record RawSocket(
    NetProtocol Protocol,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress? RemoteAddress,
    int RemotePort,
    string State,
    int Pid)
{
    public bool IsListening => RemoteAddress is null || State == "LISTEN";
}

/// <summary>Cumulative traffic counters for one flow, observed via ETW since monitoring started.</summary>
public sealed record FlowCounters(
    NetProtocol Protocol,
    int Pid,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort,
    long BytesSent,
    long BytesReceived,
    DateTimeOffset FirstSeen,
    DateTimeOffset LastSeen);

public readonly record struct ConnectionKey(
    NetProtocol Protocol,
    int Pid,
    string LocalAddress,
    int LocalPort,
    string? RemoteAddress,
    int RemotePort);

public sealed record Finding(string RuleId, int Weight, string Description);

public sealed record ThreatAssessment(int Score, RiskLevel Level, Classification Classification, IReadOnlyList<Finding> Findings)
{
    public string Summary => Findings.Count == 0 ? "—" : string.Join("; ", Findings.Select(f => f.Description));
}

public sealed record ConnectionSnapshot(
    ConnectionKey Key,
    NetProtocol Protocol,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress? RemoteAddress,
    int RemotePort,
    string? RemoteHost,
    string State,
    bool IsActive,
    ProcessIdentity Process,
    long BytesSent,
    long BytesReceived,
    DateTimeOffset FirstSeen,
    DateTimeOffset LastSeen,
    ThreatAssessment Threat)
{
    public bool IsListening => RemoteAddress is null;
    public string RemoteDisplay => RemoteAddress is null ? "*" : $"{RemoteHost ?? RemoteAddress.ToString()}";
    public string RemoteEndpoint => RemoteAddress is null ? $"*:{LocalPort}" : FormatEndpoint(RemoteAddress, RemotePort);

    public static string FormatEndpoint(IPAddress ip, int port) =>
        ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{ip}]:{port}" : $"{ip}:{port}";
}

public sealed record MonitorStats(
    int ActiveConnections,
    int ProcessesOnNetwork,
    int HighRisk,
    int MediumRisk,
    int Unclassified,
    int Telemetry,
    long TotalBytesSent,
    long TotalBytesReceived);

public sealed record MonitorSnapshot(
    DateTimeOffset Timestamp,
    IReadOnlyList<ConnectionSnapshot> Connections,
    IReadOnlyList<ServiceInfo> Services,
    MonitorStats Stats,
    bool TrafficMonitorRunning,
    string? TrafficMonitorError);
