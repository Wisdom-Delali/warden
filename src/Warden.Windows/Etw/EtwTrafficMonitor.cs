using System.Net;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using Warden.Core.Engine;
using Warden.Core.Models;

namespace Warden.Windows.Etw;

/// <summary>
/// Real-time ETW consumer for:
///  * kernel TCP/IP events → per-flow byte counts, including connections too short-lived to
///    ever appear in a polled socket table
///  * Microsoft-Windows-DNS-Client → passive IP→hostname mapping
/// Requires administrator rights. Note: only one "NT Kernel Logger" session can exist system-wide;
/// starting ours takes over from any other tool currently using it (e.g. some profilers).
/// </summary>
public sealed class EtwTrafficMonitor : ITrafficMonitor
{
    private const string DnsSessionName = "Warden-DnsClient";
    private const int DnsQueryCompletedEventId = 3008;

    private readonly FlowTable _flows = new();
    private readonly DnsMap _dns;
    private TraceEventSession? _kernel;
    private TraceEventSession? _dnsSession;
    private volatile bool _running;
    private volatile string? _error;

    public EtwTrafficMonitor(DnsMap dns) => _dns = dns;

    public bool IsRunning => _running;
    public string? LastError => _error;

    public void Start()
    {
        if (TraceEventSession.IsElevated() != true)
        {
            _error = "Not running as administrator: byte counts and DNS names are unavailable.";
            return;
        }

        try
        {
            StartKernel();
            _running = true;
        }
        catch (Exception ex)
        {
            _error = $"Kernel network tracing failed: {ex.Message}";
        }

        try
        {
            StartDns();
        }
        catch (Exception ex)
        {
            _error = (_error is null ? "" : _error + " ") + $"DNS tracing failed: {ex.Message}";
        }
    }

    private void StartKernel()
    {
        _kernel = new TraceEventSession(KernelTraceEventParser.KernelSessionName) { StopOnDispose = true };
        _kernel.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
        var k = _kernel.Source.Kernel;

        // In kernel TCP/IP events saddr/sport are always local and daddr/dport always remote.
        // The ETW header PID is unreliable for receive events (logged in arbitrary DPC context); TraceEvent's
        // FixupData overrides on these event classes replace it with the payload PID, so ProcessID is correct.
        k.TcpIpSend += d => Add(NetProtocol.Tcp, d.ProcessID, d.sport, d.daddr, d.dport, d.size, true, d.TimeStamp);
        k.TcpIpRecv += d => Add(NetProtocol.Tcp, d.ProcessID, d.sport, d.daddr, d.dport, d.size, false, d.TimeStamp);
        k.TcpIpSendIPV6 += d => Add(NetProtocol.Tcp, d.ProcessID, d.sport, d.daddr, d.dport, d.size, true, d.TimeStamp);
        k.TcpIpRecvIPV6 += d => Add(NetProtocol.Tcp, d.ProcessID, d.sport, d.daddr, d.dport, d.size, false, d.TimeStamp);
        k.UdpIpSend += d => Add(NetProtocol.Udp, d.ProcessID, d.sport, d.daddr, d.dport, d.size, true, d.TimeStamp);
        k.UdpIpRecv += d => Add(NetProtocol.Udp, d.ProcessID, d.sport, d.daddr, d.dport, d.size, false, d.TimeStamp);
        k.UdpIpSendIPV6 += d => Add(NetProtocol.Udp, d.ProcessID, d.sport, d.daddr, d.dport, d.size, true, d.TimeStamp);
        k.UdpIpRecvIPV6 += d => Add(NetProtocol.Udp, d.ProcessID, d.sport, d.daddr, d.dport, d.size, false, d.TimeStamp);

        StartPump(_kernel, "Warden ETW kernel");
    }

    private void StartDns()
    {
        _dnsSession = new TraceEventSession(DnsSessionName) { StopOnDispose = true };
        _dnsSession.EnableProvider("Microsoft-Windows-DNS-Client");
        _dnsSession.Source.Dynamic.All += OnDnsEvent;
        StartPump(_dnsSession, "Warden ETW dns");
    }

    private void StartPump(TraceEventSession session, string name)
    {
        var t = new Thread(() =>
        {
            try { session.Source.Process(); }
            catch (Exception ex) { _error = $"{name} stopped: {ex.Message}"; _running = false; }
        })
        { IsBackground = true, Name = name };
        t.Start();
    }

    private void Add(NetProtocol protocol, int pid, int localPort, IPAddress? remote, int remotePort, int size, bool outbound, DateTime ts)
    {
        if (remote is null || pid <= 0 || size <= 0) return;
        _flows.Add(protocol, pid, localPort, remote, remotePort, size, outbound, new DateTimeOffset(ts));
    }

    private void OnDnsEvent(TraceEvent e)
    {
        if ((int)e.ID != DnsQueryCompletedEventId) return;
        try
        {
            if (e.PayloadByName("QueryStatus") is { } status && Convert.ToInt64(status, System.Globalization.CultureInfo.InvariantCulture) != 0) return;
            var name = e.PayloadByName("QueryName") as string;
            var results = e.PayloadByName("QueryResults") as string;
            if (name is null) return;
            _dns.Record(name, DnsMap.ParseQueryResults(results), new DateTimeOffset(e.TimeStamp));
        }
        catch (Exception)
        {
            // Malformed or unexpected payload version: skip the event, never crash the pump thread.
        }
    }

    public IReadOnlyList<FlowCounters> GetFlows() => _flows.Snapshot();

    public void Prune(TimeSpan maxIdle) => _flows.Prune(maxIdle, DateTimeOffset.Now);

    public void Dispose()
    {
        _running = false;
        _kernel?.Dispose();
        _dnsSession?.Dispose();
    }
}
