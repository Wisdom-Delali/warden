using System.Collections.Concurrent;
using System.Diagnostics;
using Warden.Core.Engine;
using Warden.Core.Models;
using Warden.Windows.Native;

namespace Warden.Windows;

public sealed class WindowsProcessResolver : IProcessResolver
{
    private static readonly TimeSpan ServiceRefresh = TimeSpan.FromSeconds(10);

    private readonly SignatureVerifier _signatures;
    private readonly ConcurrentDictionary<(int Pid, long Created), (string Name, string? Path, SignatureStatus Sig, string? Signer)> _cache = new();
    private readonly object _svcGate = new();
    private IReadOnlyList<ServiceInfo> _services = Array.Empty<ServiceInfo>();
    private ILookup<int, ServiceInfo> _servicesByPid = Array.Empty<ServiceInfo>().ToLookup(s => s.ProcessId);
    private DateTime _servicesAt = DateTime.MinValue;

    public WindowsProcessResolver(SignatureVerifier signatures) => _signatures = signatures;

    public ProcessIdentity Resolve(int pid)
    {
        RefreshServicesIfStale();
        if (pid == 0) return ProcessIdentity.Unknown(0) with { Name = "System Idle" };
        if (pid == 4) return new ProcessIdentity(4, "System", null, SignatureStatus.CatalogSigned, "Windows kernel", Array.Empty<ServiceInfo>());

        var (path, created) = ProcessInfo.Query(pid);
        var basic = _cache.GetOrAdd((pid, created), _ =>
        {
            string name = path is not null ? Path.GetFileName(path) : FallbackName(pid);
            var (sig, signer) = path is not null ? _signatures.Verify(path) : (SignatureStatus.Unknown, null);
            return (name, path, sig, signer);
        });

        IReadOnlyList<ServiceInfo> services;
        lock (_svcGate) services = _servicesByPid[pid].Where(s => s.Running).ToList();

        return new ProcessIdentity(pid, basic.Name, basic.Path, basic.Sig, basic.Signer, services);
    }

    public IReadOnlyList<ServiceInfo> GetAllServices()
    {
        RefreshServicesIfStale();
        lock (_svcGate) return _services;
    }

    private void RefreshServicesIfStale()
    {
        lock (_svcGate)
        {
            if (DateTime.UtcNow - _servicesAt < ServiceRefresh) return;
            _servicesAt = DateTime.UtcNow;
        }
        try
        {
            var all = ServiceEnumerator.Enumerate();
            lock (_svcGate)
            {
                _services = all;
                _servicesByPid = all.Where(s => s.ProcessId > 0).ToLookup(s => s.ProcessId);
            }
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // Keep the previous list; service attribution degrades gracefully rather than failing the tick.
        }
    }

    private static string FallbackName(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName + ".exe";
        }
        catch (ArgumentException)
        {
            return $"pid {pid} (exited)";
        }
        catch (InvalidOperationException)
        {
            return $"pid {pid}";
        }
    }
}
