using System.Collections.Concurrent;
using Warden.Core.Models;
using Warden.Core.Storage;

namespace Warden.Core.Engine;

/// <summary>
/// Runs the engine on a dedicated background loop. Mutations of engine state (e.g. adding to the
/// allowlist) are queued with <see cref="Enqueue"/> and applied on the loop thread, so the engine
/// itself never needs locking.
/// </summary>
public sealed class MonitorService : IDisposable
{
    private readonly MonitorEngine _engine;
    private readonly ITrafficMonitor _traffic;
    private readonly ISeenStore _seen;
    private readonly TimeSpan _interval;
    private readonly ConcurrentQueue<Action> _pending = new();
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;

    public MonitorService(MonitorEngine engine, ITrafficMonitor traffic, ISeenStore seen, TimeSpan interval)
    {
        _engine = engine;
        _traffic = traffic;
        _seen = seen;
        _interval = interval;
    }

    /// <summary>Raised on the background thread. Handlers must marshal to the UI themselves.</summary>
    public event Action<MonitorSnapshot>? SnapshotReady;
    public event Action<Exception>? TickFailed;

    public MonitorSnapshot? Latest { get; private set; }

    public void Start()
    {
        _traffic.Start();
        _loop = Task.Run(LoopAsync);
    }

    public void Enqueue(Action action) => _pending.Enqueue(action);

    private async Task LoopAsync()
    {
        using var timer = new PeriodicTimer(_interval);
        int ticks = 0;
        try
        {
            do
            {
                while (_pending.TryDequeue(out var action))
                {
                    try { action(); } catch (Exception ex) { TickFailed?.Invoke(ex); }
                }

                try
                {
                    var snapshot = _engine.Tick();
                    Latest = snapshot;
                    SnapshotReady?.Invoke(snapshot);
                }
                catch (Exception ex)
                {
                    // One bad tick (e.g. a transient Win32 error) must never kill monitoring.
                    TickFailed?.Invoke(ex);
                }

                if (++ticks % 30 == 0) TryFlush();
            }
            while (await timer.WaitForNextTickAsync(_cts.Token).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void TryFlush()
    {
        try { _seen.Flush(); } catch (IOException ex) { TickFailed?.Invoke(ex); }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _loop?.Wait(TimeSpan.FromSeconds(3)); } catch (AggregateException) { }
        TryFlush();
        _traffic.Dispose();
        _cts.Dispose();
    }
}
