using System.Windows;
using System.Windows.Threading;
using Warden.App.Services;
using Warden.App.ViewModels;
using Warden.Core.Engine;
using Warden.Core.Export;
using Warden.Core.Lists;
using Warden.Core.Storage;
using Warden.Core.Threats;
using Warden.Windows;
using Warden.Windows.Etw;
using Warden.Windows.Native;

namespace Warden.App;

public partial class App : Application
{
    private Mutex? _singleInstance;
    private MonitorService? _monitor;
    private string _dataDir = "";

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Two instances would fight over the single system-wide kernel ETW session.
        _singleInstance = new Mutex(true, @"Global\Warden.NetworkMonitor.SingleInstance", out bool first);
        if (!first)
        {
            MessageBox.Show("Warden is already running.", "Warden", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }

        DispatcherUnhandledException += OnUnhandled;

        // ---- composition root (manual DI: a handful of objects doesn't justify a container)
        _dataDir = SafeFile.EnsureDirectory(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Warden"));
        var listsDir = SafeFile.EnsureDirectory(Path.Combine(_dataDir, "lists"));
        var exportsDir = SafeFile.EnsureDirectory(Path.Combine(_dataDir, "exports"));

        var lists = ListLoader.Load(listsDir);
        var dns = new DnsMap();
        var traffic = new EtwTrafficMonitor(dns);
        var resolver = new WindowsProcessResolver(new SignatureVerifier());
        var seen = new JsonSeenStore(Path.Combine(_dataDir, "seen-processes.json"));
        var engine = new MonitorEngine(new SocketTables(), traffic, dns, resolver, new ThreatEngine(lists), seen);
        _monitor = new MonitorService(engine, traffic, seen, TimeSpan.FromSeconds(2));

        var dialogs = new Dialogs();
        var firewall = new WindowsFirewallManager();
        var exporter = new UnclassifiedExporter(new FileHasher(), Redactor.ForCurrentUser());

        var vm = new MainViewModel(_monitor, firewall, dialogs, lists, listsDir,
            new RulesViewModel(firewall, dialogs),
            new ExportViewModel(exporter, _monitor, exportsDir));

        var window = new MainWindow { DataContext = vm };
        MainWindow = window;
        window.Show();

        _monitor.Start();
        _ = vm.Rules.RefreshCommand.ExecuteAsync(null);
    }

    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        try
        {
            SafeFile.AppendLine(Path.Combine(_dataDir, "error.log"), $"{DateTimeOffset.Now:O} {e.Exception}");
        }
        catch
        {
            // Logging must never throw from the crash handler.
        }
        MessageBox.Show(e.Exception.Message, "Warden error", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _monitor?.Dispose(); // stops ETW sessions; a leaked kernel session would keep running after exit
        _singleInstance?.Dispose();
        base.OnExit(e);
    }
}
