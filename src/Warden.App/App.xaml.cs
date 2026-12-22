using System.Windows;
using System.Windows.Threading;
using Warden.App.Services;
using Warden.App.ViewModels;
using Warden.Core.Engine;
using Warden.Core.Export;
using Warden.Core.Lists;
using Warden.Core.Storage;
using Warden.Core.Storage.Scan;
using Warden.Core.Threats;
using Warden.Core.Update;
using Warden.Windows;
using Warden.Windows.Update;
using Warden.Windows.Etw;
using Warden.Windows.FileSystem;
using Warden.Windows.Native;

namespace Warden.App;

public partial class App : Application
{
    /// <summary>Where releases are published. Forks must change this AND ship their own release key.</summary>
    public const string ReleaseRepository = "Wisdom-Delali/warden";
    private static readonly TimeSpan UpdateCheckInterval = TimeSpan.FromHours(6);

    private Mutex? _singleInstance;
    private UpdateService? _updates;
    private DispatcherTimer? _updateTimer;
    private bool _updateDialogOpen;
    private MonitorService? _monitor;
    private string _dataDir = "";

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Apply mode: this is the NEW exe, launched from the admin-only staging folder by the old one.
        if (e.Args.Length == 3 && e.Args[0] == UpdateInstaller.ApplyFlag)
        {
            Shutdown(RunApply(e.Args[1], e.Args[2]));
            return;
        }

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

        var security = new MainViewModel(_monitor, firewall, dialogs, lists, listsDir,
            new RulesViewModel(firewall, dialogs),
            new ExportViewModel(exporter, _monitor, exportsDir));

        // Storage: the scanner must never offer Warden's own files, so both its install
        // directory and its data directory are handed over as protected paths.
        var storageSettingsPath = Path.Combine(_dataDir, "storage-settings.json");
        var storage = new StorageViewModel(
            new WindowsFileActions(), dialogs,
            StorageSettings.Load(storageSettingsPath), storageSettingsPath,
            new[] { AppContext.BaseDirectory, _dataDir });

        var shell = new ShellViewModel(security, storage);

        var window = new MainWindow { DataContext = shell };
        MainWindow = window;
        window.Show();

        _monitor.Start();
        _ = security.Rules.RefreshCommand.ExecuteAsync(null);

        StartUpdateChecks(shell, updatedJustNow: e.Args.Contains(UpdateInstaller.UpdatedFlag));
    }

    // ------------------------------------------------------------------ updates

    private void StartUpdateChecks(ShellViewModel vm, bool updatedJustNow)
    {
        var version = UpdateService.VersionOf(typeof(App).Assembly);
        var http = new HttpClient(new SocketsHttpHandler { MaxAutomaticRedirections = 5 }) { Timeout = TimeSpan.FromMinutes(10) };
        // Generic user agent: GitHub requires one; it carries no machine or user identity.
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"Warden-Updater/{version}");
        _updates = new UpdateService(http, new UpdateOptions
        {
            Repository = ReleaseRepository,
            CurrentVersion = version,
            PublicKeyPem = ReleaseKey.Load(),
        });

        vm.VersionText = $"v{version}" + (updatedJustNow ? " (just updated)" : "");
        if (UpdateInstaller.IsInstallLocationUserWritable(AppContext.BaseDirectory))
            vm.InstallWarning = "Warden runs as admin from a folder normal users may be able to modify. Install it under C:\\Program Files\\Warden.";

        try { UpdateInstaller.Cleanup(UpdateInstaller.GetSecureUpdateRoot()); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        _ = CheckForUpdateAsync(vm);
        _updateTimer = new DispatcherTimer { Interval = UpdateCheckInterval };
        _updateTimer.Tick += (_, _) => _ = CheckForUpdateAsync(vm);
        _updateTimer.Start();
    }

    private async Task CheckForUpdateAsync(ShellViewModel vm)
    {
        if (_updates is null || _updateDialogOpen) return;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = await _updates.CheckAsync(cts.Token);

        vm.UpdateText = result.Status switch
        {
            UpdateStatus.UpToDate => "Up to date",
            UpdateStatus.DevelopmentBuild => "Development build: update checks off",
            UpdateStatus.NotConfigured => "Updates not configured (no release key in this build)",
            UpdateStatus.CheckFailed => "Update check failed (offline?): will retry",
            UpdateStatus.UpdateRequired => $"Update required: v{result.Latest!.Version}",
            _ => "",
        };

        if (!result.MustUpdate) return;
        _updateDialogOpen = true;
        var dialog = new Views.UpdateWindow(new UpdateViewModel(_updates, result.Latest!)) { Owner = MainWindow };
        dialog.ShowDialog();
    }

    private static int RunApply(string installDir, string pidText)
    {
        string? logFile = null;
        try { logFile = Path.Combine(UpdateInstaller.GetSecureUpdateRoot(), "update.log"); } catch (Exception) { }
        void Log(string m)
        {
            if (logFile is null) return;
            try { File.AppendAllText(logFile, $"{DateTimeOffset.Now:O} {m}{Environment.NewLine}"); } catch (IOException) { }
        }

        if (!int.TryParse(pidText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var pid))
        {
            Log("Invalid pid argument.");
            return 2;
        }
        return UpdateInstaller.Apply(installDir, pid, Log);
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
        _updateTimer?.Stop();
        _monitor?.Dispose(); // stops ETW sessions; a leaked kernel session would keep running after exit
        _singleInstance?.Dispose();
        base.OnExit(e);
    }
}
