using System.Diagnostics;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Warden.Core.Engine;
using Warden.Core.Export;
using Warden.Core.Models;

namespace Warden.App.ViewModels;

public sealed partial class ExportViewModel : ObservableObject
{
    private readonly UnclassifiedExporter _exporter;
    private readonly UnclassifiedAutoLogger _autoLogger;
    private readonly MonitorService _monitor;
    private volatile ExportOptions _options = new();
    private volatile bool _autoLogOn = true;
    private int _autoLogTick;

    public ExportViewModel(UnclassifiedExporter exporter, MonitorService monitor, string exportsDirectory)
    {
        _exporter = exporter;
        _monitor = monitor;
        ExportsDirectory = exportsDirectory;
        _autoLogger = new UnclassifiedAutoLogger(exporter, exportsDirectory);
    }

    public string ExportsDirectory { get; }
    public string ClaudeCommand => $"cd \"{ExportsDirectory}\"\nclaude \"Review the latest Warden export following CLAUDE.md\"";

    [ObservableProperty] private bool _includeSuspicious = true;
    [ObservableProperty] private bool _redact = true;
    [ObservableProperty] private bool _autoLog = true;
    [ObservableProperty] private string _lastExport = "None yet";
    [ObservableProperty] private int _autoLoggedCount;
    [ObservableProperty] private string _message = "";

    partial void OnIncludeSuspiciousChanged(bool value) => _options = _options with { IncludeSuspicious = value };
    partial void OnRedactChanged(bool value) => _options = _options with { Redact = value };
    partial void OnAutoLogChanged(bool value) => _autoLogOn = value;

    /// <summary>Called on the monitor thread. Appends new unclassified pairs to the daily log.</summary>
    public void OnSnapshotBackground(MonitorSnapshot snapshot)
    {
        if (!_autoLogOn) return;
        // Every ~10s is plenty and keeps hashing cost off most ticks.
        if (Interlocked.Increment(ref _autoLogTick) % 5 != 0) return;
        try
        {
            int n = _autoLogger.Append(snapshot.Connections, _options, snapshot.Timestamp);
            if (n > 0) Application.Current?.Dispatcher.InvokeAsync(() => AutoLoggedCount += n);
        }
        catch (IOException ex)
        {
            Application.Current?.Dispatcher.InvokeAsync(() => Message = $"Auto-log failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task ExportNow()
    {
        if (_monitor.Latest is not { } snap)
        {
            Message = "No data yet. Wait a few seconds.";
            return;
        }
        try
        {
            var options = _options;
            var path = await Task.Run(() => _exporter.WriteSnapshot(ExportsDirectory, snap.Connections, options, DateTimeOffset.Now));
            var count = snap.Connections.Count(c => UnclassifiedExporter.ShouldExport(c, options));
            LastExport = path;
            Message = $"Exported {count} connections (de-duplicated in the file).";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Message = $"Export failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private void OpenFolder()
    {
        Process.Start(new ProcessStartInfo("explorer.exe", $"\"{ExportsDirectory}\"") { UseShellExecute = false });
    }

    [RelayCommand]
    private void CopyCommand()
    {
        Clipboard.SetText(ClaudeCommand);
        Message = "Command copied. Paste it in a terminal where Claude Code is installed.";
    }
}
