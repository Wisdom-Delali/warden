using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Warden.Core.Update;
using Warden.Windows.Update;

namespace Warden.App.ViewModels;

/// <summary>Drives the blocking "update required" dialog.</summary>
public sealed partial class UpdateViewModel : ObservableObject
{
    private readonly UpdateService _service;
    private readonly ReleaseInfo _release;

    public UpdateViewModel(UpdateService service, ReleaseInfo release)
    {
        _service = service;
        _release = release;
        Notes = string.IsNullOrWhiteSpace(release.Notes) ? "No release notes." :
            release.Notes.Length > 2000 ? release.Notes[..2000] + "…" : release.Notes;
    }

    public string Headline => $"Warden {_release.Version} is available. You're running {_service.CurrentVersion}.";
    public string Notes { get; }

    [ObservableProperty] private double _progress;
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private string _message = "This version is no longer supported. Update to keep using Warden.";

    /// <summary>Raised when the app must exit: either the user chose Exit, or the installer took over.</summary>
    public event Action? ExitRequested;

    [RelayCommand]
    private async Task UpdateNow()
    {
        Busy = true;
        try
        {
            Message = "Downloading…";
            var root = await Task.Run(UpdateInstaller.GetSecureUpdateRoot);
            var zip = await _service.DownloadVerifiedAsync(_release, root, new Progress<double>(p => Progress = p * 100));
            Message = "Signature and checksum verified. Installing…";
            var installDir = AppContext.BaseDirectory;
            await Task.Run(() =>
            {
                var staging = UpdateInstaller.Stage(zip, root, _release.Version.ToString());
                UpdateInstaller.LaunchApply(staging, installDir);
            });
            ExitRequested?.Invoke();
        }
        catch (Exception ex)
        {
            Busy = false;
            Progress = 0;
            Message = ex is UpdateVerificationException
                ? $"Update REJECTED: {ex.Message} Nothing was installed. Report this; it may indicate tampering."
                : $"Update failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private void Exit() => ExitRequested?.Invoke();
}
