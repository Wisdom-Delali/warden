using System.Windows;
using Microsoft.Win32;

namespace Warden.App.Services;

/// <summary>UI prompts behind an interface so view models stay free of WPF windows.</summary>
public interface IDialogs
{
    bool Confirm(string title, string message);
    void Error(string title, string message);
    void Info(string title, string message);
    string? PickExecutable();
}

public sealed class Dialogs : IDialogs
{
    public bool Confirm(string title, string message) =>
        MessageBox.Show(Application.Current.MainWindow, message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
        == MessageBoxResult.Yes;

    public void Error(string title, string message) =>
        MessageBox.Show(Application.Current.MainWindow, message, title, MessageBoxButton.OK, MessageBoxImage.Error);

    public void Info(string title, string message) =>
        MessageBox.Show(Application.Current.MainWindow, message, title, MessageBoxButton.OK, MessageBoxImage.Information);

    public string? PickExecutable()
    {
        var dlg = new OpenFileDialog { Filter = "Programs (*.exe)|*.exe|All files (*.*)|*.*", CheckFileExists = true };
        return dlg.ShowDialog() == true ? dlg.FileName : null;
    }
}
