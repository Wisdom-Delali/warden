using System.Windows;
using Microsoft.Win32;

namespace Warden.App.Services;

/// <summary>UI prompts behind an interface so view models stay free of WPF windows.</summary>
public interface IDialogs
{
    bool Confirm(string title, string message);

    /// <summary>
    /// A confirmation the user has to type a word into. For actions with no undo: a Yes button
    /// is one slip away from gone, a typed word is not.
    /// </summary>
    bool ConfirmTyped(string title, string message, string word);

    void Error(string title, string message);
    void Info(string title, string message);
    string? PickExecutable();
    string? PickFolder(string title);
    void CopyText(string text);
}

public sealed class Dialogs : IDialogs
{
    public bool Confirm(string title, string message) =>
        MessageBox.Show(Application.Current.MainWindow, message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
        == MessageBoxResult.Yes;

    public bool ConfirmTyped(string title, string message, string word)
    {
        var dialog = new Views.ConfirmTypedWindow(title, message, word) { Owner = Application.Current.MainWindow };
        return dialog.ShowDialog() == true;
    }

    public void Error(string title, string message) =>
        MessageBox.Show(Application.Current.MainWindow, message, title, MessageBoxButton.OK, MessageBoxImage.Error);

    public void Info(string title, string message) =>
        MessageBox.Show(Application.Current.MainWindow, message, title, MessageBoxButton.OK, MessageBoxImage.Information);

    public string? PickExecutable()
    {
        var dlg = new OpenFileDialog { Filter = "Programs (*.exe)|*.exe|All files (*.*)|*.*", CheckFileExists = true };
        return dlg.ShowDialog() == true ? dlg.FileName : null;
    }

    public string? PickFolder(string title)
    {
        var dlg = new OpenFolderDialog { Title = title, Multiselect = false };
        return dlg.ShowDialog() == true ? dlg.FolderName : null;
    }

    public void CopyText(string text)
    {
        try
        {
            Clipboard.SetText(text);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // Another process can hold the clipboard open; losing a copy is not worth an error dialog.
        }
    }
}
