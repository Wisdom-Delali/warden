using System.Windows;

namespace Warden.App.Views;

/// <summary>
/// Confirmation for an action with no undo. The user types the word before the button works,
/// so the action cannot be reached by hitting Enter on a habit.
/// </summary>
public partial class ConfirmTypedWindow : Window
{
    private readonly string _word;

    public ConfirmTypedWindow(string title, string message, string word)
    {
        InitializeComponent();
        _word = word;
        Title = title;
        HeadingText.Text = title;
        BodyText.Text = message;
        PromptText.Text = $"Type {word} to confirm:";
        Loaded += (_, _) => Entry.Focus();
    }

    private void OnTextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
        => ConfirmButton.IsEnabled = string.Equals(Entry.Text.Trim(), _word, StringComparison.Ordinal);

    private void OnConfirm(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
        Close();
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
