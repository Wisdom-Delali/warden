using System.ComponentModel;
using System.Windows;
using Warden.App.ViewModels;

namespace Warden.App.Views;

public partial class UpdateWindow : Window
{
    private bool _allowClose;

    public UpdateWindow(UpdateViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
        vm.ExitRequested += () =>
        {
            _allowClose = true;
            Dispatcher.BeginInvoke(() => Application.Current.Shutdown());
        };
    }

    // The update is required: closing the dialog means exiting the app, not skipping the update.
    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose)
        {
            _allowClose = true;
            // Can't shut down re-entrantly from inside Closing; queue it.
            Dispatcher.BeginInvoke(() => Application.Current.Shutdown());
        }
        base.OnClosing(e);
    }
}
