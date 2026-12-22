using System.Windows.Controls;

namespace Warden.App.Views;

/// <summary>The cross-module hub. Bound to the ShellViewModel, not to any one module.</summary>
public partial class HomeView : UserControl
{
    public HomeView() => InitializeComponent();
}
