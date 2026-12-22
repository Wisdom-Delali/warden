using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace Warden.App.Services;

/// <summary>Visible when false. For "hide this when collapsed" bindings.</summary>
public sealed class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is true ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => value is Visibility.Collapsed or Visibility.Hidden;
}

/// <summary>
/// Scales a 0-1 share into a pixel width, with the track width passed as the parameter.
/// A Grid with star columns would reflow on every update; a fixed track and a measured fill
/// keeps a list of hundreds of bars cheap to draw.
/// </summary>
public sealed class PixelWidthConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var share = value switch
        {
            double d => d,
            float f => f,
            _ => 0d,
        };
        var track = 160d;
        if (parameter is string s && double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var p)) track = p;
        if (double.IsNaN(share) || double.IsInfinity(share)) share = 0;
        return Math.Max(1d, Math.Min(track, share * track));
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>Visible when the bound count is greater than zero.</summary>
public sealed class CountToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is int n && n > 0 ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
