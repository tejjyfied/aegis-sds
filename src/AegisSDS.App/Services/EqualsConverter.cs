using System.Globalization;
using System.Windows.Data;

namespace AegisSDS.App.Services;

/// <summary>True when the bound value equals the converter parameter. Used to highlight the current page in the sidebar.</summary>
public sealed class EqualsConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Equals(value?.ToString(), parameter?.ToString());

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}
