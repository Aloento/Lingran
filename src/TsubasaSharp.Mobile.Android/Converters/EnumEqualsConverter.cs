using System.Globalization;
using Avalonia.Data.Converters;

namespace TsubasaSharp.Mobile.Android.Converters;

/// <summary>Compares an enum value with a converter parameter; prefix the parameter with '!' to negate.</summary>
public sealed class EnumEqualsConverter : IValueConverter
{
    /// <inheritdoc />
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is null || parameter is not string text) return false;
        bool negate = text.StartsWith('!');
        string expected = negate ? text[1..] : text;
        bool equal = string.Equals(value.ToString(), expected, StringComparison.Ordinal);
        return negate ? !equal : equal;
    }

    /// <inheritdoc />
    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
