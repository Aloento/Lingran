using System.Globalization;
using Avalonia.Data.Converters;
using Avalonia.Media;
using TsubasaSharp.Desktop.Core.State;

namespace TsubasaSharp.Desktop.Converters;

/// <summary>Maps a workspace section to the matching vector navigation glyph.</summary>
public sealed class NavigationIconConverter : IValueConverter
{
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not AppSection section)
        {
            return null;
        }

        string? data = section switch
        {
            AppSection.Dashboard => "M3,3 H9 V9 H3 Z M11,3 H17 V9 H11 Z M3,11 H9 V17 H3 Z M11,11 H17 V17 H11 Z",
            AppSection.Network => "M10,2.5 A7.5,7.5 0 1 1 9.99,2.5 Z M2.5,10 H17.5 M10,2.5 C6.6,6 6.6,14 10,17.5 M10,2.5 C13.4,6 13.4,14 10,17.5",
            AppSection.Nodes => "M4,3.5 H16 V8 H4 Z M4,12 H16 V16.5 H4 Z M6,5.75 H7.2 M6,14.25 H7.2 M12.5,5.75 H14 M12.5,14.25 H14",
            AppSection.Policy => "M10,2.5 L16.5,5 V9.5 C16.5,13.2 13.7,16.3 10,17.5 C6.3,16.3 3.5,13.2 3.5,9.5 V5 Z M7,9.8 L9.2,12 L13.2,8",
            AppSection.Insights => "M3,17 H17 M5.5,14 V9.5 M10,14 V5.5 M14.5,14 V7.5",
            AppSection.Tools => "M3,5.5 H17 M3,10 H17 M3,14.5 H17 M7,3.5 V7.5 M13,8 V12 M9,12.5 V16.5",
            AppSection.Settings => "M10,6.7 A3.3,3.3 0 1 1 9.99,6.7 Z M10,2.2 V4 M10,16 V17.8 M2.2,10 H4 M16,10 H17.8 M4.5,4.5 L5.8,5.8 M14.2,14.2 L15.5,15.5 M15.5,4.5 L14.2,5.8 M5.8,14.2 L4.5,15.5",
            _ => null,
        };
        return data is null ? null : StreamGeometry.Parse(data);
    }

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}
