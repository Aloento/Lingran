using System.Collections.Immutable;

namespace TsubasaSharp.V1.Config;

internal static class ConfigModelEquality
{
    public static bool SequenceEqual<T>(ImmutableArray<T> left, ImmutableArray<T> right)
    {
        if (left.IsDefault || right.IsDefault)
        {
            return left.IsDefault && right.IsDefault;
        }

        return left.SequenceEqual(right);
    }

    public static int SequenceHash<T>(ImmutableArray<T> items)
    {
        if (items.IsDefault)
        {
            return 0;
        }

        var hash = new HashCode();
        foreach (var item in items)
        {
            hash.Add(item);
        }

        return hash.ToHashCode();
    }
}
