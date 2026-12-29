using System.Globalization;

namespace TsubasaSharp.V1.SystemTuning;

/// <summary>A parsed Linux net.ipv4 tcp_wmem/tcp_rmem vector (minimum, default, maximum bytes).</summary>
public readonly record struct TcpAutotuneVector
{
    public const int MaximumTextLength = 256;

    public TcpAutotuneVector(int minimum, int middle, int maximum)
    {
        if (minimum <= 0 || middle <= 0 || maximum <= 0)
            throw new ArgumentOutOfRangeException(nameof(minimum), "TCP autotune values must be positive.");
        if (minimum > middle || middle > maximum)
            throw new ArgumentException("TCP autotune values must be nondecreasing: minimum <= default <= maximum.");
        Minimum = minimum;
        Middle = middle;
        Maximum = maximum;
    }

    public int Minimum { get; }
    public int Middle { get; }
    public int Maximum { get; }

    public string ToCanonicalString() =>
        Minimum.ToString(CultureInfo.InvariantCulture) + " " +
        Middle.ToString(CultureInfo.InvariantCulture) + " " +
        Maximum.ToString(CultureInfo.InvariantCulture);

    public static bool TryParse(string? text, out TcpAutotuneVector vector)
    {
        vector = default;
        if (text is null || text.Length == 0 || text.Length > MaximumTextLength)
            return false;
        string[] parts = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 3)
            return false;
        if (!int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out int minimum) ||
            !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int middle) ||
            !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out int maximum))
            return false;
        if (minimum <= 0 || middle <= 0 || maximum <= 0 || minimum > middle || middle > maximum)
            return false;
        vector = new TcpAutotuneVector(minimum, middle, maximum);
        return true;
    }

    public override string ToString() => ToCanonicalString();
}

/// <summary>The validated target vectors.</summary>
public sealed record TcpAutotuneTarget(TcpAutotuneVector Wmem, TcpAutotuneVector Rmem);

/// <summary>Conservative Linux TCP autotuning policy.</summary>
public static class TcpAutotunePolicy
{
    /// <summary>The maximum TCP send/receive autotune limit this feature raises to (32 MiB).</summary>
    public const int TargetMaximumBytes = 32 * 1024 * 1024;

    /// <summary>Keeps the current minimum and default and only ever raises the maximum to 32 MiB or keeps a larger existing maximum.</summary>
    public static TcpAutotuneVector RaiseMaximum(TcpAutotuneVector current) =>
        new(current.Minimum, current.Middle, Math.Max(current.Maximum, TargetMaximumBytes));

    public static TcpAutotuneTarget Plan(TcpAutotuneVector wmem, TcpAutotuneVector rmem) =>
        new(RaiseMaximum(wmem), RaiseMaximum(rmem));
}