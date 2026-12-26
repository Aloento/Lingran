using System.Globalization;
using System.Text;

namespace TsubasaSharp.Telemetry.Internal;

/// <summary>
/// Formats numbers and durations the way the upstream Go code prints them, so that
/// exposition text and scorecards read identically without taking a dependency on Go.
/// </summary>
internal static class GoFormat
{
    /// <summary>Go's <c>strconv.FormatFloat(v, 'f', -1, 64)</c>: shortest round-trip decimal, never an exponent.</summary>
    public static string Float(double value)
    {
        if (double.IsNaN(value)) return "NaN";
        if (double.IsPositiveInfinity(value)) return "+Inf";
        if (double.IsNegativeInfinity(value)) return "-Inf";
        string text = value.ToString("R", CultureInfo.InvariantCulture);
        int exponentAt = text.IndexOfAny(['E', 'e']);
        return exponentAt < 0 ? text : ExpandExponent(text, exponentAt);
    }

    /// <summary>Formats a value with a fixed number of decimal places using the invariant culture.</summary>
    public static string Fixed(double value, int decimals)
    {
        if (double.IsNaN(value)) return "NaN";
        if (double.IsPositiveInfinity(value)) return "+Inf";
        if (double.IsNegativeInfinity(value)) return "-Inf";
        return value.ToString("F" + decimals.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
    }

    /// <summary>Go's <c>time.Duration.String()</c>, including its unit choice and trailing-zero handling.</summary>
    public static string Duration(TimeSpan duration)
    {
        long ticks = duration.Ticks;
        if (ticks == 0) return "0s";
        bool negative = ticks < 0;
        UInt128 magnitudeTicks = negative ? (UInt128)(-(ticks + 1)) + 1 : (UInt128)ticks;
        UInt128 nanoseconds = magnitudeTicks * 100;
        var builder = new StringBuilder();
        if (negative) builder.Append('-');
        const ulong nanosPerSecondValue = 1_000_000_000;
        UInt128 nanosPerSecond = nanosPerSecondValue;
        if (nanoseconds < nanosPerSecond)
        {
            UInt128 value = nanoseconds;
            if (value < 1_000) return builder.Append((ulong)value).Append("ns").ToString();
            if (value < 1_000_000) return AppendSmall(builder, (ulong)value, 3, "µs");
            return AppendSmall(builder, (ulong)value, 6, "ms");
        }
        ulong seconds = (ulong)(nanoseconds / nanosPerSecond);
        ulong fraction = (ulong)(nanoseconds % nanosPerSecond);
        if (seconds >= 3600)
        {
            builder.Append(seconds / 3600).Append('h');
            seconds %= 3600;
            builder.Append(seconds / 60).Append('m');
            seconds %= 60;
        }
        else if (seconds >= 60)
        {
            builder.Append(seconds / 60).Append('m');
            seconds %= 60;
        }
        builder.Append(seconds);
        if (fraction != 0)
        {
            string digits = fraction.ToString("D9", CultureInfo.InvariantCulture).TrimEnd('0');
            builder.Append('.').Append(digits);
        }
        return builder.Append('s').ToString();
    }

    /// <summary>Go's <c>time.Duration.Round</c>: nearest multiple of the unit, halves away from zero.</summary>
    public static TimeSpan RoundDuration(TimeSpan value, TimeSpan unit)
    {
        if (unit <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(unit));
        Int128 ticks = value.Ticks;
        Int128 unitTicks = unit.Ticks;
        Int128 quotient = ticks / unitTicks;
        Int128 remainder = ticks % unitTicks;
        Int128 absoluteTwice = remainder * 2;
        if (absoluteTwice < 0) absoluteTwice = -absoluteTwice;
        if (absoluteTwice >= unitTicks) quotient += ticks < 0 ? -1 : 1;
        return TimeSpan.FromTicks((long)(quotient * unitTicks));
    }

    /// <summary>
    /// Integer division of a duration by a count at Go's nanosecond resolution, followed by
    /// <c>Round</c> to the unit. Used for the per-sample averages of the scorecard.
    /// </summary>
    public static TimeSpan DivideAndRound(TimeSpan value, int divisor, TimeSpan unit)
    {
        if (divisor <= 0) throw new ArgumentOutOfRangeException(nameof(divisor));
        Int128 nanoseconds = (Int128)value.Ticks * 100 / divisor;
        Int128 unitNanos = (Int128)unit.Ticks * 100;
        Int128 quotient = nanoseconds / unitNanos;
        Int128 remainder = nanoseconds % unitNanos;
        Int128 absoluteTwice = remainder * 2;
        if (absoluteTwice < 0) absoluteTwice = -absoluteTwice;
        if (absoluteTwice >= unitNanos) quotient += nanoseconds < 0 ? -1 : 1;
        return TimeSpan.FromTicks((long)(quotient * unit.Ticks));
    }

    private static string ExpandExponent(string text, int exponentAt)
    {
        bool negative = text[0] == '-';
        int start = negative ? 1 : 0;
        string mantissa = text[start..exponentAt];
        int exponent = int.Parse(text[(exponentAt + 1)..], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        int dot = mantissa.IndexOf('.');
        int integerDigits = dot < 0 ? mantissa.Length : dot;
        string digits = dot < 0 ? mantissa : mantissa.Remove(dot, 1);
        int point = integerDigits + exponent;
        var builder = new StringBuilder();
        if (negative) builder.Append('-');
        if (point <= 0)
        {
            builder.Append("0.").Append('0', -point).Append(digits);
        }
        else if (point >= digits.Length)
        {
            builder.Append(digits).Append('0', point - digits.Length);
        }
        else
        {
            builder.Append(digits, 0, point).Append('.').Append(digits, point, digits.Length - point);
        }
        return builder.ToString();
    }

    private static string AppendSmall(StringBuilder builder, ulong value, int precision, string unit)
    {
        ulong scale = Pow10(precision);
        builder.Append(value / scale);
        ulong fraction = value % scale;
        if (fraction != 0)
        {
            string digits = fraction.ToString("D" + precision.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture).TrimEnd('0');
            builder.Append('.').Append(digits);
        }
        return builder.Append(unit).ToString();
    }

    private static ulong Pow10(int exponent)
    {
        ulong value = 1;
        for (int i = 0; i < exponent; i++) value *= 10;
        return value;
    }
}
