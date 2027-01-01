using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Lingran.FairBench;

/// <summary>Minimal long-option parser shared by every subcommand.</summary>
public sealed class OptionBag
{
    private readonly Dictionary<string, string?> _values = new(StringComparer.Ordinal);

    public OptionBag(string[] args, int start, params string[] flagNames)
    {
        var flags = new HashSet<string>(flagNames, StringComparer.Ordinal);
        for (int i = start; i < args.Length; i++)
        {
            string arg = args[i];
            if (!arg.StartsWith("--", StringComparison.Ordinal))
                throw new ArgumentException("unexpected argument: " + arg);
            if (flags.Contains(arg))
            {
                _values[arg] = null;
                continue;
            }
            if (i + 1 >= args.Length) throw new ArgumentException(arg + ": missing value");
            _values[arg] = args[++i];
        }
    }

    public bool Has(string name) => _values.ContainsKey(name);
    public string? Get(string name) => _values.TryGetValue(name, out string? value) ? value : null;
    public string Required(string name) => Get(name) ?? throw new ArgumentException("missing required option " + name);
    public string String(string name, string fallback) => Get(name) ?? fallback;
    public int Int(string name, int fallback) => Get(name) is { } s ? int.Parse(s, NumberStyles.Integer, CultureInfo.InvariantCulture) : fallback;
    public long Long(string name, long fallback) => Get(name) is { } s ? long.Parse(s, NumberStyles.Integer, CultureInfo.InvariantCulture) : fallback;
    public double Double(string name, double fallback) => Get(name) is { } s ? double.Parse(s, NumberStyles.Float, CultureInfo.InvariantCulture) : fallback;

    public bool Bool(string name, bool fallback)
    {
        if (Get(name) is not { } s) return fallback;
        if (s is "1" or "true" or "on" or "yes") return true;
        if (s is "0" or "false" or "off" or "no") return false;
        throw new ArgumentException(name + ": expected boolean, got '" + s + "'");
    }

    public void AllowOnly(params string[] names)
    {
        var allowed = new HashSet<string>(names, StringComparer.Ordinal);
        foreach (string key in _values.Keys)
            if (!allowed.Contains(key)) throw new ArgumentException("unknown option: " + key);
    }
}

public static class ArgUtil
{
    public static IPEndPoint ParseEndpoint(string value, string option)
    {
        int colon = value.LastIndexOf(':');
        if (colon <= 0 || colon == value.Length - 1)
            throw new ArgumentException(option + ": expected IPv4 HOST:PORT, got '" + value + "'");
        if (!IPAddress.TryParse(value[..colon], out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException(option + ": expected an IPv4 address, got '" + value + "'");
        if (!int.TryParse(value[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1 or > 65535)
            throw new ArgumentException(option + ": invalid port in '" + value + "'");
        return new IPEndPoint(address, port);
    }

    public static string FormatEndpoint(IPEndPoint endpoint) => endpoint.Address + ":" + endpoint.Port;

    /// <summary>Nearest-rank percentile on an ascending array.</summary>
    public static double Percentile(double[] sorted, double percentile)
    {
        if (sorted.Length == 0) return double.NaN;
        int rank = (int)Math.Ceiling(percentile * sorted.Length);
        int index = Math.Clamp(rank - 1, 0, sorted.Length - 1);
        return sorted[index];
    }
}

/// <summary>SplitMix64: fixed-seed deterministic stream for payload and shaper loss decisions.</summary>
public struct SplitMix64
{
    private ulong _state;

    public SplitMix64(ulong seed) { _state = seed; }

    public ulong Next()
    {
        _state += 0x9E3779B97F4A7C15UL;
        ulong z = _state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }

    public double NextDouble() => (Next() >> 11) * (1.0 / (1UL << 53));
}
