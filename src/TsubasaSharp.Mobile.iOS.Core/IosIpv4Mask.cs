using System.Net;

namespace TsubasaSharp.Mobile.iOS.Core;

/// <summary>Formats IPv4 prefix lengths as dotted-decimal subnet masks for NEIPv4Settings / NEIPv4Route.</summary>
public static class IosIpv4Mask
{
    public static string Format(int prefixLength)
    {
        if (prefixLength is < 0 or > 32)
            throw new ArgumentOutOfRangeException(nameof(prefixLength), "An IPv4 prefix length must be between 0 and 32.");
        uint mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        return new IPAddress(new[]
        {
            (byte)(mask >> 24),
            (byte)(mask >> 16),
            (byte)(mask >> 8),
            (byte)mask,
        }).ToString();
    }
}
