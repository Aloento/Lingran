using System.Collections.Concurrent;
using System.Security.Cryptography;
using TsubasaSharp.Crypto;

namespace TsubasaSharp.Protocol;

/// <summary>
/// Per-server look traits learned from an authenticated answer. A server not met before
/// gets the old repeated-X25519 ClientHello; only a server that announced CapTwoKeys
/// receives a browser-style independent standalone X25519 share on a later handshake.
/// Keys are scoped by the password digest and SNI, so one server cannot teach another's name.
/// </summary>
public static class LookServerTraits
{
    private static readonly ConcurrentDictionary<string, byte> TwoKeysServers = new(StringComparer.Ordinal);

    private static string Key(ReadOnlySpan<byte> psk, string serverName)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(psk, digest);
        return Convert.ToHexString(digest) + "|" + serverName.ToLowerInvariant();
    }

    /// <summary>Whether an earlier authenticated reply from this server announced CapTwoKeys.</summary>
    public static bool SupportsTwoKeys(ReadOnlySpan<byte> psk, string serverName) =>
        TwoKeysServers.ContainsKey(Key(psk, serverName));

    /// <summary>Learns CapTwoKeys from an authenticated reply's advertised capabilities.</summary>
    public static void Remember(ReadOnlySpan<byte> psk, string serverName, ulong peerCapabilities)
    {
        if ((peerCapabilities & ProtocolV2.CapTwoKeys) != 0)
            TwoKeysServers[Key(psk, serverName)] = 1;
    }

    /// <summary>Removes all learned traits (test isolation).</summary>
    public static void ResetForTests() => TwoKeysServers.Clear();
}
