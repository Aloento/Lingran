using TsubasaSharp.RelayPaths;

namespace TsubasaSharp.RelayRuntime;

/// <summary>
/// Latest Place/KeepaliveMoved proof helpers. A proof is a complete sealed old-session datagram
/// whose inner body is KEEPALIVE with KeepMoved and the new session id. Producing it requires
/// only the old session cipher, never the new session's keys.
/// </summary>
public static class PlaceProof
{
    /// <summary>Seals a KeepaliveMoved frame under the old session on its path, ready for a Place declaration value.</summary>
    public static byte[] Create(RelaySessionCipher oldSession, int oldPath, uint newSessionId)
    {
        ArgumentNullException.ThrowIfNull(oldSession);
        if (newSessionId == 0) throw new ArgumentOutOfRangeException(nameof(newSessionId));
        return oldSession.Seal(oldPath, RelayWireCodec.EncodeMovedKeepaliveBody(newSessionId));
    }

    /// <summary>
    /// Authenticates a proof with the old cipher and confirms it names newSessionId. As upstream
    /// decoding does, a valid proof consumes its counter in the old cipher's replay window.
    /// </summary>
    public static bool TryVerify(RelaySessionCipher oldSession, ReadOnlySpan<byte> proof, uint newSessionId, out uint oldSessionId)
    {
        ArgumentNullException.ThrowIfNull(oldSession);
        oldSessionId = 0;
        if (newSessionId == 0 || proof.Length < 4) return false;
        uint claimedOldSession = (uint)((proof[0] << 24) | (proof[1] << 16) | (proof[2] << 8) | proof[3]);
        if (claimedOldSession != oldSession.SessionId) return false;
        if (!oldSession.TryOpen(proof, out OpenedRelayPacket? packet, out _) || packet is null) return false;
        if (!RelayWireCodec.TryReadMovedKeepalivePlaintext(packet.Plaintext, out uint named)) return false;
        if (named != newSessionId) return false;
        oldSessionId = oldSession.SessionId;
        return true;
    }
}
