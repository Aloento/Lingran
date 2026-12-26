using System.Net;

namespace TsubasaSharp.Transport;

/// <summary>One opaque upstream stream-layer packet received in a latest STREAM frame. Payload is owned by the event and valid after the callback returns.</summary>
public sealed record TransportStreamPacket(byte PathId, uint Token, byte[] Payload, bool ShortHeader);

/// <summary>One opaque upstream stream-layer packet received on a server session. Payload is owned by the event.</summary>
public sealed record ServerStreamPacket(uint SessionId, IPEndPoint RemoteEndPoint, string PeerName, byte PathId, uint Token, byte[] Payload, bool ShortHeader);

/// <summary>One ordered non-IP DATA/FRAG payload received by a client. Raw IPv4/IPv6 DATA keeps using DatagramReceived.</summary>
public sealed record TransportPayload(byte PathId, byte[] Payload);

/// <summary>One ordered non-IP DATA/FRAG payload received by a server session. Raw IPv4/IPv6 DATA keeps using DatagramReceived.</summary>
public sealed record ServerPayload(uint SessionId, IPEndPoint RemoteEndPoint, string PeerName, byte PathId, byte[] Payload);

/// <summary>
/// The latest StreamConnection token table used by short STREAM frames: the eight most recently
/// said or heard distinct tokens, newest first. A short frame resolves against tokens this end said;
/// this end sends short only for a token the peer has already said.
/// </summary>
internal sealed class StreamTokens
{
    private const int Capacity = 8;
    private readonly List<uint> _recent = new(Capacity);

    public bool Contains(uint token) => token != 0 && _recent.Contains(token);

    public void Add(uint token)
    {
        if (token == 0 || _recent.Contains(token)) return;
        _recent.Insert(0, token);
        if (_recent.Count > Capacity) _recent.RemoveAt(Capacity);
    }

    public bool TryEnding(byte last, out uint token)
    {
        foreach (uint candidate in _recent)
        {
            if (candidate != 0 && (byte)candidate == last)
            {
                token = candidate;
                return true;
            }
        }
        token = 0;
        return false;
    }
}
