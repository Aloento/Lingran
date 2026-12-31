using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier;

/// <summary>Allocation-free IP identity: IPv4 uses A; IPv6 uses A..D and ScopeId; family is part of the key.</summary>
internal readonly struct IpKey : IEquatable<IpKey>
{
    public IpKey(AddressFamily family, uint a, uint b, uint c, uint d, long scopeId)
    {
        Family = family;
        A = a;
        B = b;
        C = c;
        D = d;
        ScopeId = scopeId;
    }

    public AddressFamily Family { get; }
    public uint A { get; }
    public uint B { get; }
    public uint C { get; }
    public uint D { get; }
    public long ScopeId { get; }

    public bool Equals(IpKey other)
        => Family == other.Family && A == other.A && B == other.B && C == other.C && D == other.D && ScopeId == other.ScopeId;

    public override bool Equals(object? obj) => obj is IpKey other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add((int)Family);
        hash.Add(A);
        hash.Add(B);
        hash.Add(C);
        hash.Add(D);
        hash.Add(ScopeId);
        return hash.ToHashCode();
    }
}

/// <summary>Strict session identity: remote IP + remote UDP port + 128-bit session id.</summary>
internal readonly struct SessionKey : IEquatable<SessionKey>
{
    public SessionKey(IpKey ip, int port, StreamCoreSessionId sessionId)
    {
        Ip = ip;
        Port = port;
        SessionId = sessionId;
    }

    public IpKey Ip { get; }
    public int Port { get; }
    public StreamCoreSessionId SessionId { get; }

    public bool Equals(SessionKey other) => Ip.Equals(other.Ip) && Port == other.Port && SessionId == other.SessionId;
    public override bool Equals(object? obj) => obj is SessionKey other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Ip, Port, SessionId);
}

internal static class StreamCoreEndpointKey
{
    public static bool TryCreateIpKey(IPAddress address, out IpKey key)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int written))
        {
            key = default;
            return false;
        }
        if (address.AddressFamily == AddressFamily.InterNetwork && written == 4)
        {
            key = new IpKey(AddressFamily.InterNetwork, BinaryPrimitives.ReadUInt32BigEndian(bytes), 0, 0, 0, 0);
            return true;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && written == 16)
        {
            key = new IpKey(
                AddressFamily.InterNetworkV6,
                BinaryPrimitives.ReadUInt32BigEndian(bytes),
                BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(4)),
                BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(8)),
                BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(12)),
                address.ScopeId);
            return true;
        }
        key = default;
        return false;
    }

    public static bool TryCreateSessionKey(IPEndPoint remoteEndPoint, StreamCoreSessionId sessionId, out SessionKey key)
    {
        if (sessionId.IsZero || remoteEndPoint.Port is < 0 or > 65535
            || remoteEndPoint.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || !TryCreateIpKey(remoteEndPoint.Address, out IpKey ip))
        {
            key = default;
            return false;
        }
        key = new SessionKey(ip, remoteEndPoint.Port, sessionId);
        return true;
    }
}
