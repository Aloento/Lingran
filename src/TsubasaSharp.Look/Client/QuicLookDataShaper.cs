using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using TsubasaSharp.Protocol;

namespace TsubasaSharp.Look;

/// <summary>
/// Short-header carrier for look data packets. An inner Tsubasa session packet
/// (12-byte header normally, 8-byte header for sessions using short headers;
/// ciphertext and 16-byte tag) is wrapped in a QUIC 1-RTT-shaped short header.
/// Clients add an eight-byte connection ID derived from the session id and path;
/// a returned path uses a per-flow connection ID. Servers send no connection ID,
/// except that early data behind a client hello uses the 0-RTT wire form.
/// The header is masked with AES-ECB over sixteen ciphertext bytes.
/// </summary>
public sealed class QuicLookDataShaper
{
    public const int ClientOverhead = 9;
    public const int ServerOverhead = 1;
    public const int ConnectionIdLength = 8;
    public const int MaskedHeaderLength = 12;
    public const int SampleLength = 16;
    public const int MinInnerLength = 28;
    public const int ShortMaskedHeaderLength = 8;
    public const int ShortMinInnerLength = ShortMaskedHeaderLength + SampleLength;
    public const int EarlyHeaderLength = 1 + 4 + 1 + ConnectionIdLength + 1 + 2;

    private readonly byte[] _psk;
    private readonly byte[] _hpKey;
    private readonly byte[] _cidKey;
    private readonly bool _client;
    private readonly int _inner;
    private readonly byte[]? _flow;

    /// <summary>Creates a shaper for normal or short-header inner session packets.</summary>
    public QuicLookDataShaper(ReadOnlySpan<byte> psk, bool client, ILookRandom? random = null, bool shortHeaders = false)
        : this(psk, client, shortHeaders, null)
    {
        _ = random;
    }

    private QuicLookDataShaper(ReadOnlySpan<byte> psk, bool client, bool shortHeaders, byte[]? flow)
    {
        QuicLookCrypto.RequirePsk(psk);
        _psk = psk.ToArray();
        _client = client;
        _inner = shortHeaders ? ShortMaskedHeaderLength : MaskedHeaderLength;
        _hpKey = DeriveHeaderProtectionKey(psk);
        _cidKey = DeriveConnectionIdKey(psk);
        _flow = flow;
    }

    public bool IsClient => _client;
    public bool ShortHeaders => _inner == ShortMaskedHeaderLength;
    public int Overhead => _client ? ClientOverhead : ServerOverhead;
    /// <summary>Number of leading inner header bytes hidden by this shaper: 12 normally, 8 for short headers.</summary>
    public int HeaderMaskLength => _inner;
    /// <summary>Smallest inner session packet this shaper accepts, including the 16-byte sample.</summary>
    public int MinimumInnerLength => _inner + SampleLength;
    /// <summary>Whether client connection IDs identify an individual returned flow.</summary>
    public bool UsesFlowConnectionId => _flow != null;

    /// <summary>Returns a copy of this shaper for short-header inner session packets.</summary>
    public QuicLookDataShaper Short() => new(_psk, _client, shortHeaders: true, _flow);

    /// <summary>
    /// Returns a client shaper whose connection IDs identify one flow: the first
    /// four bytes are flowID and the last four encrypt the session id and path
    /// together with the flow marker. Used on a returned path (hello x25519 key).
    /// </summary>
    public QuicLookDataShaper WithFlow(ReadOnlySpan<byte> helloX25519Public)
    {
        if (!_client) throw new InvalidOperationException("Only a client flow shaper uses a flow connection ID.");
        if (helloX25519Public.Length != 32) throw new ArgumentException("Flow key must be the 32-byte hello X25519 key.", nameof(helloX25519Public));
        return new(_psk, true, ShortHeaders, DeriveFlowId(_psk, helloX25519Public));
    }

    /// <summary>HKDF-Expand(psk, "tsubasa quic data hp v1", 16).</summary>
    public static byte[] DeriveHeaderProtectionKey(ReadOnlySpan<byte> psk)
    {
        QuicLookCrypto.RequirePsk(psk);
        return HKDF.Expand(HashAlgorithmName.SHA256, psk.ToArray(), 16, Encoding.ASCII.GetBytes("tsubasa quic data hp v1"));
    }

    /// <summary>HKDF-Expand(psk, "tsubasa quic flow|" || helloX25519, 4).</summary>
    public static byte[] DeriveFlowId(ReadOnlySpan<byte> psk, ReadOnlySpan<byte> helloX25519Public)
    {
        QuicLookCrypto.RequirePsk(psk);
        if (helloX25519Public.Length != 32) throw new ArgumentException("Flow key must be the 32-byte hello X25519 key.", nameof(helloX25519Public));
        byte[] label = Encoding.ASCII.GetBytes("tsubasa quic flow|");
        byte[] info = new byte[label.Length + 32];
        label.CopyTo(info, 0);
        helloX25519Public.CopyTo(info.AsSpan(label.Length));
        return HKDF.Expand(HashAlgorithmName.SHA256, psk.ToArray(), 4, info);
    }

    private static byte[] DeriveConnectionIdKey(ReadOnlySpan<byte> psk)
        => HKDF.Expand(HashAlgorithmName.SHA256, psk.ToArray(), 16, Encoding.ASCII.GetBytes("tsubasa quic data cid v1"));

    /// <summary>First 8 bytes of AES-ECB(cidKey, sessionId || path || zeros) with the phase bit cleared.</summary>
    public static byte[] DeriveConnectionId(ReadOnlySpan<byte> psk, uint sessionId, byte path)
        => DeriveConnectionIdBlock(psk, sessionId, path, null);

    /// <summary>Connection ID of a returned path: flowID || encrypted(sessionId, path, flow marker).</summary>
    public static byte[] DeriveFlowConnectionId(ReadOnlySpan<byte> psk, ReadOnlySpan<byte> helloX25519Public, uint sessionId, byte path)
        => DeriveConnectionIdBlock(psk, sessionId, path, DeriveFlowId(psk, helloX25519Public));

    private static byte[] DeriveConnectionIdBlock(ReadOnlySpan<byte> psk, uint sessionId, byte path, byte[]? flow)
    {
        QuicLookCrypto.RequirePsk(psk);
        byte[] block = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(block, sessionId);
        block[4] = (byte)(path & 0x7f);
        if (flow != null)
        {
            block[5] = 1;
            flow.CopyTo(block, 6);
        }
        using Aes aes = Aes.Create();
        aes.Key = DeriveConnectionIdKey(psk);
        byte[] encrypted = new byte[16];
        aes.EncryptEcb(block, encrypted, PaddingMode.None);
        byte[] id = new byte[ConnectionIdLength];
        int prefix = flow == null ? 0 : 4;
        if (flow != null) flow.CopyTo(id, 0);
        encrypted.AsSpan(0, ConnectionIdLength - prefix).CopyTo(id.AsSpan(prefix));
        return id;
    }

    /// <summary>Wraps one inner Tsubasa packet as a QUIC short-header data packet.</summary>
    public byte[] Wrap(ReadOnlySpan<byte> inner)
    {
        if (inner.Length < MinimumInnerLength)
            throw new ArgumentException($"Inner session packet must be at least {MinimumInnerLength} bytes.", nameof(inner));
        int at = _client ? ClientOverhead : ServerOverhead;
        byte[] output = new byte[at + inner.Length];
        byte[] mask = ComputeMask(inner.Slice(_inner, SampleLength));
        // Fixed bit set, spin bit always clear, the other five bits random-looking.
        output[0] = (byte)(0x40 | (mask[_inner] & 0x1f));
        if (_client)
        {
            uint sessionId = BinaryPrimitives.ReadUInt32BigEndian(inner);
            byte path = (byte)(inner[4] & 0x7f);
            byte[] id = _flow == null
                ? DeriveConnectionIdBlock(_psk, sessionId, path, null)
                : DeriveConnectionIdBlock(_psk, sessionId, path, _flow);
            id.CopyTo(output, 1);
        }
        inner.CopyTo(output.AsSpan(at));
        for (int i = 0; i < _inner; i++) output[at + i] ^= mask[i];
        return output;
    }

    /// <summary>
    /// Wraps an inner packet as early data behind a client hello, in the 0-RTT
    /// wire form addressed to the hello destination connection ID.
    /// </summary>
    public byte[] WrapEarly(ReadOnlySpan<byte> helloDestinationConnectionId, ReadOnlySpan<byte> inner)
    {
        if (!_client) throw new InvalidOperationException("Only a client writes early data.");
        if (helloDestinationConnectionId.Length != ConnectionIdLength)
            throw new ArgumentException("Early data needs the hello's eight-byte destination connection ID.", nameof(helloDestinationConnectionId));
        if (inner.Length < MinimumInnerLength)
            throw new ArgumentException($"Inner session packet must be at least {MinimumInnerLength} bytes.", nameof(inner));
        byte[] output = new byte[EarlyHeaderLength + inner.Length];
        output[4] = 1;
        output[5] = ConnectionIdLength;
        helloDestinationConnectionId.CopyTo(output.AsSpan(6));
        BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(15), (ushort)(0x4000 | inner.Length));
        inner.CopyTo(output.AsSpan(EarlyHeaderLength));
        byte[] mask = ComputeMask(output.AsSpan(EarlyHeaderLength + _inner, SampleLength));
        for (int i = 0; i < _inner; i++) output[EarlyHeaderLength + i] ^= mask[i];
        output[0] = (byte)(0xd0 | (mask[_inner] & 0x0f));
        return output;
    }

    /// <summary>Whether a datagram has the exact 0-RTT look-data envelope (does not authenticate it).</summary>
    public static bool IsEarly(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length <= EarlyHeaderLength) return false;
        if ((datagram[0] & 0xf0) != 0xd0) return false;
        if (BinaryPrimitives.ReadUInt32BigEndian(datagram[1..]) != 1) return false;
        if (datagram[5] != ConnectionIdLength || datagram[6 + ConnectionIdLength] != 0) return false;
        return BinaryPrimitives.ReadUInt16BigEndian(datagram[(EarlyHeaderLength - 2)..]) == (0x4000 | (datagram.Length - EarlyHeaderLength));
    }

    /// <summary>Unmasks a short-header or early data packet and returns the inner session packet.</summary>
    public bool TryUnwrap(ReadOnlySpan<byte> packet, out byte[] inner)
    {
        inner = [];
        if (!TryHeaderAt(packet, out int at, out bool early)) return false;
        byte[] buffer = packet[at..].ToArray();
        byte[] mask = ComputeMask(buffer.AsSpan(_inner, SampleLength));
        for (int i = 0; i < _inner; i++) buffer[i] ^= mask[i];
        if (!_client && !early)
        {
            uint sessionId = BinaryPrimitives.ReadUInt32BigEndian(buffer);
            byte path = (byte)(buffer[4] & 0x7f);
            if (!KnownConnectionId(packet.Slice(1, ConnectionIdLength), sessionId, path)) return false;
        }
        inner = buffer;
        return true;
    }

    /// <summary>Session id of a wire data packet, without unwrapping the ciphertext.</summary>
    public bool TryPeekSessionId(ReadOnlySpan<byte> packet, out uint sessionId)
    {
        if (TryPeekSessionId(packet, out sessionId, out _)) return true;
        sessionId = 0;
        return false;
    }

    internal bool TryPeekSessionId(ReadOnlySpan<byte> packet, out uint sessionId, out byte path)
    {
        sessionId = 0;
        path = 0;
        if (!TryHeaderAt(packet, out int at, out bool early)) return false;
        byte[] mask = ComputeMask(packet[(at + _inner)..(at + _inner + SampleLength)]);
        Span<byte> header = stackalloc byte[5];
        for (int i = 0; i < 5; i++) header[i] = (byte)(packet[at + i] ^ mask[i]);
        uint sid = BinaryPrimitives.ReadUInt32BigEndian(header);
        byte decodedPath = (byte)(header[4] & 0x7f);
        if (!_client && !early && !KnownConnectionId(packet.Slice(1, ConnectionIdLength), sid, decodedPath)) return false;
        sessionId = sid;
        path = decodedPath;
        return true;
    }

    private bool TryHeaderAt(ReadOnlySpan<byte> packet, out int at, out bool early)
    {
        at = 0;
        early = false;
        if (!_client && IsEarly(packet))
        {
            early = true;
            at = EarlyHeaderLength;
        }
        else if (packet.Length == 0 || (packet[0] & 0xc0) != 0x40)
        {
            return false;
        }
        else
        {
            at = 1;
            if (!_client) at += ConnectionIdLength;
        }
        return packet.Length >= at + _inner + SampleLength;
    }

    private bool KnownConnectionId(ReadOnlySpan<byte> id, uint sessionId, byte path)
    {
        byte[] pathId = DeriveConnectionIdBlock(_psk, sessionId, path, null);
        if (CryptographicOperations.FixedTimeEquals(pathId, id)) return true;
        byte[] flowLookup = DeriveConnectionIdBlock(_psk, sessionId, path, id[..4].ToArray());
        return CryptographicOperations.FixedTimeEquals(flowLookup, id);
    }

    private byte[] ComputeMask(ReadOnlySpan<byte> sample)
    {
        if (sample.Length != SampleLength) throw new ArgumentException("Header-protection sample must be 16 bytes.", nameof(sample));
        using Aes aes = Aes.Create();
        aes.Key = _hpKey;
        byte[] mask = new byte[16];
        aes.EncryptEcb(sample, mask, PaddingMode.None);
        return mask;
    }
}
