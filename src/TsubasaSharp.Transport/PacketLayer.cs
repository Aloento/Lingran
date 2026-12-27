using System.Buffers.Binary;
using System.Security.Cryptography;
using TsubasaSharp.Crypto;

namespace TsubasaSharp.Transport;

/// <summary>Replay protection for one (phase, path) counter space: a sliding 8128-bit window.</summary>
internal sealed class ReplayWindow
{
    public const int Size = 8128;
    private const int WordCount = Size / 64; // 127 words, exactly 8128 bits
    private readonly ulong[] _bits = new ulong[WordCount];
    private readonly ulong[] _temp = new ulong[WordCount];
    private bool _has;
    private ulong _max;

    public bool HasAccepted => _has;
    public ulong Next => _has ? _max + 1 : 0;
    public ulong Highest => _max;

    /// <summary>Records an authenticated counter. False means a duplicate or a counter older than the window.</summary>
    public bool Accept(ulong counter)
    {
        if (!_has)
        {
            _has = true;
            _max = counter;
            Array.Clear(_bits);
            _bits[0] = 1;
            return true;
        }
        if (counter > _max)
        {
            ulong shift = counter - _max;
            if (shift >= Size) Array.Clear(_bits);
            else
            {
                int words = (int)(shift / 64);
                int bits = (int)(shift % 64);
                for (int i = 0; i < WordCount; i++)
                {
                    int src = i - words;
                    ulong value = 0;
                    if (src >= 0)
                    {
                        value = _bits[src] << bits;
                        if (bits != 0 && src - 1 >= 0) value |= _bits[src - 1] >> (64 - bits);
                    }
                    _temp[i] = value;
                }
                Array.Copy(_temp, _bits, WordCount);
            }
            _bits[0] |= 1;
            _max = counter;
            return true;
        }
        ulong delta = _max - counter;
        if (delta >= Size) return false;
        int word = (int)(delta >> 6);
        ulong mask = 1UL << (int)(delta & 63);
        if ((_bits[word] & mask) != 0) return false;
        _bits[word] |= mask;
        return true;
    }
}

internal enum OpenResult
{
    Ok,
    NotOurs,
    AuthFailed,
    Replay,
    WrongPhase,
}

/// <summary>
/// Session-id / counter header protection for the latest v2 data packet (full 12-byte header,
/// or the 8-byte Cap312 short header). It owns phase-0 (handshake) and phase-1 (PQ) keys and
/// per-path replay windows. Packet numbers restart at 0 for each (phase, path); the counter's
/// top bits carry phase and path exactly as the latest upstream crypto counter does.
/// </summary>
internal sealed class PacketLayer : IDisposable
{
    public const int FullHeaderSize = 12;
    public const int ShortHeaderSize = 8;
    public const int TagSize = 16;
    public const ulong NumberMask = (1UL << 56) - 1;
    public const uint HeaderWindow = 1u << 24;
    public const uint HeaderHalfWindow = 1u << 23;
    public const int MaxPaths = 16;
    public const byte PathShift = 56;

    private readonly uint _sessionId;
    private readonly bool _short;
    private readonly bool _client;
    private readonly ReplayWindow[] _receiveWindows = Enumerable.Range(0, 2 * MaxPaths).Select(_ => new ReplayWindow()).ToArray();
    private readonly ulong[] _sendNumbers = new ulong[2 * MaxPaths];
    private Aes256GcmKey? _send0, _recv0, _send1, _recv1;
    private bool _disposed;

    public PacketLayer(uint sessionId, bool client, bool shortHeaders)
    {
        _sessionId = sessionId;
        _client = client;
        _short = shortHeaders;
    }

    public uint SessionId => _sessionId;
    public bool ShortHeaders => _short;
    public bool HasPhase1 => _send1 is not null && _recv1 is not null;
    public int FullOverhead => FullHeaderSize + TagSize;
    public int CurrentOverhead => (_short ? ShortHeaderSize : FullHeaderSize) + TagSize;
    public ReplayWindow Window(int phase, int path = 0) => _receiveWindows[AssertIndex(phase, path)];

    private static int AssertIndex(int phase, int path)
    {
        if (phase is not (0 or 1)) throw new ArgumentOutOfRangeException(nameof(phase));
        if ((uint)path >= MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        return phase * MaxPaths + path;
    }

    public void SetInitialKeys(ReadOnlySpan<byte> clientToServer, ReadOnlySpan<byte> serverToClient)
    {
        _send0?.Dispose();
        _recv0?.Dispose();
        _send0 = new Aes256GcmKey(_client ? clientToServer : serverToClient);
        _recv0 = new Aes256GcmKey(_client ? serverToClient : clientToServer);
    }

    public void SetUpgradedKeys(ReadOnlySpan<byte> clientToServer, ReadOnlySpan<byte> serverToClient)
    {
        _send1?.Dispose();
        _recv1?.Dispose();
        _send1 = new Aes256GcmKey(_client ? clientToServer : serverToClient);
        _recv1 = new Aes256GcmKey(_client ? serverToClient : clientToServer);
    }

    /// <summary>Next outgoing packet number of a phase (not yet used).</summary>
    public ulong NextSendNumber(int phase, int path = 0) => _sendNumbers[AssertIndex(phase, path)];

    /// <summary>The path index in a wire datagram's phase/path header byte, or 255 when it is too short.</summary>
    public static byte PathOf(ReadOnlySpan<byte> wire) => wire.Length < 5 ? (byte)255 : (byte)(wire[4] & 0x7f);

    public static void WriteNonce(ulong counter, Span<byte> nonce)
    {
        nonce[..4].Clear();
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..12], counter);
    }

    /// <summary>Seals plaintext under the given phase's key and path, increments that (phase, path) packet number.</summary>
    public byte[] Seal(int phase, ReadOnlySpan<byte> plaintext, int path = 0)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        int headerSize = _short ? ShortHeaderSize : FullHeaderSize;
        var wire = new byte[headerSize + plaintext.Length + TagSize];
        SealInto(phase, plaintext, wire, path);
        return wire;
    }

    /// <summary>Seals plaintext into a caller-owned wire buffer and returns the wire length, incrementing the packet number only when the buffer fits.</summary>
    public int SealInto(int phase, ReadOnlySpan<byte> plaintext, Span<byte> wire, int path = 0)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        int index = AssertIndex(phase, path);
        Aes256GcmKey key = phase == 0 ? _send0! : _send1!;
        if (key is null) throw new InvalidOperationException("keys for phase " + phase + " are not installed");
        ulong number = _sendNumbers[index];
        if (number > NumberMask) throw new InvalidOperationException("packet number space exhausted");
        int headerSize = _short ? ShortHeaderSize : FullHeaderSize;
        int wireLength = headerSize + plaintext.Length + TagSize;
        if (wire.Length < wireLength) throw new ArgumentException("wire buffer is smaller than the sealed datagram", nameof(wire));
        _sendNumbers[index] = number + 1;
        ulong counter = ((ulong)(uint)phase << 63) | ((ulong)(uint)path << PathShift) | number;
        BinaryPrimitives.WriteUInt32BigEndian(wire, _sessionId);
        if (_short)
        {
            wire[4] = (byte)(counter >> 56);
            wire[5] = (byte)(counter >> 16);
            wire[6] = (byte)(counter >> 8);
            wire[7] = (byte)counter;
        }
        else
        {
            BinaryPrimitives.WriteUInt64BigEndian(wire[4..], counter);
        }
        Span<byte> nonce = stackalloc byte[12];
        WriteNonce(counter, nonce);
        key.Seal(nonce, plaintext, wire.Slice(headerSize, plaintext.Length), wire.Slice(headerSize + plaintext.Length, TagSize), wire[..headerSize]);
        return wireLength;
    }

    /// <summary>Authenticates a datagram and admits its counter into the replay window only after successful AEAD open.</summary>
    public OpenResult TryOpen(ReadOnlySpan<byte> wire, out int phase, out ulong counter, out byte[]? plaintext, out byte path)
    {
        phase = 0;
        counter = 0;
        plaintext = null;
        path = 0;
        int headerSize = _short ? ShortHeaderSize : FullHeaderSize;
        int payloadLength = wire.Length - headerSize - TagSize;
        byte[] buffer = payloadLength > 0 ? new byte[payloadLength] : Array.Empty<byte>();
        OpenResult result = TryOpenInto(wire, buffer, out phase, out counter, out int length, out path);
        if (result == OpenResult.Ok) plaintext = length == buffer.Length ? buffer : buffer.AsSpan(0, length).ToArray();
        return result;
    }

    /// <summary>
    /// Authenticates a datagram into a caller-provided buffer and admits its counter into the replay
    /// window only after successful AEAD open. Returns the plaintext length on success.
    /// </summary>
    public OpenResult TryOpenInto(ReadOnlySpan<byte> wire, Span<byte> opened, out int phase, out ulong counter, out int plaintextLength, out byte path)
    {
        phase = 0;
        counter = 0;
        plaintextLength = 0;
        path = 0;
        if (_disposed) return OpenResult.NotOurs;
        int headerSize = _short ? ShortHeaderSize : FullHeaderSize;
        if (wire.Length < headerSize + TagSize) return OpenResult.NotOurs;
        if (BinaryPrimitives.ReadUInt32BigEndian(wire) != _sessionId) return OpenResult.NotOurs;
        ulong number;
        int pathIndex;
        if (_short)
        {
            byte counterByte = wire[4];
            phase = counterByte >> 7;
            pathIndex = counterByte & 0x7F;
            if (pathIndex >= MaxPaths) return OpenResult.NotOurs;
            uint low = ((uint)wire[5] << 16) | ((uint)wire[6] << 8) | wire[7];
            number = ReconstructNumber(_receiveWindows[phase * MaxPaths + pathIndex].Next, low);
            counter = ((ulong)(uint)phase << 63) | ((ulong)(uint)pathIndex << PathShift) | number;
        }
        else
        {
            ulong raw = BinaryPrimitives.ReadUInt64BigEndian(wire[4..12]);
            phase = (int)(raw >> 63);
            pathIndex = (int)((raw >> PathShift) & 0x7F);
            if (pathIndex >= MaxPaths) return OpenResult.NotOurs;
            number = raw & NumberMask;
            counter = raw;
        }
        path = (byte)pathIndex;
        Aes256GcmKey? key = phase == 0 ? _recv0 : _recv1;
        if (key is null) return OpenResult.NotOurs;
        int ciphertextLength = wire.Length - headerSize - TagSize;
        if (opened.Length < ciphertextLength) throw new ArgumentException("plaintext buffer is smaller than the datagram body", nameof(opened));
        Span<byte> nonce = stackalloc byte[12];
        WriteNonce(counter, nonce);
        try
        {
            key.Open(nonce, wire.Slice(headerSize, ciphertextLength), wire[^TagSize..], opened[..ciphertextLength], wire[..headerSize]);
        }
        catch (CryptographicException)
        {
            return OpenResult.AuthFailed;
        }
        if (!_receiveWindows[phase * MaxPaths + pathIndex].Accept(number)) return OpenResult.Replay;
        plaintextLength = ciphertextLength;
        return OpenResult.Ok;
    }

    /// <summary>Reconstructs a 56-bit counter around next (the number after the highest accepted), ties ahead.</summary>
    public static ulong ReconstructNumber(ulong next, uint low24)
    {
        ulong low = low24 & 0xFFFFFFUL;
        ulong n = (next & ~0xFFFFFFUL) | low;
        unchecked
        {
            if (n + HeaderHalfWindow <= next) n += HeaderWindow;
            else if (n > next + HeaderHalfWindow && n >= HeaderWindow) n -= HeaderWindow;
        }
        return n & NumberMask;
    }

    /// <summary>Reconstructs the low bits of a short-frame number around anchor; an exact half-window tie goes behind the anchor.</summary>
    public static uint ReconstructLowBits(uint anchor, uint truncated, int bits)
    {
        if (bits != 16 && bits != 24) throw new ArgumentOutOfRangeException(nameof(bits));
        uint mask = bits == 16 ? 0xFFFFu : 0xFFFFFFu;
        uint low = truncated & mask;
        uint delta = unchecked(low - anchor) & mask;
        int signed = (int)(delta << (32 - bits)) >> (32 - bits);
        return unchecked(anchor + (uint)signed);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _send0?.Dispose();
        _recv0?.Dispose();
        _send1?.Dispose();
        _recv1?.Dispose();
        _send0 = _recv0 = _send1 = _recv1 = null;
    }
}
