using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;

namespace TsubasaSharp.V1.H3Client;

internal static class H3ClientWire
{
    internal const byte FrameHello = 1;
    internal const byte FrameData = 2;
    internal const byte FrameAbort = 3;
    internal const byte FrameReady = 0x80;
    internal const byte FrameClosed = 0x81;
    internal const byte FrameError = 0x82;
    internal const int MaxControlPayload = 1 << 20;
    internal const int MaxFramePayload = 1 << 20;
    internal const int MaxDataPayload = H3ClientOptions.MaximumMaxPacketSize;
    internal const int FrameTagSize = 32;

    internal static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
    };

    internal readonly record struct Frame(byte Type, byte[] Payload);

    internal static async ValueTask<Frame> ReadFrameAsync(
        Stream stream,
        byte[]? authenticationKey,
        int maxPayload,
        CancellationToken cancellationToken)
    {
        byte[] header = new byte[5];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(1));
        if (length < 0 || length > maxPayload)
        {
            throw new InvalidDataException("The HTTP/3 helper sent an out-of-bounds IPC frame.");
        }
        byte[] payload = length == 0 ? [] : new byte[length];
        if (length > 0)
        {
            await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        }
        if (authenticationKey is not null)
        {
            byte[] suppliedTag = new byte[FrameTagSize];
            await stream.ReadExactlyAsync(suppliedTag, cancellationToken).ConfigureAwait(false);
            byte[] input = new byte[5 + payload.Length];
            header.CopyTo(input, 0);
            payload.CopyTo(input, 5);
            byte[] expectedTag = HMACSHA256.HashData(authenticationKey, input);
            if (!CryptographicOperations.FixedTimeEquals(suppliedTag, expectedTag))
            {
                throw new InvalidDataException("The HTTP/3 helper IPC frame authentication tag is invalid.");
            }
        }
        return new Frame(header[0], payload);
    }

    internal static async ValueTask WriteFrameAsync(
        Stream stream,
        byte[]? authenticationKey,
        byte type,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken)
    {
        if (payload.Length > MaxFramePayload)
        {
            throw new InvalidDataException("The IPC frame payload exceeds the protocol bound.");
        }
        int tagLength = authenticationKey is null ? 0 : FrameTagSize;
        byte[] buffer = new byte[5 + payload.Length + tagLength];
        buffer[0] = type;
        BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(1), payload.Length);
        payload.CopyTo(buffer.AsMemory(5));
        if (authenticationKey is not null)
        {
            byte[] tag = HMACSHA256.HashData(authenticationKey, buffer.AsSpan(0, 5 + payload.Length));
            tag.CopyTo(buffer, 5 + payload.Length);
        }
        await stream.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class H3HelloDto
{
    public string IpcKey { get; set; } = string.Empty;

    public string Endpoint { get; set; } = string.Empty;

    public string ServerName { get; set; } = string.Empty;

    public string BearerToken { get; set; } = string.Empty;

    public string[] TrustRootsPem { get; set; } = [];

    public int MaxPacketSize { get; set; }

    public int InitialPacketSize { get; set; }

    public int HandshakeTimeoutMs { get; set; }

    public int IdleTimeoutMs { get; set; }

    public int KeepAliveMs { get; set; }

    public int SettingsTimeoutMs { get; set; }
}

internal sealed class H3ReadyDto
{
    public int TLSVersion { get; set; }

    public string ALPN { get; set; } = string.Empty;

    public int QUICVersion { get; set; }

    public bool DidResume { get; set; }

    public bool Used0Rtt { get; set; }

    public bool RemoteDatagrams { get; set; }

    public bool LocalDatagrams { get; set; }

    public bool ExtendedConnect { get; set; }

    public int MaxPacketSize { get; set; }

    public int DatagramPayloadCap { get; set; }
}

internal sealed class H3ErrorDto
{
    public string Kind { get; set; } = string.Empty;

    public string Code { get; set; } = string.Empty;

    public string Message { get; set; } = string.Empty;

    public int HTTPStatus { get; set; }
}

internal sealed class H3ClosedDto
{
    public string Reason { get; set; } = string.Empty;

    public string Detail { get; set; } = string.Empty;
}
