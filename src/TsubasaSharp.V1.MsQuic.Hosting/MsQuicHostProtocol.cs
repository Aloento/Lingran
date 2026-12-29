using System.Buffers.Binary;
using System.Net.Security;
using System.Text;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;

namespace TsubasaSharp.V1.MsQuic.Hosting;

/// <summary>Thrown for a malformed or incomplete bounded admission preamble.</summary>
internal sealed class MsQuicHostProtocolException : Exception
{
    public MsQuicHostProtocolException(string message) : base(message) { }
}

/// <summary>Bounded bearer admission preamble exchanged on the QUIC stream before any TS1 frame or session.</summary>
internal static class MsQuicHostProtocol
{
    internal const string AlpnText = "ts1-msquic-direct/1";
    internal static readonly SslApplicationProtocol Alpn = new(AlpnText);
    internal static readonly byte[] AdmissionMagic = [0x54, 0x53, 0x31, 0x51]; // ASCII TS1Q
    internal const byte AdmissionVersion = 1;
    internal const byte AdmissionReserved = 0;
    internal const int AdmissionHeaderSize = 8;
    internal const int MaximumTokenBytes = BearerTokenFormat.EncodedSecretLength;
    internal const int MaximumAdmissionBytes = AdmissionHeaderSize + MaximumTokenBytes;
    internal const byte Accepted = 0;
    internal const byte Rejected = 1;
    internal const long AuthenticationRejectedCloseCode = 0x1001;
    internal const long CapacityExceededCloseCode = 0x1002;
    internal const long ProtocolViolationCloseCode = 0x1003;
    internal const long ServerShutdownCloseCode = 0x1004;
    internal const long HandlerFailureCloseCode = 0x1005;

    internal static byte[] EncodeAdmission(string token)
    {
        if (token is null || token.Length is < 1 or > MaximumTokenBytes || !BearerTokenFormat.IsWellFormed(token.AsSpan()))
            throw new MsQuicHostProtocolException("The direct MsQuic admission credential is not a canonical 256-bit bearer token.");

        byte[] preamble = new byte[AdmissionHeaderSize + token.Length];
        AdmissionMagic.CopyTo(preamble, 0);
        preamble[4] = AdmissionVersion;
        preamble[5] = AdmissionReserved;
        BinaryPrimitives.WriteUInt16BigEndian(preamble.AsSpan(6, 2), checked((ushort)token.Length));
        int written = Encoding.ASCII.GetBytes(token.AsSpan(), preamble.AsSpan(AdmissionHeaderSize));
        if (written != token.Length) throw new MsQuicHostProtocolException("The admission credential could not be encoded.");
        return preamble;
    }

    internal static async ValueTask WriteAdmissionRequestAsync(MsQuicStream stream, string token, CancellationToken cancellationToken)
    {
        byte[] preamble = EncodeAdmission(token);
        await stream.WriteAsync(preamble, completeWrites: false, cancellationToken).ConfigureAwait(false);
    }

    internal static async ValueTask<string> ReadAdmissionRequestAsync(MsQuicStream stream, CancellationToken cancellationToken)
    {
        byte[] header = new byte[AdmissionHeaderSize];
        if (!await ReadExactlyAsync(stream, header, cancellationToken).ConfigureAwait(false))
            throw new MsQuicHostProtocolException("The QUIC stream ended before the bounded admission header was complete.");
        if (!header.AsSpan(0, 4).SequenceEqual(AdmissionMagic))
            throw new MsQuicHostProtocolException("The QUIC stream did not start with the direct TS1 admission preamble.");
        if (header[4] != AdmissionVersion || header[5] != AdmissionReserved)
            throw new MsQuicHostProtocolException("The direct TS1 admission preamble version or reserved flags are unsupported.");

        int length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(6, 2));
        if (length is < 1 or > MaximumTokenBytes)
            throw new MsQuicHostProtocolException("The direct TS1 admission preamble length is outside the bounded range.");

        byte[] body = new byte[length];
        if (!await ReadExactlyAsync(stream, body, cancellationToken).ConfigureAwait(false))
            throw new MsQuicHostProtocolException("The QUIC stream ended before the bounded admission credential was complete.");
        string token = Encoding.ASCII.GetString(body);
        if (!BearerTokenFormat.IsWellFormed(token.AsSpan()))
            throw new MsQuicHostProtocolException("The direct TS1 admission credential is not a canonical 256-bit bearer token.");
        return token;
    }

    internal static async ValueTask WriteAdmissionResponseAsync(MsQuicStream stream, byte response, CancellationToken cancellationToken)
    {
        if (response is not (Accepted or Rejected)) throw new ArgumentOutOfRangeException(nameof(response));
        byte[] one = [response];
        await stream.WriteAsync(one, completeWrites: false, cancellationToken).ConfigureAwait(false);
    }

    internal static async ValueTask<byte> ReadAdmissionResponseAsync(MsQuicStream stream, CancellationToken cancellationToken)
    {
        byte[] response = new byte[1];
        if (!await ReadExactlyAsync(stream, response, cancellationToken).ConfigureAwait(false))
            throw new MsQuicHostProtocolException("The QUIC stream ended before the direct TS1 admission response arrived.");
        if (response[0] is not (Accepted or Rejected))
            throw new MsQuicHostProtocolException("The direct TS1 admission response is invalid.");
        return response[0];
    }

    private static async ValueTask<bool> ReadExactlyAsync(MsQuicStream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read == 0) return false;
            if (read < 0 || read > buffer.Length - offset)
                throw new MsQuicHostProtocolException("The QUIC stream returned an invalid read count.");
            offset += read;
        }
        return true;
    }
}