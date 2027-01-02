using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Lingran.Auth;

namespace Lingran.StreamCore.Security;

/// <summary>
/// StreamCore admission codec and in-band admission exchange: an 8-byte header (ASCII "LRAQ",
/// version 1, reserved 0, big-endian uint16 token length), the ASCII token body, and a one-byte
/// response (0 Accepted, 1 Rejected). Callers must run these helpers inside an authenticated TLS 1.3
/// <see cref="System.Net.Security.SslStream"/> session and never put credentials in plaintext.
/// </summary>
public static class StreamCoreTlsAdmission
{
    /// <summary>Four-byte ASCII magic: StreamCore admission.</summary>
    public static ReadOnlySpan<byte> Magic => [0x4C, 0x52, 0x41, 0x51];

    /// <summary>The only supported admission preamble version.</summary>
    public const byte Version = 1;

    /// <summary>The only supported reserved/padding byte value.</summary>
    public const byte Reserved = 0;

    /// <summary>Fixed preamble header length in bytes (magic 4 + version 1 + reserved 1 + big-endian length 2).</summary>
    public const int HeaderSize = 8;

    /// <summary>Maximum token body length: the canonical 43-character 256-bit bearer token.</summary>
    public const int MaximumTokenBytes = BearerTokenFormat.EncodedSecretLength;

    /// <summary>Largest legal admission request in bytes (8-byte header + 43-byte token).</summary>
    public const int MaximumFrameBytes = HeaderSize + MaximumTokenBytes;

    /// <summary>Response byte accepting the credential.</summary>
    public const byte Accepted = 0;

    /// <summary>Response byte rejecting the credential. All rejection reasons use this same byte.</summary>
    public const byte Rejected = 1;

    /// <summary>Encodes one canonical StreamCore admission request frame without sending it.</summary>
    /// <param name="token">Canonical 43-character Base64url bearer token.</param>
    /// <returns>The exact 8-byte header followed by the ASCII token bytes.</returns>
    public static byte[] EncodeRequest(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (token.Length is < 1 or > MaximumTokenBytes || !BearerTokenFormat.IsWellFormed(token.AsSpan()))
            throw new ArgumentException("The StreamCore bearer credential must be a canonical 256-bit Base64url token.", nameof(token));

        byte[] frame = new byte[HeaderSize + token.Length];
        Magic.CopyTo(frame);
        frame[4] = Version;
        frame[5] = Reserved;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(6, 2), checked((ushort)token.Length));
        int written = Encoding.ASCII.GetBytes(token.AsSpan(), frame.AsSpan(HeaderSize));
        if (written != token.Length)
            throw new InvalidOperationException("The StreamCore bearer credential could not be encoded as ASCII.");
        return frame;
    }

    /// <summary>Writes one StreamCore admission request to the stream. Must only be called inside TLS.</summary>
    public static async ValueTask WriteRequestAsync(Stream stream, string token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        byte[] frame = EncodeRequest(token);
        try
        {
            await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(frame);
        }
    }

    /// <summary>Reads one bounded StreamCore admission request from the stream and returns its canonical token.</summary>
    /// <exception cref="StreamCoreTlsException">The frame is missing, truncated, oversized, malformed or non-canonical.</exception>
    public static async ValueTask<string> ReadRequestAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        byte[] header = new byte[HeaderSize];
        if (!await ReadExactlyAsync(stream, header, cancellationToken).ConfigureAwait(false))
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionTruncated, "The StreamCore admission header ended before it was complete.");

        if (!header.AsSpan(0, 4).SequenceEqual(Magic))
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionMalformed, "The StreamCore admission frame did not start with the StreamCore admission magic.");
        if (header[4] != Version || header[5] != Reserved)
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionMalformed, "The StreamCore admission frame version or reserved byte is unsupported.");

        int length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(6, 2));
        if (length == 0)
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionMissingToken, "The StreamCore admission frame declared an empty bearer token.");
        if (length > MaximumTokenBytes)
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionOversized, $"The StreamCore admission token length {length} exceeds the maximum {MaximumTokenBytes} bytes.");

        byte[] body = new byte[length];
        try
        {
            if (!await ReadExactlyAsync(stream, body, cancellationToken).ConfigureAwait(false))
                throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionTruncated, "The StreamCore admission token ended before it was complete.");
            string token = Encoding.ASCII.GetString(body);
            if (!BearerTokenFormat.IsWellFormed(token.AsSpan()))
                throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionMalformed, "The StreamCore admission credential is not a canonical 256-bit Base64url token.");
            return token;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }
    }

    /// <summary>Writes the single-byte StreamCore admission response (Accepted or Rejected) and flushes it.</summary>
    public static async ValueTask WriteResponseAsync(Stream stream, byte response, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (response is not (Accepted or Rejected))
            throw new ArgumentOutOfRangeException(nameof(response), response, "The StreamCore admission response must be Accepted (0) or Rejected (1).");
        byte[] one = [response];
        await stream.WriteAsync(one, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads and validates the single-byte StreamCore admission response.</summary>
    public static async ValueTask<byte> ReadResponseAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        byte[] response = new byte[1];
        if (!await ReadExactlyAsync(stream, response, cancellationToken).ConfigureAwait(false))
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionTruncated, "The StreamCore admission response ended before it arrived.");
        if (response[0] is not (Accepted or Rejected))
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionMalformed, "The StreamCore admission response byte is invalid.");
        return response[0];
    }

    /// <summary>
    /// Client-side StreamCore admission exchange: sends the credential and reads the server response.
    /// A Rejected response raises <see cref="StreamCoreTlsException"/> with kind <see cref="StreamCoreTlsFailureKind.AdmissionRejected"/>;
    /// no admission reason is returned to the client.
    /// </summary>
    public static async ValueTask ClientAdmitAsync(Stream stream, string token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        await WriteRequestAsync(stream, token, cancellationToken).ConfigureAwait(false);
        byte response = await ReadResponseAsync(stream, cancellationToken).ConfigureAwait(false);
        if (response == Rejected)
            throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionRejected, "The StreamCore bearer credential was rejected by the peer.");
    }

    /// <summary>
    /// Server-side StreamCore admission exchange using the existing product bearer-token contract. Reads one bounded frame,
    /// invokes the authenticator, and writes Accepted (returning the identity) or Rejected (raising
    /// <see cref="StreamCoreTlsException"/> with <see cref="StreamCoreTlsException.AdmissionFailureReason"/>).
    /// Malformed/missing/oversized/truncated frames fail closed without invoking the authenticator and without
    /// writing an acceptance. Authenticator exceptions fail closed as a rejection.
    /// </summary>
    public static async ValueTask<BearerTokenIdentity> AcceptAsync(
        Stream stream,
        Func<string, CancellationToken, ValueTask<BearerTokenAuthenticationResult>> authenticator,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(authenticator);
        string token = await ReadRequestAsync(stream, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();

        BearerTokenAuthenticationResult result;
        try
        {
            result = await authenticator(token, cancellationToken).AsTask().WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            result = default;
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (!result.Succeeded || result.Identity is null)
        {
            try
            {
                await WriteResponseAsync(stream, Rejected, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception)
            {
                // Fail closed: the original rejection classification wins even if the peer already vanished.
            }
            throw new StreamCoreTlsException(
                StreamCoreTlsFailureKind.AdmissionRejected,
                "The StreamCore bearer credential was rejected.",
                innerException: null,
                admissionFailureReason: result.FailureReason);
        }

        await WriteResponseAsync(stream, Accepted, cancellationToken).ConfigureAwait(false);
        return result.Identity;
    }

    /// <summary>Server-side StreamCore admission exchange backed directly by the existing <see cref="BearerTokenService"/>.</summary>
    public static ValueTask<BearerTokenIdentity> AcceptAsync(Stream stream, BearerTokenService authenticator, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authenticator);
        return AcceptAsync(stream, (token, tokenCancellation) => authenticator.AuthenticateAsync(token, tokenCancellation), cancellationToken);
    }

    private static async ValueTask<bool> ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read == 0)
                return false;
            if (read < 0 || read > buffer.Length - offset)
                throw new StreamCoreTlsException(StreamCoreTlsFailureKind.AdmissionMalformed, "The admission stream returned an invalid read count.");
            offset += read;
        }
        return true;
    }
}
