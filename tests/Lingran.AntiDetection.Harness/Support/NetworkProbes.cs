using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.TlsPortable;

namespace Lingran.AntiDetection.Harness;

internal sealed class ProbeStream : IAsyncDisposable
{
    public required TcpClient Tcp { get; init; }
    public required Stream Stream { get; init; }
    public string TlsVersion { get; init; } = "unknown";
    public string Alpn { get; init; } = string.Empty;
    public string? LeafSha256 { get; init; }
    public string ClientKind { get; init; } = "unknown";

    public async ValueTask DisposeAsync()
    {
        try { await Stream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { Tcp.Dispose(); } catch (Exception) { }
    }
}

internal sealed record ReadOutcome(byte[] Bytes, bool Eof, string? ErrorType, bool TimedOut);

internal sealed record Http2ProbeOutcome(
    string Outcome,
    string Status,
    int BodyLength,
    string? BodySha256,
    bool ContainsCoverMarker,
    IReadOnlyList<string> FrameTypes,
    string? ErrorType);

internal sealed record PlainTcpOutcome(bool Connected, int ReceivedBytes, string AsciiPrefix, bool Eof, bool TimedOut, string? ErrorType);

internal static class NetworkProbes
{
    public const int DefaultTimeoutMs = 1500;
    public static readonly byte[] H2Preface = Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

    public static string Hex(ReadOnlySpan<byte> data, int maximum = 64)
        => Convert.ToHexStringLower(data[..Math.Min(data.Length, maximum)]);

    public static async Task<TcpClient> ConnectTcpAsync(IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(endpoint.Address, endpoint.Port, cancellationToken).ConfigureAwait(false);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    public static async Task<ProbeStream> ConnectPlatformTlsAsync(IPEndPoint endpoint, string host, X509Certificate2 root, string alpn, SslProtocols protocols, CancellationToken cancellationToken)
    {
        TcpClient tcp = await ConnectTcpAsync(endpoint, cancellationToken).ConfigureAwait(false);
        byte[]? leafRaw = null;
        bool chainBuilt = false;
        var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, certificate, _, errors) =>
        {
            if (certificate is null) return false;
            leafRaw = certificate.GetRawCertData();
            using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(leafRaw);
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(root);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chainBuilt = chain.Build(leaf);
            return chainBuilt && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0;
        });
        try
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = protocols,
                ApplicationProtocols = [new SslApplicationProtocol(alpn)],
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowRenegotiation = false,
            }, cancellationToken).ConfigureAwait(false);
            return new ProbeStream
            {
                Tcp = tcp,
                Stream = ssl,
                TlsVersion = ssl.SslProtocol.ToString(),
                Alpn = ssl.NegotiatedApplicationProtocol.ToString(),
                LeafSha256 = leafRaw is null ? null : Convert.ToHexStringLower(SHA256.HashData(leafRaw)),
                ClientKind = "platform-sslstream",
            };
        }
        catch
        {
            try { await ssl.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            tcp.Dispose();
            throw;
        }
    }

    public static async Task<ProbeStream> ConnectPortableTlsAsync(IPEndPoint endpoint, string host, X509Certificate2 root, string alpn, CancellationToken cancellationToken)
    {
        TcpClient tcp = await ConnectTcpAsync(endpoint, cancellationToken).ConfigureAwait(false);
        try
        {
            Stream stream = await PortableTls13.ConnectAsync(tcp.GetStream(), new PortableTls13ClientOptions
            {
                TargetHost = host,
                TrustRoots = [root],
                AlpnProtocol = alpn,
                HandshakeTimeout = TimeSpan.FromSeconds(5),
                LeaveTransportOpen = false,
            }, cancellationToken).ConfigureAwait(false);
            var portable = (PortableTls13Stream)stream;
            return new ProbeStream
            {
                Tcp = tcp,
                Stream = stream,
                TlsVersion = portable.NegotiatedTlsVersion.ToString(),
                Alpn = portable.NegotiatedApplicationProtocol,
                ClientKind = "portable-tls13",
            };
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    public static async Task<ReadOutcome> ReadUpToAsync(Stream stream, int maximumBytes, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[maximumBytes];
        try
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0) return new ReadOutcome([], true, null, false);
            return new ReadOutcome(buffer[..read], false, null, false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return new ReadOutcome([], false, null, true);
        }
        catch (Exception exception) when (exception is IOException or AuthenticationException or SocketException or ObjectDisposedException)
        {
            return new ReadOutcome([], true, exception.GetType().Name, false);
        }
    }

    public static async Task<byte[]> ReadExactlyAsync(Stream stream, int count, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset), cancellationToken).ConfigureAwait(false);
            if (read <= 0) throw new EndOfStreamException("Unexpected EOF.");
            offset += read;
        }
        return buffer;
    }

    public static byte[] Http2Frame(byte type, byte flags, uint streamId, ReadOnlySpan<byte> payload)
    {
        byte[] frame = new byte[9 + payload.Length];
        frame[0] = (byte)(payload.Length >> 16);
        frame[1] = (byte)(payload.Length >> 8);
        frame[2] = (byte)payload.Length;
        frame[3] = type;
        frame[4] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(5), streamId & 0x7FFFFFFFu);
        payload.CopyTo(frame.AsSpan(9));
        return frame;
    }

    private static byte[] LiteralHeader(string name, string value)
    {
        byte[] nameBytes = Encoding.ASCII.GetBytes(name);
        byte[] valueBytes = Encoding.ASCII.GetBytes(value);
        return [0x00, (byte)nameBytes.Length, .. nameBytes, (byte)valueBytes.Length, .. valueBytes];
    }

    private static byte[] BuildGetHeaders(string authority, string path)
    {
        byte[] authorityBytes = Encoding.ASCII.GetBytes(authority);
        List<byte> block = [0x82, 0x87];
        if (path == "/") block.Add(0x84);
        else block.AddRange(LiteralHeader(":path", path));
        block.Add(0x41);
        block.Add((byte)authorityBytes.Length);
        block.AddRange(authorityBytes);
        return [.. block];
    }

    private static string DecodeStatus(ReadOnlySpan<byte> headerBlock)
    {
        if (headerBlock.Length == 0) return "none";
        byte first = headerBlock[0];
        if ((first & 0x80) != 0)
        {
            int index = first & 0x7F;
            return index switch
            {
                8 => "200",
                9 => "204",
                10 => "206",
                11 => "304",
                12 => "400",
                13 => "404",
                14 => "500",
                _ => "indexed-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture),
            };
        }
        int nameIndex = (first & 0x40) != 0 ? first & 0x3F : first & 0x0F;
        if (nameIndex == 8 && headerBlock.Length >= 4)
        {
            int length = headerBlock[1] & 0x7F;
            if (length == 3 && headerBlock.Length >= 5 && (headerBlock[1] & 0x80) == 0)
                return Encoding.ASCII.GetString(headerBlock.Slice(2, 3));
        }
        return "unknown";
    }

    public static async Task<Http2ProbeOutcome> SendHttp2GetAsync(Stream stream, string authority, string path, CancellationToken cancellationToken)
    {
        byte[] headers = BuildGetHeaders(authority, path);
        await stream.WriteAsync(H2Preface, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(Http2Frame(4, 0, 0, []), cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(Http2Frame(1, 0x5, 1, headers), cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        using var body = new MemoryStream();
        List<byte>? headerBlock = null;
        List<string> frameTypes = [];
        bool endStream = false;
        try
        {
            while (!endStream)
            {
                byte[] frameHeader = await ReadExactlyAsync(stream, 9, cancellationToken).ConfigureAwait(false);
                int length = (frameHeader[0] << 16) | (frameHeader[1] << 8) | frameHeader[2];
                byte type = frameHeader[3];
                byte flags = frameHeader[4];
                uint streamId = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.AsSpan(5)) & 0x7FFFFFFFu;
                byte[] payload = length == 0 ? [] : await ReadExactlyAsync(stream, length, cancellationToken).ConfigureAwait(false);
                frameTypes.Add(type.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + streamId.ToString(System.Globalization.CultureInfo.InvariantCulture));
                switch (type)
                {
                    case 4 when (flags & 0x1) == 0:
                        await stream.WriteAsync(Http2Frame(4, 0x1, 0, []), cancellationToken).ConfigureAwait(false);
                        break;
                    case 1 when streamId == 1:
                        headerBlock ??= [];
                        headerBlock.AddRange(payload);
                        while ((flags & 0x4) == 0)
                        {
                            byte[] continuationHeader = await ReadExactlyAsync(stream, 9, cancellationToken).ConfigureAwait(false);
                            int continuationLength = (continuationHeader[0] << 16) | (continuationHeader[1] << 8) | continuationHeader[2];
                            headerBlock.AddRange(await ReadExactlyAsync(stream, continuationLength, cancellationToken).ConfigureAwait(false));
                            flags = continuationHeader[4];
                        }
                        if ((flags & 0x1) != 0) endStream = true;
                        break;
                    case 0 when streamId == 1:
                        body.Write(payload);
                        if ((flags & 0x1) != 0) endStream = true;
                        break;
                    case 3:
                        return new Http2ProbeOutcome("rst_stream", "none", (int)body.Length, null, false, frameTypes, null);
                    case 7:
                        return new Http2ProbeOutcome("goaway", "none", (int)body.Length, null, false, frameTypes, null);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return new Http2ProbeOutcome("timeout", "none", (int)body.Length, null, false, frameTypes, null);
        }
        catch (EndOfStreamException)
        {
            return new Http2ProbeOutcome("eof_without_http2", DecodeStatus(headerBlock?.ToArray() ?? []), (int)body.Length, null, false, frameTypes, null);
        }
        catch (Exception exception) when (exception is IOException or AuthenticationException or SocketException)
        {
            return new Http2ProbeOutcome("closed", DecodeStatus(headerBlock?.ToArray() ?? []), (int)body.Length, null, false, frameTypes, exception.GetType().Name);
        }

        byte[] bodyBytes = body.ToArray();
        byte[] headerBytes = headerBlock?.ToArray() ?? [];
        string status = DecodeStatus(headerBytes);
        string text = Encoding.UTF8.GetString(bodyBytes);
        bool marker = text.Contains("Example Studio", StringComparison.Ordinal);
        return new Http2ProbeOutcome("completed", status, bodyBytes.Length, Convert.ToHexStringLower(SHA256.HashData(bodyBytes)), marker, frameTypes, null);
    }

    public static async Task<PlainTcpOutcome> PlainHttpProbeAsync(IPEndPoint endpoint, string request, CancellationToken cancellationToken)
    {
        TcpClient tcp;
        try
        {
            tcp = await ConnectTcpAsync(endpoint, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is SocketException or IOException or OperationCanceledException)
        {
            return new PlainTcpOutcome(false, 0, string.Empty, false, exception is OperationCanceledException, exception.GetType().Name);
        }
        using (tcp)
        {
            try
            {
                NetworkStream network = tcp.GetStream();
                await network.WriteAsync(Encoding.ASCII.GetBytes(request), cancellationToken).ConfigureAwait(false);
                await network.FlushAsync(cancellationToken).ConfigureAwait(false);
                ReadOutcome read = await ReadUpToAsync(network, 256, cancellationToken).ConfigureAwait(false);
                string ascii = Encoding.ASCII.GetString(read.Bytes).Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal);
                return new PlainTcpOutcome(true, read.Bytes.Length, ascii, read.Eof, read.TimedOut, read.ErrorType);
            }
            catch (Exception exception) when (exception is IOException or SocketException or OperationCanceledException)
            {
                return new PlainTcpOutcome(true, 0, string.Empty, true, exception is OperationCanceledException, exception.GetType().Name);
            }
        }
    }
}
