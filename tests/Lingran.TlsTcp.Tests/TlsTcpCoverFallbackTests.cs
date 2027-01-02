using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.ClientHost;
using Lingran.Cover;
using Lingran.Cover.Certificates;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.StreamCore.Security;
using Lingran.TlsPortable;
using Lingran.TlsTcp.Portable;

namespace Lingran.TlsTcp.Tests;

/// <summary>
/// Offline active-probe and cover-parity checks for the TLS-TCP listener in front of a real loopback Kestrel
/// CoverServer. Every connection is real loopback TCP; the front-door TLS is TLS 1.3 through the portable backend.
/// These tests are local interop evidence only and are not public red-team or long-sampling evidence.
/// </summary>
public sealed class TlsTcpCoverFallbackTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    private static async Task<Stream> ConnectOuterTlsAsync(IPEndPoint endpoint, X509Certificate2 trustRoot, string[]? alpnProtocols, bool omitAlpn, CancellationToken cancellationToken)
    {
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(endpoint.Address, endpoint.Port, cancellationToken);
            var options = new PortableTls13ClientOptions
            {
                TargetHost = RealKestrelCoverFixture.Host,
                TrustRoots = [trustRoot],
                AlpnProtocols = alpnProtocols ?? [],
                OmitApplicationProtocol = omitAlpn,
                HandshakeTimeout = TimeSpan.FromSeconds(8),
                LeaveTransportOpen = false,
            };
            return await PortableTls13.ConnectAsync(client.GetStream(), options, cancellationToken);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task<Stream> ConnectDirectAsync(RealKestrelCoverFixture cover, string[]? alpnProtocols, CancellationToken cancellationToken)
    {
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, cover.Port, cancellationToken);
            var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false, (_, certificate, _, _) =>
                certificate is not null && certificate.GetRawCertData().AsSpan().SequenceEqual(cover.LeafRaw));
            try
            {
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = RealKestrelCoverFixture.Host,
                    EnabledSslProtocols = SslProtocols.None,
                    ApplicationProtocols = alpnProtocols is null ? [] : alpnProtocols.Select(static alpn => new SslApplicationProtocol(alpn)).ToList(),
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    AllowRenegotiation = false,
                }, cancellationToken);
                return ssl;
            }
            catch
            {
                await ssl.DisposeAsync();
                throw;
            }
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task<byte[]> ExchangeHttp11Async(Stream tls, string request, CancellationToken cancellationToken)
    {
        await using (tls)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(request);
            await tls.WriteAsync(bytes, cancellationToken);
            await tls.FlushAsync(cancellationToken);
            return await ReadHttp11ResponseAsync(tls, cancellationToken);
        }
    }

    private static async Task<byte[]> ReadHttp11ResponseAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var headerBytes = new MemoryStream();
        byte[] single = new byte[1];
        while (true)
        {
            int read;
            try { read = await stream.ReadAsync(single, cancellationToken); }
            catch (Exception) when (!cancellationToken.IsCancellationRequested) { read = 0; }
            if (read <= 0) break;
            headerBytes.WriteByte(single[0]);
            if (headerBytes.Length > 64 * 1024) throw new IOException("HTTP/1.1 response headers exceeded 64 KiB.");
            if (headerBytes.Length >= 4)
            {
                byte[] buffered = headerBytes.GetBuffer();
                int length = (int)headerBytes.Length;
                if (buffered[length - 4] == '\r' && buffered[length - 3] == '\n' && buffered[length - 2] == '\r' && buffered[length - 1] == '\n') break;
            }
        }
        byte[] headers = headerBytes.ToArray();
        if (headers.Length == 0) return [];
        int contentLength = -1;
        string headerText = Encoding.ASCII.GetString(headers);
        foreach (string line in headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            if (line.AsSpan(0, colon).Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(line.AsSpan(colon + 1).Trim(), out int parsed)) contentLength = parsed;
        }
        using var response = new MemoryStream();
        response.Write(headers);
        if (contentLength >= 0)
        {
            byte[] body = new byte[contentLength];
            int offset = 0;
            while (offset < contentLength)
            {
                int read = await stream.ReadAsync(body.AsMemory(offset, contentLength - offset), cancellationToken);
                if (read <= 0) throw new IOException("The connection closed before the declared HTTP/1.1 body completed.");
                offset += read;
            }
            response.Write(body);
        }
        else
        {
            byte[] buffer = new byte[4096];
            while (true)
            {
                int read;
                try { read = await stream.ReadAsync(buffer, cancellationToken); }
                catch (Exception) when (!cancellationToken.IsCancellationRequested) { read = 0; }
                if (read <= 0) break;
                response.Write(buffer, 0, read);
            }
        }
        return response.ToArray();
    }

    private static string NormalizeHttp11(byte[] response)
    {
        if (response.Length == 0) return "<empty>";
        string raw = Encoding.UTF8.GetString(response);
        int split = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (split < 0) return raw;
        string[] headerLines = raw[..split].Split("\r\n");
        IEnumerable<string> kept = headerLines.Skip(1)
            .Where(static line => !line.StartsWith("Date:", StringComparison.OrdinalIgnoreCase))
            .OrderBy(static line => line, StringComparer.Ordinal);
        return headerLines[0] + "\n" + string.Join("\n", kept) + "\n\n" + raw[(split + 4)..];
    }

    private static int StatusCode(byte[] response)
    {
        int end = response.AsSpan().IndexOf("\r\n"u8);
        string statusLine = Encoding.ASCII.GetString(end < 0 ? response : response.AsSpan(0, end));
        string[] parts = statusLine.Split(' ');
        Assert.True(parts.Length >= 2, "Malformed status line: " + statusLine);
        return int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture);
    }

    private static byte[] Http2Frame(byte type, byte flags, uint streamId, ReadOnlySpan<byte> payload)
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

    private static async Task<(string Status, byte[] HeaderBlock, byte[] Body)> MinimalHttp2GetAsync(Stream stream, string authority, CancellationToken cancellationToken)
    {
        byte[] preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray();
        await stream.WriteAsync(preface, cancellationToken);
        await stream.WriteAsync(Http2Frame(4, 0, 0, []), cancellationToken);
        byte[] authorityBytes = Encoding.ASCII.GetBytes(authority);
        byte[] headers = [0x82, 0x87, 0x84, 0x41, (byte)authorityBytes.Length, .. authorityBytes];
        await stream.WriteAsync(Http2Frame(1, 0x5, 1, headers), cancellationToken);
        await stream.FlushAsync(cancellationToken);

        using var body = new MemoryStream();
        List<byte>? headerBlock = null;
        bool endStream = false;
        while (!endStream)
        {
            byte[] frameHeader = await TlsTcpTestData.ReadExactlyAsync(stream, 9, cancellationToken);
            int length = (frameHeader[0] << 16) | (frameHeader[1] << 8) | frameHeader[2];
            byte type = frameHeader[3];
            byte flags = frameHeader[4];
            uint streamId = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.AsSpan(5)) & 0x7FFFFFFFu;
            byte[] payload = length == 0 ? [] : await TlsTcpTestData.ReadExactlyAsync(stream, length, cancellationToken);
            switch (type)
            {
                case 4 when (flags & 0x1) == 0:
                    await stream.WriteAsync(Http2Frame(4, 0x1, 0, []), cancellationToken);
                    break;
                case 1 when streamId == 1:
                    headerBlock ??= [];
                    headerBlock.AddRange(payload);
                    while ((flags & 0x4) == 0)
                    {
                        byte[] continuation = await TlsTcpTestData.ReadExactlyAsync(stream, 9, cancellationToken);
                        int continuationLength = (continuation[0] << 16) | (continuation[1] << 8) | continuation[2];
                        Assert.Equal(9, continuation[3]);
                        Assert.Equal(1u, BinaryPrimitives.ReadUInt32BigEndian(continuation.AsSpan(5)) & 0x7FFFFFFFu);
                        headerBlock.AddRange(await TlsTcpTestData.ReadExactlyAsync(stream, continuationLength, cancellationToken));
                        flags = continuation[4];
                    }
                    if ((flags & 0x1) != 0) endStream = true;
                    break;
                case 0 when streamId == 1:
                    body.Write(payload);
                    if ((flags & 0x1) != 0) endStream = true;
                    break;
                case 3:
                    throw new IOException("HTTP/2 RST_STREAM received");
                case 7:
                    throw new IOException("HTTP/2 GOAWAY received");
            }
        }
        byte[] headersBlock = headerBlock?.ToArray() ?? [];
        string status = headersBlock.Length > 0 && (headersBlock[0] & 0x80) != 0
            ? ((headersBlock[0] & 0x7F) switch
            {
                8 => "200",
                9 => "204",
                10 => "206",
                11 => "304",
                12 => "400",
                13 => "404",
                14 => "500",
                int index => "indexed-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture),
            })
            : "unknown";
        return (status, headersBlock, body.ToArray());
    }

    private static byte[] CurrentPreamble() => TlsTcpCarrierPreamble.Encode(RandomNumberGenerator.GetBytes(16));

    [Theory]
    [InlineData("/")]
    [InlineData("/about")]
    [InlineData("/probe-unknown-path")]
    public async Task Unauthenticated_HTTP11_probe_matches_direct_Kestrel_cover(string path)
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        SyntheticCertFixture cert = cover.Cert;
        await using TlsTcpTestServer edge = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        string request = $"GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\nConnection: close\r\n\r\n";
        byte[] direct = await ExchangeHttp11Async(await ConnectDirectAsync(cover, ["http/1.1"], timeout.Token), request, timeout.Token);
        await using Stream outer = await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, ["http/1.1"], omitAlpn: false, timeout.Token);
        var portable = Assert.IsType<PortableTls13Stream>(outer);
        Assert.Equal(new Version(1, 3), portable.NegotiatedTlsVersion);
        Assert.Equal("http/1.1", portable.NegotiatedApplicationProtocol);
        byte[] throughEdge = await ExchangeHttp11Async(outer, request, timeout.Token);

        Assert.Equal(NormalizeHttp11(direct), NormalizeHttp11(throughEdge));
        string text = Encoding.UTF8.GetString(throughEdge);
        Assert.DoesNotContain("\r\nServer:", text, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(path == "/probe-unknown-path" ? 404 : 200, StatusCode(throughEdge));
        if (path == "/") Assert.Contains("Example Studio", text, StringComparison.Ordinal);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => edge.Server.GetStats().CoverFallbacks == 1, Wait));
        TlsTcpServerStats stats = edge.Server.GetStats();
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.AdmissionFailures);
        Assert.Equal(0, stats.CoverFallbackFailures);
        Assert.Equal(0, edge.Connector.Calls);
        Assert.Equal(0, edge.Authorizer.Calls);
    }

    [Fact]
    public async Task Unauthenticated_HTTP2_probe_gets_real_Kestrel_cover_and_matches_direct()
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        SyntheticCertFixture cert = cover.Cert;
        await using TlsTcpTestServer edge = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        (string Status, byte[] HeaderBlock, byte[] Body) direct;
        await using (Stream tls = await ConnectDirectAsync(cover, ["h2"], timeout.Token))
        {
            direct = await MinimalHttp2GetAsync(tls, "localhost", timeout.Token);
        }
        (string Status, byte[] HeaderBlock, byte[] Body) throughEdge;
        await using (Stream tls = await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, ["h2"], omitAlpn: false, timeout.Token))
        {
            Assert.Equal("h2", Assert.IsType<PortableTls13Stream>(tls).NegotiatedApplicationProtocol);
            throughEdge = await MinimalHttp2GetAsync(tls, "localhost", timeout.Token);
        }

        Assert.Equal("200", direct.Status);
        Assert.Equal("200", throughEdge.Status);
        Assert.Contains("Example Studio", Encoding.UTF8.GetString(throughEdge.Body), StringComparison.Ordinal);
        Assert.Equal(direct.Status, throughEdge.Status);
        Assert.Equal(direct.Body, throughEdge.Body);
        Assert.NotEmpty(throughEdge.HeaderBlock);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => edge.Server.GetStats().CoverFallbacks == 1, Wait));
        TlsTcpServerStats stats = edge.Server.GetStats();
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.AdmissionFailures);
        Assert.Equal(0, stats.CoverFallbackFailures);
        Assert.Equal(0, edge.Connector.Calls);
        Assert.Equal(0, edge.Authorizer.Calls);
    }

    [Fact]
    public async Task TLS13_front_door_negotiates_h2_and_http11_from_standard_browser_ALPN_lists()
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        SyntheticCertFixture cert = cover.Cert;
        await using TlsTcpTestServer edge = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using (Stream h2 = await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, ["http/1.1", "h2"], omitAlpn: false, timeout.Token))
        {
            Assert.Equal("h2", Assert.IsType<PortableTls13Stream>(h2).NegotiatedApplicationProtocol);
        }
        await using (Stream http11 = await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, ["http/1.1"], omitAlpn: false, timeout.Token))
        {
            Assert.Equal("http/1.1", Assert.IsType<PortableTls13Stream>(http11).NegotiatedApplicationProtocol);
        }
        Assert.Equal(0, edge.Server.GetStats().AcceptedSessions);
    }

    [Fact]
    public async Task Client_without_ALPN_gets_real_cover_HTTP11_and_matches_direct()
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        SyntheticCertFixture cert = cover.Cert;
        await using TlsTcpTestServer edge = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        const string request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        byte[] direct = await ExchangeHttp11Async(await ConnectDirectAsync(cover, null, timeout.Token), request, timeout.Token);
        await using Stream outer = await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, null, omitAlpn: true, timeout.Token);
        Assert.Equal(string.Empty, Assert.IsType<PortableTls13Stream>(outer).NegotiatedApplicationProtocol);
        byte[] throughEdge = await ExchangeHttp11Async(outer, request, timeout.Token);
        Assert.Equal(200, StatusCode(direct));
        Assert.Equal(NormalizeHttp11(direct), NormalizeHttp11(throughEdge));
        Assert.Contains("Example Studio", Encoding.UTF8.GetString(throughEdge), StringComparison.Ordinal);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => edge.Server.GetStats().CoverFallbacks == 1, Wait));
        Assert.Equal(0, edge.Server.GetStats().AcceptedSessions);
    }

    [Fact]
    public async Task Client_offering_only_an_unknown_ALPN_is_rejected_by_TLS_without_reaching_cover()
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        SyntheticCertFixture cert = cover.Cert;
        await using TlsTcpTestServer edge = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        Exception? error = await Record.ExceptionAsync(async () =>
        {
            await using Stream _ = await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, ["ftp"], omitAlpn: false, timeout.Token);
        });
        Assert.NotNull(error);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => edge.Server.GetStats().HandshakeFailures >= 1, Wait));
        TlsTcpServerStats stats = edge.Server.GetStats();
        Assert.Equal(0, stats.CoverFallbacks);
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.AdmissionFailures);
        Assert.Equal(0, edge.Connector.Calls);
        Assert.Equal(0, edge.Authorizer.Calls);
    }

    [Theory]
    [InlineData("wrong-bearer", 1)]
    [InlineData("malformed-admission", 1)]
    [InlineData("missing-bearer", 1)]
    [InlineData("wrong-preamble-version", 0)]
    public async Task Wrong_malformed_or_missing_bearer_gets_the_same_real_cover_400_as_direct(string probe, int expectedAdmissionFailures)
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        SyntheticCertFixture cert = cover.Cert;
        await using TlsTcpTestServer edge = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        byte[] payload = probe switch
        {
            "wrong-bearer" => [.. CurrentPreamble(), .. StreamCoreTlsAdmission.EncodeRequest(new string('A', 43)), .. "\r\n\r\n"u8],
            "malformed-admission" => [.. CurrentPreamble(), 0x4e, 0x4f, 0x50, 0x45, 0x01, 0x00, 0x00, 0x01, 0x41, .. "\r\n\r\n"u8],
            "missing-bearer" => [.. CurrentPreamble(), .. Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")],
            "wrong-preamble-version" => LegacyVersionPreamble(),
            _ => throw new ArgumentOutOfRangeException(nameof(probe)),
        };
        string request = Encoding.Latin1.GetString(payload);
        byte[] direct = await ExchangeHttp11Async(await ConnectDirectAsync(cover, ["http/1.1"], timeout.Token), request, timeout.Token);
        await using Stream outer = await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, ["http/1.1"], omitAlpn: false, timeout.Token);
        byte[] throughEdge = await ExchangeHttp11Async(outer, request, timeout.Token);

        Assert.Equal(400, StatusCode(direct));
        Assert.Equal(NormalizeHttp11(direct), NormalizeHttp11(throughEdge));
        Assert.NotEqual(StreamCoreTlsAdmission.Rejected, throughEdge[0]);
        Assert.Equal((byte)'H', throughEdge[0]);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => edge.Server.GetStats().CoverFallbacks == 1, Wait));
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => edge.Server.GetStats().AdmissionFailures == expectedAdmissionFailures, Wait));
        TlsTcpServerStats stats = edge.Server.GetStats();
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.CoverFallbackFailures);
        Assert.Equal(0, edge.Connector.Calls);
        Assert.Equal(0, edge.Authorizer.Calls);
    }

    private static byte[] LegacyVersionPreamble()
    {
        byte[] preamble = CurrentPreamble();
        preamble[4] = 2;
        return [.. preamble, .. "\r\n\r\n"u8];
    }

    [Fact]
    public async Task Parallel_mixed_probes_are_independently_served_by_the_real_cover()
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        SyntheticCertFixture cert = cover.Cert;
        await using TlsTcpTestServer edge = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host), maxSessions: 16);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        const string request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        byte[] direct = await ExchangeHttp11Async(await ConnectDirectAsync(cover, ["http/1.1"], timeout.Token), request, timeout.Token);
        string expected = NormalizeHttp11(direct);
        Task<string>[] probes = Enumerable.Range(0, 6).Select(async index =>
        {
            Stream outer = index % 2 == 0
                ? await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, ["http/1.1"], omitAlpn: false, timeout.Token)
                : await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, null, omitAlpn: true, timeout.Token);
            byte[] response = await ExchangeHttp11Async(outer, request, timeout.Token);
            return NormalizeHttp11(response);
        }).ToArray();
        string[] results = await Task.WhenAll(probes);
        Assert.All(results, result => Assert.Equal(expected, result));
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => edge.Server.GetStats().CoverFallbacks == 6, Wait));
        TlsTcpServerStats stats = edge.Server.GetStats();
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.AdmissionFailures);
        Assert.Equal(0, stats.CoverFallbackFailures);
        Assert.Equal(0, edge.Connector.Calls);
        Assert.Equal(0, edge.Authorizer.Calls);
    }

    [Fact]
    public async Task Cover_fallback_refuses_a_mismatched_cover_certificate_and_closes_the_probe()
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer edge = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using Stream outer = await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, ["http/1.1"], omitAlpn: false, timeout.Token);
        byte[] response = await ExchangeHttp11Async(outer, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", timeout.Token);
        Assert.Empty(response);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => edge.Server.GetStats().CoverFallbackFailures == 1, Wait));
        TlsTcpServerStats stats = edge.Server.GetStats();
        Assert.Equal(1, stats.CoverFallbacks);
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, edge.Connector.Calls);
    }

    [Fact]
    public async Task Idle_slow_HTTP_probe_is_closed_by_the_cover_fallback_idle_timeout()
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        SyntheticCertFixture cert = cover.Cert;
        await using TlsTcpTestServer edge = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host),
            coverFallbackIdleTimeout: TimeSpan.FromSeconds(5));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using Stream outer = await ConnectOuterTlsAsync(edge.EndPoint, cert.Root, ["http/1.1"], omitAlpn: false, timeout.Token);
        await outer.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: localhost\r\n"), timeout.Token);
        await outer.FlushAsync(timeout.Token);
        var stopwatch = Stopwatch.StartNew();
        byte[] buffer = new byte[256];
        int read;
        try { read = await outer.ReadAsync(buffer, timeout.Token); }
        catch (Exception) when (!timeout.IsCancellationRequested) { read = -1; }
        stopwatch.Stop();
        Assert.True(read <= 0, "An idle partial HTTP probe must not receive a response and must be closed.");
        Assert.InRange(stopwatch.Elapsed, TimeSpan.FromSeconds(4), TimeSpan.FromSeconds(16));
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => edge.Server.GetStats().CoverFallbacks == 1, Wait));
        TlsTcpServerStats stats = edge.Server.GetStats();
        Assert.Equal(0, stats.CoverFallbackFailures);
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.AdmissionFailures);
    }

    [Fact]
    public async Task Cover_fallback_idle_timeout_is_bounded()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var fallback = new TlsTcpCoverFallback("127.0.0.1", 443, RealKestrelCoverFixture.Host);
        await Assert.ThrowsAnyAsync<ArgumentException>(() => TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: fallback, coverFallbackIdleTimeout: TimeSpan.FromSeconds(1)));
        await Assert.ThrowsAnyAsync<ArgumentException>(() => TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance,
            coverFallback: fallback, coverFallbackIdleTimeout: TimeSpan.FromMinutes(11)));
    }

    [Fact]
    public async Task Authenticated_session_still_echoes_through_a_cover_enabled_server_without_contacting_cover()
    {
        await using RealKestrelCoverFixture cover = await RealKestrelCoverFixture.StartAsync();
        SyntheticCertFixture cert = cover.Cert;
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, TlsTcpTestData.RealStreamFactory,
            coverFallback: new TlsTcpCoverFallback("127.0.0.1", cover.Port, RealKestrelCoverFixture.Host));
        var session = TlsTcpTestData.Session(server, cert, TlsTcpTestData.RealStreamFactory);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            await session.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
            await using IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
            byte[] payload = TlsTcpTestData.Payload(70_001, 0x5A);
            Task write = Task.Run(async () =>
            {
                await TlsTcpTestData.WriteAllFlowAsync(flow, payload, timeout.Token);
                await flow.CompleteWritesAsync(timeout.Token);
            }, timeout.Token);
            byte[] echoed = await TlsTcpTestData.ReadToEndFlowAsync(flow, timeout.Token);
            await write;
            Assert.Equal(payload, echoed);
            Assert.Equal(1, server.Server.GetStats().AcceptedSessions);
            Assert.Equal(0, server.Server.GetStats().CoverFallbacks);
            Assert.True(server.Connector.Calls >= 1);
        }
        finally
        {
            await session.CloseAsync();
        }
    }
}

/// <summary>Real loopback Kestrel CoverServer with a synthetic CA leaf used as the cover origin.</summary>
internal sealed class RealKestrelCoverFixture : IAsyncDisposable
{
    public const string Host = "localhost";
    private readonly SyntheticCertFixture _cert;

    private RealKestrelCoverFixture(CoverServer server, SyntheticCertFixture cert, byte[] leafRaw)
    {
        Server = server;
        _cert = cert;
        LeafRaw = leafRaw;
    }

    public CoverServer Server { get; }
    public byte[] LeafRaw { get; }
    public SyntheticCertFixture Cert => _cert;
    public X509Certificate2 Root => _cert.Root;
    public int Port => Server.BoundPort;

    public static async Task<RealKestrelCoverFixture> StartAsync()
    {
        bool nativeTls13 = !OperatingSystem.IsWindows() || Environment.OSVersion.Version.Build >= 22000;
        SyntheticCertFixture cert = SyntheticCertFixture.Create(Host);
        try
        {
            byte[] pfx = cert.Leaf.Export(X509ContentType.Pkcs12) ?? throw new InvalidOperationException("PFX export failed.");
            var server = new CoverServer(new CoverServerOptions
            {
                Mode = CoverSiteMode.Welcome,
                ListenAddress = IPAddress.Loopback,
                ListenPort = 0,
                EnableHttp1 = true,
                EnableHttp2 = true,
                EnableHttp3 = false,
                // Schannel on Windows 10 has no TLS 1.3. The front door still runs TLS 1.3 through the portable backend;
                // only this loopback Kestrel origin uses the platform TLS 1.2 ceiling on such hosts.
                TlsProtocols = nativeTls13 ? SslProtocols.Tls13 : SslProtocols.Tls12 | SslProtocols.Tls13,
                Certificates = new CoverCertificateOptions
                {
                    Source = new EphemeralPfxSource(pfx, cert.Root.RawData),
                    Domains = [Host],
                },
            });
            try
            {
                await server.StartAsync();
            }
            catch
            {
                await server.DisposeAsync();
                throw;
            }
            return new RealKestrelCoverFixture(server, cert, cert.Leaf.RawData);
        }
        catch
        {
            cert.Dispose();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await Server.DisposeAsync();
        _cert.Dispose();
    }

    private sealed class EphemeralPfxSource(byte[] pfx, byte[] rootRaw) : ICertificateSource
    {
        public string Name => "tls-tcp-frontdoor-test-ca";
        public CertificateSourceKind Kind => CertificateSourceKind.Other;

        public ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            X509KeyStorageFlags flags = X509KeyStorageFlags.Exportable |
                (OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.EphemeralKeySet);
            X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, null, flags);
            X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootRaw);
            return ValueTask.FromResult(CertificateLoadResult.Success(leaf, new X509Certificate2Collection { root }));
        }

        public async IAsyncEnumerable<CertificateReloadSignal> WatchAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.CompletedTask.ConfigureAwait(false);
            yield break;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
