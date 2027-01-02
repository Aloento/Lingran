using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Lingran.Auth;
using Lingran.Cover;
using Lingran.Cover.Certificates;
using Lingran.Exit;
using Lingran.StreamCore.Security;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;

namespace Lingran.AntiDetection.Harness;

internal sealed class TlsHarness : IAsyncDisposable
{
    private TlsHarness(TestPki pki, CoverServer cover, TlsTcpServer tunnel, BearerTokenService tokens, IssuedBearerToken issued, CountingDenyAuthorizer authorizer, UnusedExitConnector connector, bool coverFallback)
    {
        Pki = pki;
        Cover = cover;
        Tunnel = tunnel;
        Tokens = tokens;
        Issued = issued;
        Authorizer = authorizer;
        Connector = connector;
        CoverFallback = coverFallback;
        CoverEndpoint = new IPEndPoint(IPAddress.Loopback, cover.BoundPort);
        TunnelEndpoint = tunnel.LocalEndPoint ?? throw new InvalidOperationException("TLS-TCP listener did not report an endpoint.");
    }

    public TestPki Pki { get; }
    public CoverServer Cover { get; }
    public TlsTcpServer Tunnel { get; }
    public BearerTokenService Tokens { get; }
    public IssuedBearerToken Issued { get; }
    public CountingDenyAuthorizer Authorizer { get; }
    public UnusedExitConnector Connector { get; }
    public bool CoverFallback { get; }
    public IPEndPoint CoverEndpoint { get; }
    public IPEndPoint TunnelEndpoint { get; }
    public string ValidToken { get; private set; } = string.Empty;

    public static async Task<TlsHarness> StartAsync(CancellationToken cancellationToken)
    {
        TestPki pki = TestPki.Create();
        CoverServer? cover = null;
        TlsTcpServer? tunnel = null;
        IssuedBearerToken? issued = null;
        bool fallback = OperatingSystem.IsWindows() && Environment.OSVersion.Version.Build < 22000;
        try
        {
            cover = new CoverServer(new CoverServerOptions
            {
                Mode = CoverSiteMode.Welcome,
                ListenAddress = IPAddress.Loopback,
                ListenPort = 0,
                EnableHttp1 = true,
                EnableHttp2 = true,
                EnableHttp3 = false,
                TlsProtocols = fallback ? SslProtocols.Tls12 | SslProtocols.Tls13 : SslProtocols.Tls13,
                Certificates = new CoverCertificateOptions
                {
                    Source = pki.CreateSource(),
                    Domains = [TestPki.Host, "localhost"],
                },
            });
            await cover.StartAsync(cancellationToken).ConfigureAwait(false);
            var store = new InMemoryBearerTokenStore();
            var tokens = new BearerTokenService(store);
            issued = await tokens.IssueAsync("anti-detection-harness", cancellationToken: cancellationToken).ConfigureAwait(false);
            var authorizer = new CountingDenyAuthorizer();
            var connector = new UnusedExitConnector();
            tunnel = new TlsTcpServer(new TlsTcpServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                MaxConcurrentSessions = 32,
                MaxConcurrentFlowsPerConnection = 16,
                MaxConcurrentFlows = 32,
                FlowReceiveWindowBytes = 64 * 1024,
                HandshakeTimeout = TimeSpan.FromSeconds(3),
                AdmissionTimeout = TimeSpan.FromSeconds(3),
                ConnectTimeout = TimeSpan.FromSeconds(3),
                IdleTimeout = TimeSpan.FromSeconds(60),
                CertificateProvider = _ => ValueTask.FromResult(pki.CreateServerCertificate()),
                StreamFactory = PortableTlsTcpStreamFactory.Instance,
                CoverFallback = new TlsTcpCoverFallback(IPAddress.Loopback.ToString(), cover.BoundPort, TestPki.Host),
            }, tokens, authorizer, connector);
            await tunnel.StartAsync(cancellationToken).ConfigureAwait(false);
            var harness = new TlsHarness(pki, cover, tunnel, tokens, issued, authorizer, connector, fallback);
            harness.ValidToken = issued.RevealSecret();
            issued = null; // ownership transferred to harness
            return harness;
        }
        catch
        {
            issued?.Dispose();
            if (tunnel is not null) { try { await tunnel.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
            if (cover is not null) { try { await cover.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
            pki.Dispose();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        Issued.Dispose();
        try { await Tunnel.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await Cover.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        Pki.Dispose();
    }
}

internal static class TlsProbes
{
    private static string OneLine(Exception exception)
    {
        string message = exception.Message.Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);
        if (message.Length > 180) message = message[..180];
        return exception.GetType().Name + ": " + message;
    }

    private static Dictionary<string, long> StatsDelta(TlsTcpServerStats before, TlsTcpServerStats after) => new()
    {
        ["acceptedSessions"] = after.AcceptedSessions - before.AcceptedSessions,
        ["activeSessions"] = after.ActiveSessions - before.ActiveSessions,
        ["handshakeFailures"] = after.HandshakeFailures - before.HandshakeFailures,
        ["admissionFailures"] = after.AdmissionFailures - before.AdmissionFailures,
        ["protocolViolations"] = after.ProtocolViolations - before.ProtocolViolations,
        ["flowsOpened"] = after.FlowsOpened - before.FlowsOpened,
        ["refusedSessions"] = after.RefusedSessions - before.RefusedSessions,
        ["transportFailures"] = after.TransportFailures - before.TransportFailures,
    };

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMs = 1500)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition() && DateTime.UtcNow < deadline) await Task.Delay(20).ConfigureAwait(false);
    }

    private static async Task<ReadOutcome> ReadForAsync(Stream stream, int maximumBytes, int milliseconds)
    {
        using var cts = new CancellationTokenSource(milliseconds);
        return await NetworkProbes.ReadUpToAsync(stream, maximumBytes, cts.Token).ConfigureAwait(false);
    }

    private static byte[] CurrentCarrierPreamble()
    {
        byte[] preamble = new byte[24];
        "LTB1"u8.CopyTo(preamble);
        preamble[4] = 1;
        preamble[5] = 0;
        preamble[6] = 1;
        preamble[7] = 0;
        RandomNumberGenerator.Fill(preamble.AsSpan(8, 16));
        return preamble;
    }

    private static byte[] AdmissionFrame(string token)
        => [.. CurrentCarrierPreamble(), .. StreamCoreTlsAdmission.EncodeRequest(token)];

    internal static async Task<ProbeStream> ConnectCoverAsync(TlsHarness harness, string alpn, int timeoutMs = 5000)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        return harness.CoverFallback
            ? await NetworkProbes.ConnectPlatformTlsAsync(harness.CoverEndpoint, TestPki.Host, harness.Pki.Root, alpn, SslProtocols.Tls12 | SslProtocols.Tls13, cts.Token).ConfigureAwait(false)
            : await NetworkProbes.ConnectPortableTlsAsync(harness.CoverEndpoint, TestPki.Host, harness.Pki.Root, alpn, cts.Token).ConfigureAwait(false);
    }

    internal static async Task<ProbeStream> ConnectTunnelAsync(TlsHarness harness, string alpn, int timeoutMs = 5000)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        return await NetworkProbes.ConnectPortableTlsAsync(harness.TunnelEndpoint, TestPki.Host, harness.Pki.Root, alpn, cts.Token).ConfigureAwait(false);
    }

    private static async Task<(ProbeStream? Stream, string? Error)> TryPlatformProbeAsync(IPEndPoint endpoint, TestPki pki, SslProtocols protocols, int timeoutMs = 2500)
    {
        try
        {
            using var cts = new CancellationTokenSource(timeoutMs);
            ProbeStream stream = await NetworkProbes.ConnectPlatformTlsAsync(endpoint, TestPki.Host, pki.Root, "h2", protocols, cts.Token).ConfigureAwait(false);
            return (stream, null);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return (null, exception.GetType().Name);
        }
    }

    private static async Task CheckAsync(
        EvidenceRecorder recorder, string id, string carrier, string transport, string category, string gate,
        string title, string expected, IReadOnlyList<string> refs, Func<Task<(bool Passed, string Observed, object? Details, string? Note)>> probe)
    {
        try
        {
            (bool passed, string observed, object? details, string? note) = await probe().ConfigureAwait(false);
            if (note is not null && note.StartsWith("UNKNOWN:", StringComparison.Ordinal))
                recorder.Unknown(id, carrier, transport, category, gate, title, expected, observed, details, refs, note);
            else
                recorder.Gate(id, carrier, transport, category, gate, title, expected, passed, observed, details, refs, note);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            recorder.Unknown(id, carrier, transport, category, gate, title, expected, "probe_exception: " + OneLine(exception), null, refs);
        }
    }

    public static async Task RunAsync(TlsHarness harness, EvidenceRecorder recorder, CancellationToken cancellationToken)
    {
        TestPki pki = harness.Pki;
        var networkRefs = new[] { "src/Lingran.TlsTcp/TlsTcpServer.cs:155-199", "src/Lingran.TlsTcp/SslTcpStreamFactory.cs:63-86" };
        string? coverLeaf = null;
        string? coverTlsVersion = null;
        string? coverClientKind = null;

        await CheckAsync(recorder, "INFRA-COVER-01", "cross", "TCP", "cover-baseline", "observation",
            "Real loopback Kestrel CoverServer answers TLS plus HTTP/2 GET / with the cover site",
            "TLS handshake with cert validation; HTTP/2 status 200; body contains Example Studio",
            ["src/Lingran.Cover/CoverServer.cs:184-230", "docs/en/protocols.md:1-14"], async () =>
            {
                await using ProbeStream cover = await ConnectCoverAsync(harness, "h2").ConfigureAwait(false);
                Http2ProbeOutcome response = await NetworkProbes.SendHttp2GetAsync(cover.Stream, TestPki.Host, "/", new CancellationTokenSource(4000).Token).ConfigureAwait(false);
                coverLeaf = cover.LeafSha256;
                coverTlsVersion = cover.TlsVersion;
                coverClientKind = cover.ClientKind;
                string configuredSha = pki.ConfiguredLeafSha256;
                bool certMatches = cover.LeafSha256 is null || cover.LeafSha256 == configuredSha;
                bool ok = response.Outcome == "completed" && response.Status == "200" && response.ContainsCoverMarker && certMatches;
                return (ok, "status=" + response.Status + "; body=" + response.BodyLength + "B; marker=" + response.ContainsCoverMarker + "; tls=" + cover.TlsVersion + "; alpn=" + cover.Alpn,
                    new { endpoint = "127.0.0.1:" + harness.CoverEndpoint.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), clientKind = cover.ClientKind, tlsVersion = cover.TlsVersion, alpn = cover.Alpn, observedLeafSha256 = cover.LeafSha256, configuredLeafSha256 = configuredSha, coverReportedFingerprint = harness.Cover.CertificateStatus.Sha256Fingerprint, response.Outcome, response.Status, response.BodyLength, response.BodySha256, response.ContainsCoverMarker, response.FrameTypes },
                    harness.CoverFallback ? "Host lacks native TLS 1.3 (Windows 10 Schannel); harness enables TLS 1.2+1.3 on the real Kestrel cover listener as test fallback. CoverServer AntiDetectionEligible is false in this mode." : null);
            });

        await CheckAsync(recorder, "PAR-TLS-01", "TLS-TCP", "TCP", "cover-parity", "parity",
            "Public cover and TLS-TCP port present the same certificate to a peer",
            "Observed leaf certificate SHA-256 is identical on both ports",
            ["src/Lingran.ServerHost/StreamCoreServerHost.cs:374-399", "src/Lingran.TlsTcp/TlsTcpServer.cs:186-199"], async () =>
            {
                ProbeStream? platformCover = null;
                ProbeStream? platformTunnel = null;
                string? coverError = null;
                string? tunnelError = null;
                try
                {
                    SslProtocols coverClientProtocols = harness.CoverFallback ? SslProtocols.Tls12 | SslProtocols.Tls13 : SslProtocols.Tls13;
                    (ProbeStream? s, string? e) = await TryPlatformProbeAsync(harness.CoverEndpoint, pki, coverClientProtocols);
                    platformCover = s; coverError = e;
                    if (platformCover?.LeafSha256 is not null) coverLeaf = platformCover.LeafSha256;
                    (ProbeStream? t, string? te) = await TryPlatformProbeAsync(harness.TunnelEndpoint, pki, SslProtocols.Tls13, 2500);
                    platformTunnel = t; tunnelError = te;
                    string? tunnelLeaf = platformTunnel?.LeafSha256;
                    if (tunnelLeaf is not null && coverLeaf is not null)
                    {
                        bool same = tunnelLeaf == coverLeaf;
                        return (same, "leaf sha256 equal=" + same + "; cover=" + coverLeaf + "; tunnel=" + tunnelLeaf,
                            new { coverObservedLeafSha256 = coverLeaf, tunnelObservedLeafSha256 = tunnelLeaf, configuredLeafSha256 = pki.ConfiguredLeafSha256, coverClientError = coverError, tunnelClientError = tunnelError }, null);
                    }
                    return (false, "tunnel peer certificate not observable through portable TLS client on this host (platform TLS 1.3 probe error: " + (tunnelError ?? "none") + ")",
                        new { coverObservedLeafSha256 = coverLeaf, tunnelObservedLeafSha256 = tunnelLeaf, configuredLeafSha256 = pki.ConfiguredLeafSha256, coverClientError = coverError, tunnelClientError = tunnelError },
                        "UNKNOWN: Win10 Schannel cannot perform a TLS 1.3 client handshake; portable TLS client verifies trust but does not expose the peer leaf. Both servers are fed the same TestPki leaf in this offline harness.");
                }
                finally
                {
                    if (platformCover is not null) await platformCover.DisposeAsync().ConfigureAwait(false);
                    if (platformTunnel is not null) await platformTunnel.DisposeAsync().ConfigureAwait(false);
                }
            });

        await CheckAsync(recorder, "PAR-ALPN-01", "TLS-TCP", "TCP", "cover-parity", "parity",
            "Cover listener and TLS-TCP port accept the same ALPN set",
            "Both accept or both reject an http/1.1-only ClientHello",
            ["src/Lingran.TlsTcp/TlsTcpProtocol.cs:22-28", "docs/en/protocols.md:62-64"], async () =>
            {
                bool coverAccepted = false;
                string coverError = "none";
                string coverAlpn = string.Empty;
                try
                {
                    await using ProbeStream cover = await ConnectCoverAsync(harness, "http/1.1").ConfigureAwait(false);
                    coverAccepted = true; coverAlpn = cover.Alpn;
                }
                catch (Exception exception) when (exception is not OutOfMemoryException) { coverError = exception.GetType().Name; }
                bool tunnelAccepted = false;
                string tunnelError = "none";
                try
                {
                    await using ProbeStream tunnel = await ConnectTunnelAsync(harness, "http/1.1").ConfigureAwait(false);
                    tunnelAccepted = true;
                }
                catch (Exception exception) when (exception is not OutOfMemoryException) { tunnelError = exception.GetType().Name; }
                bool parity = coverAccepted == tunnelAccepted;
                return (parity, "cover accepted=" + coverAccepted + " (" + coverError + ", alpn=" + coverAlpn + "); tunnel accepted=" + tunnelAccepted + " (" + tunnelError + ")",
                    new { coverAccepted, coverAlpn, coverError, tunnelAccepted, tunnelError },
                    parity ? null : "GAP: cover prefers/accepts h2+http/1.1 while dedicated TLS-TCP port requires h2 only.");
            });

        await CheckAsync(recorder, "PAR-PLAIN-01", "TLS-TCP", "TCP", "cover-parity", "parity",
            "Plaintext HTTP/1.1 sent to the cover port and TLS-TCP port gets the same response class",
            "Both answer HTTP or both stay silent/close",
            ["src/Lingran.TlsTcp/TlsTcpServer.cs:155-199", "docs/en/protocols.md:62-64"], async () =>
            {
                const string request = "GET / HTTP/1.1\r\nHost: cover.example\r\nConnection: close\r\n\r\n";
                using var cts = new CancellationTokenSource(1000);
                PlainTcpOutcome cover = await NetworkProbes.PlainHttpProbeAsync(harness.CoverEndpoint, request, cts.Token).ConfigureAwait(false);
                using var cts2 = new CancellationTokenSource(1000);
                PlainTcpOutcome tunnel = await NetworkProbes.PlainHttpProbeAsync(harness.TunnelEndpoint, request, cts2.Token).ConfigureAwait(false);
                bool coverHttp = cover.AsciiPrefix.StartsWith("HTTP/", StringComparison.Ordinal);
                bool tunnelHttp = tunnel.AsciiPrefix.StartsWith("HTTP/", StringComparison.Ordinal);
                bool parity = coverHttp == tunnelHttp;
                return (parity, "cover http=" + coverHttp + " bytes=" + cover.ReceivedBytes + "; tunnel http=" + tunnelHttp + " bytes=" + tunnel.ReceivedBytes,
                    new { cover, tunnel }, parity ? null : "GAP: cover answers plaintext with an HTTP response/400 while dedicated TLS-TCP closes without HTTP.");
            });

        await CheckAsync(recorder, "PAR-H2-01", "TLS-TCP", "TCP", "cover-parity", "parity",
            "Unauthenticated TLS1.3 ALPN h2 client issuing HTTP/2 GET / receives the cover site on both ports",
            "Cover returns HTTP/2 200 with cover marker; tunnel behaves equivalently",
            ["src/Lingran.TlsTcp/TlsTcpServer.cs:249-273", "docs/en/protocols.md:62-64"], async () =>
            {
                Http2ProbeOutcome coverResponse;
                await using (ProbeStream cover = await ConnectCoverAsync(harness, "h2").ConfigureAwait(false))
                {
                    using var cts = new CancellationTokenSource(4000);
                    coverResponse = await NetworkProbes.SendHttp2GetAsync(cover.Stream, TestPki.Host, "/", cts.Token).ConfigureAwait(false);
                }
                Http2ProbeOutcome tunnelResponse;
                await using (ProbeStream tunnel = await ConnectTunnelAsync(harness, "h2").ConfigureAwait(false))
                {
                    using var cts = new CancellationTokenSource(2500);
                    tunnelResponse = await NetworkProbes.SendHttp2GetAsync(tunnel.Stream, TestPki.Host, "/", cts.Token).ConfigureAwait(false);
                }
                bool coverOk = coverResponse.Outcome == "completed" && coverResponse.Status == "200" && coverResponse.ContainsCoverMarker;
                bool tunnelOk = tunnelResponse.Outcome == "completed" && tunnelResponse.Status == "200" && tunnelResponse.ContainsCoverMarker;
                bool parity = coverOk == tunnelOk;
                return (parity, "cover: outcome=" + coverResponse.Outcome + " status=" + coverResponse.Status + " body=" + coverResponse.BodyLength + "B; tunnel: outcome=" + tunnelResponse.Outcome + " status=" + tunnelResponse.Status + " body=" + tunnelResponse.BodyLength + "B",
                    new { cover = coverResponse, tunnel = tunnelResponse },
                    parity ? null : "GAP: real cover serves HTTP/2 200; dedicated TLS-TCP port closes on the HTTP/2 preface without serving HTTP/2 or a cover response.");
            });

        await CheckAsync(recorder, "PAR-H2-02", "TLS-TCP", "TCP", "cover-parity", "parity",
            "Unauthenticated TLS1.3 ALPN h2 client requesting an unknown path receives the cover 404 on both ports",
            "Cover returns HTTP/2 404; tunnel behaves equivalently",
            ["src/Lingran.TlsTcp/TlsTcpServer.cs:249-273", "docs/en/protocols.md:62-64"], async () =>
            {
                const string path = "/__anti_probe_missing";
                Http2ProbeOutcome coverResponse;
                await using (ProbeStream cover = await ConnectCoverAsync(harness, "h2").ConfigureAwait(false))
                {
                    using var cts = new CancellationTokenSource(4000);
                    coverResponse = await NetworkProbes.SendHttp2GetAsync(cover.Stream, TestPki.Host, path, cts.Token).ConfigureAwait(false);
                }
                Http2ProbeOutcome tunnelResponse;
                await using (ProbeStream tunnel = await ConnectTunnelAsync(harness, "h2").ConfigureAwait(false))
                {
                    using var cts = new CancellationTokenSource(2500);
                    tunnelResponse = await NetworkProbes.SendHttp2GetAsync(tunnel.Stream, TestPki.Host, path, cts.Token).ConfigureAwait(false);
                }
                bool coverOk = coverResponse.Outcome == "completed" && coverResponse.Status == "404";
                bool tunnelOk = tunnelResponse.Outcome == "completed" && tunnelResponse.Status == "404";
                bool parity = coverOk == tunnelOk;
                return (parity, "cover: outcome=" + coverResponse.Outcome + " status=" + coverResponse.Status + "; tunnel: outcome=" + tunnelResponse.Outcome + " status=" + tunnelResponse.Status,
                    new { path, cover = coverResponse, tunnel = tunnelResponse },
                    parity ? null : "GAP: cover returns HTTP/2 404 for unknown path; tunnel returns no HTTP response.");
            });

        await CheckAsync(recorder, "PAR-H1-01", "TLS-TCP", "TCP", "cover-parity", "parity",
            "After negotiating ALPN h2, an HTTP/1.1 request gets the same response class on cover and tunnel ports",
            "Both return HTTP bytes or both return none",
            ["src/Lingran.TlsTcp/TlsTcpServer.cs:249-273"], async () =>
            {
                const string request = "GET / HTTP/1.1\r\nHost: cover.example\r\nConnection: close\r\n\r\n";
                byte[] requestBytes = Encoding.ASCII.GetBytes(request);
                ReadOutcome coverRead;
                await using (ProbeStream cover = await ConnectCoverAsync(harness, "h2").ConfigureAwait(false))
                {
                    await cover.Stream.WriteAsync(requestBytes, cancellationToken).ConfigureAwait(false);
                    await cover.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    coverRead = await ReadForAsync(cover.Stream, 128, 1500).ConfigureAwait(false);
                }
                ReadOutcome tunnelRead;
                await using (ProbeStream tunnel = await ConnectTunnelAsync(harness, "h2").ConfigureAwait(false))
                {
                    await tunnel.Stream.WriteAsync(requestBytes, cancellationToken).ConfigureAwait(false);
                    await tunnel.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    tunnelRead = await ReadForAsync(tunnel.Stream, 128, 1500).ConfigureAwait(false);
                }
                bool parity = coverRead.Bytes.AsSpan().SequenceEqual(tunnelRead.Bytes);
                return (parity, "cover bytes=" + coverRead.Bytes.Length + " hex=" + NetworkProbes.Hex(coverRead.Bytes, 24) + "; tunnel bytes=" + tunnelRead.Bytes.Length + " hex=" + NetworkProbes.Hex(tunnelRead.Bytes, 24),
                    new { cover = new { receivedBytes = coverRead.Bytes.Length, prefixHex = NetworkProbes.Hex(coverRead.Bytes), coverRead.Eof, coverRead.TimedOut, coverRead.ErrorType }, tunnel = new { receivedBytes = tunnelRead.Bytes.Length, prefixHex = NetworkProbes.Hex(tunnelRead.Bytes), tunnelRead.Eof, tunnelRead.TimedOut, tunnelRead.ErrorType } },
                    parity ? null : "GAP: cover emits a 17-byte HTTP/2 GOAWAY frame for HTTP/1.1 bytes after h2 negotiation while the tunnel port returns zero bytes and closes.");
            });

        await CheckAsync(recorder, "PAR-POST-TLS-01", "TLS-TCP", "TCP", "cover-parity", "parity",
            "Arbitrary post-TLS bytes get identical behavior on the cover port and the tunnel port before authentication",
            "Both ports answer or close equivalently (no protocol-specific application reject byte)",
            ["src/Lingran.TlsTcp/TlsTcpServer.cs:249-273", "docs/en/protocols.md:62-64"], async () =>
            {
                byte[] frame = Encoding.ASCII.GetBytes(new string('A', 51));
                ReadOutcome coverRead;
                await using (ProbeStream cover = await ConnectCoverAsync(harness, "h2").ConfigureAwait(false))
                {
                    await cover.Stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
                    await cover.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    coverRead = await ReadForAsync(cover.Stream, 64, 1500).ConfigureAwait(false);
                }
                ReadOutcome tunnelRead;
                await using (ProbeStream tunnel = await ConnectTunnelAsync(harness, "h2").ConfigureAwait(false))
                {
                    await tunnel.Stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
                    await tunnel.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    tunnelRead = await ReadForAsync(tunnel.Stream, 64, 1500).ConfigureAwait(false);
                }
                bool parity = coverRead.Bytes.AsSpan().SequenceEqual(tunnelRead.Bytes);
                return (parity, "cover bytes=" + coverRead.Bytes.Length + " hex=" + NetworkProbes.Hex(coverRead.Bytes, 16) + "; tunnel bytes=" + tunnelRead.Bytes.Length + " hex=" + NetworkProbes.Hex(tunnelRead.Bytes, 16),
                    new { probeFrame = new { length = frame.Length, prefixHex = NetworkProbes.Hex(frame.AsSpan(0, 8)) }, cover = new { bytes = coverRead.Bytes.Length, hex = NetworkProbes.Hex(coverRead.Bytes, 16), coverRead.Eof, coverRead.TimedOut, coverRead.ErrorType }, tunnel = new { bytes = tunnelRead.Bytes.Length, hex = NetworkProbes.Hex(tunnelRead.Bytes, 16), tunnelRead.Eof, tunnelRead.TimedOut, tunnelRead.ErrorType } },
                    parity ? null : "GAP: unauthenticated post-TLS bytes receive different responses on cover and dedicated tunnel ports (application-specific reject oracle).");
            });

        await CheckAsync(recorder, "SEC-TCP-01", "TLS-TCP", "TCP", "negative-control", "security",
            "Plaintext HTTP/1.1 probe against TLS-TCP is rejected before admission or exit",
            "No HTTP response; zero accepted sessions/flows; zero authorizer/connector calls; handshake failure counted",
            networkRefs, async () =>
            {
                TlsTcpServerStats before = harness.Tunnel.GetStats();
                int authorizerBefore = harness.Authorizer.Calls;
                int connectorBefore = harness.Connector.Calls;
                using var cts = new CancellationTokenSource(1200);
                PlainTcpOutcome probe = await NetworkProbes.PlainHttpProbeAsync(harness.TunnelEndpoint, "GET / HTTP/1.1\r\nHost: cover.example\r\nConnection: close\r\n\r\n", cts.Token).ConfigureAwait(false);
                await WaitUntilAsync(() => harness.Tunnel.GetStats().HandshakeFailures > before.HandshakeFailures).ConfigureAwait(false);
                TlsTcpServerStats after = harness.Tunnel.GetStats();
                Dictionary<string, long> delta = StatsDelta(before, after);
                bool noHttp = !probe.AsciiPrefix.StartsWith("HTTP/", StringComparison.Ordinal);
                bool passed = noHttp && delta["acceptedSessions"] == 0 && delta["flowsOpened"] == 0
                    && harness.Authorizer.Calls == authorizerBefore && harness.Connector.Calls == connectorBefore
                    && delta["handshakeFailures"] >= 1;
                return (passed, "http=" + !noHttp + "; bytes=" + probe.ReceivedBytes + "; handshakeFailuresDelta=" + delta["handshakeFailures"] + "; acceptedDelta=" + delta["acceptedSessions"],
                    new { probe, statsDelta = delta, authorizerCallsDelta = harness.Authorizer.Calls - authorizerBefore, connectorCallsDelta = harness.Connector.Calls - connectorBefore }, null);
            });

        await CheckAsync(recorder, "SEC-TCP-02", "TLS-TCP", "TCP", "negative-control", "security",
            "TLS 1.2-only ClientHello is rejected by the TLS 1.3-only tunnel listener",
            "Handshake fails; zero accepted sessions; zero exit calls",
            ["src/Lingran.TlsTcp/SslTcpStreamFactory.cs:7-12", "src/Lingran.TlsTcp.Portable/PortableTlsTcpStreamFactory.cs:49-68"], async () =>
            {
                TlsTcpServerStats before = harness.Tunnel.GetStats();
                int authorizerBefore = harness.Authorizer.Calls;
                int connectorBefore = harness.Connector.Calls;
                bool failed = false;
                string error = "none";
                try
                {
                    using var cts = new CancellationTokenSource(2500);
                    await using ProbeStream stream = await NetworkProbes.ConnectPlatformTlsAsync(harness.TunnelEndpoint, TestPki.Host, pki.Root, "h2", SslProtocols.Tls12, cts.Token).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException) { failed = true; error = exception.GetType().Name; }
                await WaitUntilAsync(() => harness.Tunnel.GetStats().HandshakeFailures > before.HandshakeFailures).ConfigureAwait(false);
                Dictionary<string, long> delta = StatsDelta(before, harness.Tunnel.GetStats());
                bool passed = failed && delta["acceptedSessions"] == 0 && delta["flowsOpened"] == 0
                    && harness.Authorizer.Calls == authorizerBefore && harness.Connector.Calls == connectorBefore;
                return (passed, "handshakeFailed=" + failed + " (" + error + "); acceptedDelta=" + delta["acceptedSessions"], new { failed, error, statsDelta = delta }, null);
            });

        await CheckAsync(recorder, "SEC-TCP-03", "TLS-TCP", "TCP", "negative-control", "security",
            "TLS 1.3 client offering ALPN http/1.1 with a plain HTTP request is served by the real cover through fallback without admission",
            "Handshake succeeds with http/1.1; HTTP response received; zero accepted sessions/flows and zero exit calls",
            ["src/Lingran.TlsTcp/TlsTcpProtocol.cs:24-39", "src/Lingran.TlsTcp/TlsTcpServer.cs:230-293"], async () =>
            {
                TlsTcpServerStats before = harness.Tunnel.GetStats();
                int authorizerBefore = harness.Authorizer.Calls;
                int connectorBefore = harness.Connector.Calls;
                bool handshakeSucceeded = false;
                string error = "none";
                string alpn = string.Empty;
                int responseBytes = 0;
                string responsePrefix = string.Empty;
                try
                {
                    await using ProbeStream stream = await ConnectTunnelAsync(harness, "http/1.1", 3000).ConfigureAwait(false);
                    handshakeSucceeded = true;
                    alpn = stream.Alpn;
                    byte[] request = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: cover.example\r\nConnection: close\r\n\r\n");
                    await stream.Stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
                    await stream.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    ReadOutcome read = await ReadForAsync(stream.Stream, 4096, 3000).ConfigureAwait(false);
                    responseBytes = read.Bytes.Length;
                    responsePrefix = Encoding.ASCII.GetString(read.Bytes, 0, Math.Min(read.Bytes.Length, 64)).Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException) { error = exception.GetType().Name; }
                await WaitUntilAsync(() => harness.Tunnel.GetStats().CoverFallbacks > before.CoverFallbacks).ConfigureAwait(false);
                Dictionary<string, long> delta = StatsDelta(before, harness.Tunnel.GetStats());
                bool httpServed = responsePrefix.StartsWith("HTTP/1.1 200", StringComparison.Ordinal);
                bool passed = handshakeSucceeded && alpn == "http/1.1" && httpServed && delta["acceptedSessions"] == 0 && delta["flowsOpened"] == 0
                    && harness.Authorizer.Calls == authorizerBefore && harness.Connector.Calls == connectorBefore;
                return (passed, "handshakeSucceeded=" + handshakeSucceeded + "; alpn=" + alpn + "; responseBytes=" + responseBytes + "; http200=" + httpServed + "; coverFallbacksDelta=" + (harness.Tunnel.GetStats().CoverFallbacks - before.CoverFallbacks) + "; acceptedDelta=" + delta["acceptedSessions"],
                    new { handshakeSucceeded, alpn, responseBytes, responsePrefix, error, statsDelta = delta, coverFallbacks = harness.Tunnel.GetStats().CoverFallbacks }, null);
            });

        await CheckAsync(recorder, "SEC-TCP-04", "TLS-TCP", "TCP", "negative-control", "security",
            "Wrong bearer after TLS with the current carrier preamble gets no tunnel acceptance or reject oracle; bytes are routed to the cover fallback",
            "No 0x01 reject oracle or 0x00 accept; admission failure counted; zero accepted sessions/flows; zero exit calls",
            ["src/Lingran.TlsTcp/TlsTcpServer.cs:270-293", "tests/Lingran.TlsTcp.Tests/TlsTcpActiveProbeTests.cs:174-206"], async () =>
            {
                TlsTcpServerStats before = harness.Tunnel.GetStats();
                int authorizerBefore = harness.Authorizer.Calls;
                int connectorBefore = harness.Connector.Calls;
                await using ProbeStream tunnel = await ConnectTunnelAsync(harness, "h2").ConfigureAwait(false);
                await tunnel.Stream.WriteAsync(AdmissionFrame(new string('A', 43)), cancellationToken).ConfigureAwait(false);
                await tunnel.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                ReadOutcome first = await ReadForAsync(tunnel.Stream, 64, 2000).ConfigureAwait(false);
                ReadOutcome second = await ReadForAsync(tunnel.Stream, 64, 1000).ConfigureAwait(false);
                await WaitUntilAsync(() => harness.Tunnel.GetStats().AdmissionFailures > before.AdmissionFailures).ConfigureAwait(false);
                Dictionary<string, long> delta = StatsDelta(before, harness.Tunnel.GetStats());
                bool rejectOracle = (first.Bytes.Length == 1 && first.Bytes[0] == 1) || (second.Bytes.Length == 1 && second.Bytes[0] == 1);
                bool acceptByte = first.Bytes.Length == 1 && first.Bytes[0] == 0;
                bool passed = !rejectOracle && !acceptByte && delta["acceptedSessions"] == 0 && delta["admissionFailures"] >= 1
                    && harness.Authorizer.Calls == authorizerBefore && harness.Connector.Calls == connectorBefore;
                return (passed, "first=" + NetworkProbes.Hex(first.Bytes) + " secondBytes=" + second.Bytes.Length + " eof=" + second.Eof + "; rejectOracle=" + rejectOracle + "; admissionFailuresDelta=" + delta["admissionFailures"],
                    new { first = new { bytes = first.Bytes.Length, hex = NetworkProbes.Hex(first.Bytes), first.Eof, first.TimedOut, first.ErrorType }, second = new { bytes = second.Bytes.Length, hex = NetworkProbes.Hex(second.Bytes), second.Eof, second.TimedOut, second.ErrorType }, statsDelta = delta, coverFallbacks = harness.Tunnel.GetStats().CoverFallbacks }, null);
            });

        await CheckAsync(recorder, "SEC-TCP-05", "TLS-TCP", "TCP", "negative-control", "security",
            "Malformed admission frame after the current carrier preamble gets no acceptance or reject oracle and creates no session",
            "No 0x00/0x01 tunnel byte; admission failure counted; zero accepted sessions/flows",
            ["src/Lingran.TlsTcp/TlsTcpServer.cs:270-293", "src/Lingran.StreamCore.Security/StreamCoreTlsAdmission.cs:84-130"], async () =>
            {
                TlsTcpServerStats before = harness.Tunnel.GetStats();
                await using ProbeStream tunnel = await ConnectTunnelAsync(harness, "h2").ConfigureAwait(false);
                byte[] malformed = [.. CurrentCarrierPreamble(), 0x4e, 0x4f, 0x50, 0x45, 0x01, 0x00, 0x00, 0x01, 0x41];
                await tunnel.Stream.WriteAsync(malformed, cancellationToken).ConfigureAwait(false);
                await tunnel.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                ReadOutcome read = await ReadForAsync(tunnel.Stream, 64, 2000).ConfigureAwait(false);
                await WaitUntilAsync(() => harness.Tunnel.GetStats().AdmissionFailures > before.AdmissionFailures).ConfigureAwait(false);
                Dictionary<string, long> delta = StatsDelta(before, harness.Tunnel.GetStats());
                bool tunnelOracle = read.Bytes.Length == 1 && (read.Bytes[0] == 0 || read.Bytes[0] == 1);
                bool passed = !tunnelOracle && delta["acceptedSessions"] == 0 && delta["admissionFailures"] >= 1;
                return (passed, "replyBytes=" + read.Bytes.Length + "; tunnelOracle=" + tunnelOracle + "; eof=" + read.Eof + "; admissionFailuresDelta=" + delta["admissionFailures"], new { read = new { bytes = read.Bytes.Length, hex = NetworkProbes.Hex(read.Bytes), read.Eof, read.TimedOut, read.ErrorType }, statsDelta = delta, coverFallbacks = harness.Tunnel.GetStats().CoverFallbacks }, null);
            });

        await CheckAsync(recorder, "SEC-TCP-06", "TLS-TCP", "TCP", "negative-control", "security",
            "Arbitrary garbage after TLS handshake is handled as unauthenticated cover input, not as tunnel admission",
            "No 0x00/0x01 tunnel oracle; zero accepted sessions/flows; zero exit calls",
            ["src/Lingran.TlsTcp/TlsTcpServer.cs:249-293"], async () =>
            {
                TlsTcpServerStats before = harness.Tunnel.GetStats();
                int authorizerBefore = harness.Authorizer.Calls;
                int connectorBefore = harness.Connector.Calls;
                await using ProbeStream tunnel = await ConnectTunnelAsync(harness, "h2").ConfigureAwait(false);
                byte[] garbage = new byte[32];
                RandomNumberGenerator.Fill(garbage);
                await tunnel.Stream.WriteAsync(garbage, cancellationToken).ConfigureAwait(false);
                await tunnel.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                ReadOutcome read = await ReadForAsync(tunnel.Stream, 64, 2000).ConfigureAwait(false);
                TlsTcpServerStats after = harness.Tunnel.GetStats();
                Dictionary<string, long> delta = StatsDelta(before, after);
                bool tunnelOracle = read.Bytes.Length == 1 && (read.Bytes[0] == 0 || read.Bytes[0] == 1);
                bool passed = !tunnelOracle && delta["acceptedSessions"] == 0 && delta["flowsOpened"] == 0
                    && harness.Authorizer.Calls == authorizerBefore && harness.Connector.Calls == connectorBefore;
                return (passed, "replyBytes=" + read.Bytes.Length + "; eof=" + read.Eof + "; acceptedDelta=" + delta["acceptedSessions"], new { read = new { bytes = read.Bytes.Length, hex = NetworkProbes.Hex(read.Bytes), read.Eof, read.TimedOut, read.ErrorType }, statsDelta = delta }, null);
            });

        await CheckAsync(recorder, "SEC-TCP-07", "TLS-TCP", "TCP", "negative-control", "security",
            "Eight concurrent post-TLS wrong-bearer probes with the current preamble create no sessions or flows and expose no one-byte reject oracle",
            "No 0x01 reject byte on any probe; zero accepted sessions/flows; zero exit calls",
            ["src/Lingran.TlsTcp/TlsTcpServer.cs:130-293", "src/Lingran.TlsTcp/TlsTcpServerOptions.cs:20-29"], async () =>
            {
                TlsTcpServerStats before = harness.Tunnel.GetStats();
                int authorizerBefore = harness.Authorizer.Calls;
                int connectorBefore = harness.Connector.Calls;
                byte[] wrong = AdmissionFrame(new string('A', 43));
                int rejections = 0;
                var errors = new List<string>();
                Task[] tasks = Enumerable.Range(0, 8).Select(async _ =>
                {
                    try
                    {
                        await using ProbeStream tunnel = await ConnectTunnelAsync(harness, "h2").ConfigureAwait(false);
                        await tunnel.Stream.WriteAsync(wrong, cancellationToken).ConfigureAwait(false);
                        await tunnel.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                        ReadOutcome read = await ReadForAsync(tunnel.Stream, 64, 2000).ConfigureAwait(false);
                        if (read.Bytes.Length == 1 && read.Bytes[0] == 1) lock (errors) errors.Add("reject-oracle");
                        else if (read.Bytes.Length == 1 && read.Bytes[0] == 0) lock (errors) errors.Add("accept-oracle");
                        else Interlocked.Increment(ref rejections);
                    }
                    catch (Exception exception) when (exception is not OutOfMemoryException)
                    {
                        lock (errors) errors.Add(exception.GetType().Name);
                    }
                }).ToArray();
                await Task.WhenAll(tasks).ConfigureAwait(false);
                await WaitUntilAsync(() => harness.Tunnel.GetStats().AdmissionFailures - before.AdmissionFailures >= 8, 2000).ConfigureAwait(false);
                Dictionary<string, long> delta = StatsDelta(before, harness.Tunnel.GetStats());
                bool passed = rejections == 8 && delta["acceptedSessions"] == 0 && delta["flowsOpened"] == 0
                    && harness.Authorizer.Calls == authorizerBefore && harness.Connector.Calls == connectorBefore;
                return (passed, "noOracleProbes=" + rejections + "/8; errors=" + errors.Count + "; acceptedDelta=" + delta["acceptedSessions"] + "; admissionFailuresDelta=" + delta["admissionFailures"],
                    new { probes = 8, noOracleProbes = rejections, errors, statsDelta = delta, coverFallbacks = harness.Tunnel.GetStats().CoverFallbacks }, null);
            });

        await CheckAsync(recorder, "SEC-TCP-08", "TLS-TCP", "TCP", "negative-control", "security",
            "Valid bearer with the current preamble is accepted once with 0x00 and replaying the admission frame inside the mux closes without a flow",
            "First frame accepted (0x00); replay gets no further bytes; protocol violation counted; zero flows/exit calls",
            ["tests/Lingran.TlsTcp.Tests/TlsTcpActiveProbeTests.cs:208-234", "src/Lingran.StreamCore.Security/StreamCoreTlsAdmission.cs:34-38"], async () =>
            {
                TlsTcpServerStats before = harness.Tunnel.GetStats();
                int authorizerBefore = harness.Authorizer.Calls;
                int connectorBefore = harness.Connector.Calls;
                byte[] valid = AdmissionFrame(harness.ValidToken);
                await using ProbeStream tunnel = await ConnectTunnelAsync(harness, "h2").ConfigureAwait(false);
                await tunnel.Stream.WriteAsync(valid, cancellationToken).ConfigureAwait(false);
                await tunnel.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                ReadOutcome accepted = await ReadForAsync(tunnel.Stream, 4, 1500).ConfigureAwait(false);
                await WaitUntilAsync(() => harness.Tunnel.GetStats().AcceptedSessions > before.AcceptedSessions).ConfigureAwait(false);
                await tunnel.Stream.WriteAsync(valid, cancellationToken).ConfigureAwait(false);
                await tunnel.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                ReadOutcome replay = await ReadForAsync(tunnel.Stream, 8, 1500).ConfigureAwait(false);
                await WaitUntilAsync(() => harness.Tunnel.GetStats().ProtocolViolations > before.ProtocolViolations).ConfigureAwait(false);
                TlsTcpServerStats after = harness.Tunnel.GetStats();
                Dictionary<string, long> delta = StatsDelta(before, after);
                bool passed = accepted.Bytes.Length == 1 && accepted.Bytes[0] == 0 && replay.Bytes.Length == 0
                    && delta["acceptedSessions"] == 1 && delta["protocolViolations"] >= 1 && delta["flowsOpened"] == 0
                    && harness.Authorizer.Calls == authorizerBefore && harness.Connector.Calls == connectorBefore;
                return (passed, "accepted=" + NetworkProbes.Hex(accepted.Bytes) + "; replayBytes=" + replay.Bytes.Length + "; acceptedDelta=" + delta["acceptedSessions"] + "; protocolViolationsDelta=" + delta["protocolViolations"] + "; flowsOpenedDelta=" + delta["flowsOpened"],
                    new { accepted = new { bytes = accepted.Bytes.Length, hex = NetworkProbes.Hex(accepted.Bytes), accepted.Eof, accepted.TimedOut, accepted.ErrorType }, replay = new { bytes = replay.Bytes.Length, hex = NetworkProbes.Hex(replay.Bytes), replay.Eof, replay.TimedOut, replay.ErrorType }, statsDelta = delta }, null);
            });

        await CheckAsync(recorder, "SEC-COVER-01", "cross", "TCP", "negative-control", "security",
            "Cover listener remains healthy and serves the real cover site after the probe batch",
            "HTTP/2 GET / still returns 200 with Example Studio",
            ["src/Lingran.Cover/CoverServer.cs:184-230"], async () =>
            {
                await using ProbeStream cover = await ConnectCoverAsync(harness, "h2").ConfigureAwait(false);
                using var cts = new CancellationTokenSource(4000);
                Http2ProbeOutcome response = await NetworkProbes.SendHttp2GetAsync(cover.Stream, TestPki.Host, "/", cts.Token).ConfigureAwait(false);
                bool ok = response.Outcome == "completed" && response.Status == "200" && response.ContainsCoverMarker;
                return (ok, "status=" + response.Status + "; outcome=" + response.Outcome + "; marker=" + response.ContainsCoverMarker, new { response.Outcome, response.Status, response.BodyLength, response.BodySha256, response.ContainsCoverMarker }, null);
            });

        recorder.Observe(
            "OBS-TLS-01", "TLS-TCP", "TCP", "environment",
            "TLS negotiation details observed for cover and tunnel probes on this host",
            "Record host TLS capability without claiming public-network evidence",
            "cover=" + (coverTlsVersion ?? "unknown") + " via " + (coverClientKind ?? "unknown") + "; tunnel uses portable TLS 1.3; host fallback=" + harness.CoverFallback,
            new { coverTlsVersion, coverClientKind, coverFallback = harness.CoverFallback, tunnelServerTlsBackend = "portable-tls13", hostOsBuild = Environment.OSVersion.Version.Build },
            ["src/Lingran.TlsTcp.Portable/PortableTlsTcpStreamFactory.cs:20-41", "tests/Lingran.TlsTcp.Tests/TlsTcpActiveProbeTests.cs:138-169"]);
    }
}
