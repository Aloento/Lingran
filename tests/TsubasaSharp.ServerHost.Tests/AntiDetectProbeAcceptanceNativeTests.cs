using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.Cover.Certificates;
using TsubasaSharp.QuicStreams;
using Xunit.Abstractions;

namespace TsubasaSharp.ServerHost.Tests;

/// <summary>
/// Repeatable local active-probe acceptance baseline against the real composed ServerHost
/// (cover HTTPS + thin QUIC-STREAM/1 listener). It records the current observable outcomes as JSON
/// and asserts the frozen v0 pin so accidental wire changes fail this test. Set
/// TSUBASHARP_ANTI_DETECT_PROBE_REPORT to a file path to persist the machine-readable report.
/// </summary>
[Collection(ThinQuicServerHostNativeCollection.Name)]
public sealed class AntiDetectProbeAcceptanceNativeTests
{
    private readonly ITestOutputHelper _output;

    public AntiDetectProbeAcceptanceNativeTests(ITestOutputHelper output) => _output = output;

    private static async Task<(MsQuicConnection Connection, string Fingerprint)> ConnectRawAsync(
        IPEndPoint endpoint, string serverName, string alpn, bool allowAnyCertificate = true,
        CancellationToken cancellationToken = default)
    {
        string fingerprint = string.Empty;
        var options = new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = endpoint,
            MaxInboundBidirectionalStreams = 0,
            MaxInboundUnidirectionalStreams = 0,
            // Generous deadline: a cold thread pool under a full parallel solution run must not turn
            // an expected TLS alert into a client-side handshake timeout.
            HandshakeTimeout = TimeSpan.FromSeconds(20),
            IdleTimeout = TimeSpan.FromSeconds(20),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = serverName,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol(alpn)],
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    if (certificate is not null)
                        fingerprint = Convert.ToHexStringLower(SHA256.HashData(certificate.GetRawCertData()));
                    return allowAnyCertificate;
                },
            },
        };
        MsQuicConnection connection = await MsQuicConnection.ConnectAsync(options, cancellationToken);
        return (connection, fingerprint);
    }

    private static byte[] AdmissionFrame(string token)
    {
        byte[] tokenBytes = Encoding.UTF8.GetBytes(token);
        byte[] frame = new byte[8 + tokenBytes.Length];
        Encoding.ASCII.GetBytes("TS1Q", frame);
        frame[4] = 1;
        frame[5] = 0;
        frame[6] = (byte)(tokenBytes.Length >> 8);
        frame[7] = (byte)tokenBytes.Length;
        tokenBytes.CopyTo(frame, 8);
        return frame;
    }

    private static async Task<(byte[]? Reply, long ElapsedMs)> ExchangeUdpAsync(int port, byte[] payload, int waitMs)
    {
        var watch = Stopwatch.StartNew();
        using var udp = new UdpClient();
        await udp.SendAsync(payload, new IPEndPoint(IPAddress.Loopback, port));
        using var receiveCts = new CancellationTokenSource(waitMs);
        try
        {
            UdpReceiveResult result = await udp.ReceiveAsync(receiveCts.Token);
            return (result.Buffer, watch.ElapsedMilliseconds);
        }
        catch (OperationCanceledException)
        {
            return (null, watch.ElapsedMilliseconds);
        }
    }

    // Ephemeral TCP and UDP port namespaces are independent. The host chooses a UDP port via MsQuic,
    // and another test assembly can claim the same numeric port for a TCP listener after a one-shot
    // preflight check. Bind an exclusive, non-listening IPv4 wildcard TCP socket on that port and hold
    // it for the whole probe. Acquisition failing means a TCP listener already owned the port (foreign
    // or a shared-port host regression), so start a fresh host with a different UDP port.
    private static async Task<(QuicStreamServerHost Host, TcpPortReservation? Reservation)>
        StartHostWithExclusiveTcpPortAsync(
        ServerConfig config, QuicStreamServerOptions options, ServerHostOptions hostOptions, JsonObject report,
        Func<int, TcpPortReservation?>? tryAcquire = null)
    {
        tryAcquire ??= TcpPortReservation.TryAcquire;
        const int maxAttempts = 5;
        for (int attempt = 1; ; attempt++)
        {
            QuicStreamServerHost host = await QuicStreamServerHost.StartAsync(config, options, hostOptions);
            TcpPortReservation? reservation = tryAcquire(host.TunnelEndpoint.Port);
            if (attempt == maxAttempts || reservation is not null)
            {
                report["hostStartAttempts"] = attempt;
                report["tcpPortReservationHeld"] = reservation is not null;
                return (host, reservation);
            }
            await host.DisposeAsync();
        }
    }

    // CertificateManager takes ownership of both the source and the leaf certificate and disposes them
    // when its host is disposed (including retry cleanup after a TCP reservation conflict). Every host
    // start attempt therefore gets a new ScriptedCertificateSource and a fresh copy of the private key.
    private static StubCertificateMaterialProvider CreateFreshCertificateProvider(
        byte[] certificatePfx, List<ScriptedCertificateSource>? createdSources = null)
    {
        return new StubCertificateMaterialProvider(_ =>
        {
            X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
                certificatePfx, password: null, X509KeyStorageFlags.Exportable);
            var source = new ScriptedCertificateSource(
                CertificateSourceKind.SelfSigned, CertificateLoadResult.Success(certificate));
            createdSources?.Add(source);
            return CertificateMaterialResult.Success(source);
        });
    }

    private static (int DcidLength, int ScidLength, string[] Versions) ParseVersionNegotiation(byte[] reply)
    {
        if (reply.Length < 7) return (0, 0, []);
        int dcidLength = reply[5];
        int offset = 6 + dcidLength;
        if (offset >= reply.Length) return (dcidLength, 0, []);
        int scidLength = reply[offset++];
        offset += scidLength;
        var versions = new List<string>();
        while (offset + 4 <= reply.Length)
        {
            versions.Add("0x" + Convert.ToHexStringLower(reply.AsSpan(offset, 4)));
            offset += 4;
        }
        return (dcidLength, scidLength, versions.ToArray());
    }

    private static void WriteProbeReport(JsonObject report, ITestOutputHelper output, bool writeFailureCopy)
    {
        string json = report.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
        output.WriteLine(json);
        try
        {
            string? reportPath = Environment.GetEnvironmentVariable("TSUBASHARP_ANTI_DETECT_PROBE_REPORT");
            if (!string.IsNullOrWhiteSpace(reportPath))
            {
                string fullPath = Path.GetFullPath(reportPath);
                Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
                File.WriteAllText(fullPath, json + Environment.NewLine);
            }
            if (writeFailureCopy)
            {
                string fallbackPath = Path.Combine(Path.GetTempPath(), "tsubasa-anti-detect-probe-failure.json");
                File.WriteAllText(fallbackPath, json + Environment.NewLine);
                output.WriteLine("Probe failure report: " + fallbackPath);
            }
        }
        catch (Exception writeError)
        {
            // Diagnostics must never replace the original assertion failure.
            output.WriteLine("Probe report write failed: " + writeError.Message);
        }
    }

    [ThinQuicFact]
    public async Task Record_active_probe_baseline_and_assert_frozen_v0_observations()
    {
        using var workspace = new TestDirectory();
        string store = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(store);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await tokens.IssueAsync("probe-baseline", TimeSpan.FromMinutes(10));
        CertificateLoadResult initial = await ScriptedCertificates.CreateSelfSignedAsync();
        byte[] certificatePfx;
        string certFingerprint;
        using (X509Certificate2 template = initial.Certificate!)
        {
            certFingerprint = Convert.ToHexStringLower(SHA256.HashData(template.RawData));
            certificatePfx = template.Export(X509ContentType.Pfx);
        }
        var provider = CreateFreshCertificateProvider(certificatePfx);
        var hostOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        };
        var document = ServerHostQuicStreamConfigurationTests.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, "127.0.0.1", 4443);
        var config = HostConfigJson.Parse(document);
        var created = await QuicStreamServerConfiguration.CreateAsync(config, hostOptions, CancellationToken.None);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        var report = new JsonObject
        {
            ["probe"] = "tsubasa-anti-detect-local-baseline",
            ["recordedAtUtc"] = DateTimeOffset.UtcNow.ToString("O"),
            ["certFingerprint"] = certFingerprint,
        };
        (QuicStreamServerHost host, TcpPortReservation? tcpPortReservation) =
            await StartHostWithExclusiveTcpPortAsync(config, created.Options!, hostOptions, report);
        Assert.True(report["tcpPortReservationHeld"]!.GetValue<bool>(),
            "The probe could not reserve the TCP namespace for the QUIC UDP port; a TCP listener already owns that numeric port.");
        report["quicPort"] = host.TunnelEndpoint.Port;
        report["coverPort"] = host.Host.BoundPort;
        string stage = "setup";
        var probeWatch = Stopwatch.StartNew();
        long stageStartedAtMs = 0;
        var stageTimings = new JsonObject();
        void EnterStage(string next)
        {
            long now = probeWatch.ElapsedMilliseconds;
            if (stage != "setup") stageTimings[stage] = now - stageStartedAtMs;
            stage = next;
            stageStartedAtMs = now;
        }
        bool bodySucceeded = false;
        try
        {
            // M3: h3 ALPN probe currently fails with TLS alert no_application_protocol (0x178).
            EnterStage("h3-alpn-probe");
            var h3Probe = new JsonObject();
            var watch = Stopwatch.StartNew();
            try
            {
                (MsQuicConnection connection, _) = await ConnectRawAsync(
                    host.TunnelEndpoint, HostConfigJson.Domain, "h3");
                await using (connection)
                {
                    h3Probe["unexpectedConnect"] = true;
                    h3Probe["alpn"] = connection.NegotiatedApplicationProtocol.ToString();
                }
            }
            catch (MsQuicException exception)
            {
                h3Probe["error"] = exception.Error.ToString();
                h3Probe["transportError"] = "0x" + (exception.TransportErrorCode ?? 0).ToString("x");
                h3Probe["elapsedMs"] = watch.ElapsedMilliseconds;
                Assert.Equal(MsQuicError.HandshakeFailure, exception.Error);
                Assert.Equal(0x178, exception.TransportErrorCode);
            }
            report["h3AlpnProbe"] = h3Probe;

            // M3: unsupported QUIC version receives Version Negotiation with MsQuic's version list.
            EnterStage("unsupported-version-probe");
            byte[] unsupported = new byte[1200];
            unsupported[0] = 0xc0;
            unsupported[1] = 0x0a;
            unsupported[2] = 0x0a;
            unsupported[3] = 0x0a;
            unsupported[4] = 0x0a;
            unsupported[5] = 8;
            RandomNumberGenerator.Fill(unsupported.AsSpan(6, 8));
            unsupported[14] = 0;
            // 5 s (not 1.2 s): the assertion is that MsQuic replies with VN, not how fast a cold
            // thread pool schedules the receive continuation during a full parallel test run.
            (byte[]? versionReply, long versionElapsed) = await ExchangeUdpAsync(host.TunnelEndpoint.Port, unsupported, 5000);
            var vnProbe = new JsonObject { ["replyPresent"] = versionReply is not null, ["elapsedMs"] = versionElapsed };
            if (versionReply is not null)
            {
                (int dcidLength, int scidLength, string[] versions) = ParseVersionNegotiation(versionReply);
                vnProbe["replyLength"] = versionReply.Length;
                vnProbe["dcidLength"] = dcidLength;
                vnProbe["scidLength"] = scidLength;
                vnProbe["versions"] = new JsonArray(versions.Select(static v => (JsonNode)JsonValue.Create(v)!).ToArray());
                Assert.Contains("0x00000001", versions);
                Assert.True(versions.Length >= 2);
            }
            Assert.NotNull(versionReply);
            report["unsupportedVersionProbe"] = vnProbe;

            // M3: random short UDP datagrams (3 trials); record any stateless-reset-like replies.
            EnterStage("random-udp-probes");
            var randomProbes = new JsonArray();
            for (int trial = 0; trial < 3; trial++)
            {
                byte[] garbage = new byte[64];
                RandomNumberGenerator.Fill(garbage);
                (byte[]? garbageReply, long garbageElapsed) = await ExchangeUdpAsync(host.TunnelEndpoint.Port, garbage, 800);
                var entry = new JsonObject
                {
                    ["trial"] = trial,
                    ["replyPresent"] = garbageReply is not null,
                    ["elapsedMs"] = garbageElapsed,
                };
                if (garbageReply is not null)
                {
                    entry["replyLength"] = garbageReply.Length;
                    entry["replyHex"] = Convert.ToHexStringLower(garbageReply);
                }
                randomProbes.Add(entry);
            }
            report["randomUdpProbes"] = randomProbes;

            // TCP on the UDP QUIC port must not connect (cover is separate in v0).
            EnterStage("tcp-on-quic-port-probe");
            string tcpOnQuicError;
            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, host.TunnelEndpoint.Port).WaitAsync(TimeSpan.FromSeconds(1));
                tcpOnQuicError = "connected";
            }
            catch (Exception exception)
            {
                tcpOnQuicError = exception.GetType().Name + (exception.InnerException is not null ? "/" + exception.InnerException.GetType().Name : string.Empty);
            }
            report["tcpOnQuicPort"] = tcpOnQuicError;
            Assert.NotEqual("connected", tcpOnQuicError);

            // Cover TCP endpoint: real HTTP/1.1 + TLS 1.3 where the platform can act as a TLS 1.3 client.
            EnterStage("cover-tcp-probe");
            var coverProbe = new JsonObject { ["certFingerprint"] = host.Host.CertificateStatus.Sha256Fingerprint };
            if (Tls13Platform.CanAssertSslStreamTls13Client)
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, host.Host.BoundPort);
                string observedFingerprint = string.Empty;
                await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                    (_, certificate, _, _) =>
                    {
                        if (certificate is not null)
                            observedFingerprint = Convert.ToHexStringLower(SHA256.HashData(certificate.GetRawCertData()));
                        return true;
                    });
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = HostConfigJson.Domain,
                    EnabledSslProtocols = SslProtocols.Tls13,
                    ApplicationProtocols = [SslApplicationProtocol.Http11],
                });
                byte[] request = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: " + HostConfigJson.Domain + "\r\nConnection: close\r\n\r\n");
                await ssl.WriteAsync(request);
                using var reader = new StreamReader(ssl, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
                string statusLine = await reader.ReadLineAsync() ?? string.Empty;
                coverProbe["statusLine"] = statusLine;
                coverProbe["observedCertFingerprint"] = observedFingerprint;
                coverProbe["tls"] = ssl.SslProtocol.ToString();
                Assert.StartsWith("HTTP/1.1 200", statusLine, StringComparison.Ordinal);
                Assert.Equal(certFingerprint, observedFingerprint);
            }
            else
            {
                coverProbe["skippedTlsHandshake"] = OperatingSystem.IsMacOS()
                    ? "macOS .NET 11 SslStream cannot complete an in-process TLS 1.3 handshake (SecureTransport lacks TLS 1.3; Network.framework has dotnet/runtime#138774); shared cover certificate status recorded instead"
                    : "Windows 10 Schannel client lacks TLS 1.3; shared cover certificate status recorded instead";
            }
            report["coverTcpProbe"] = coverProbe;

            // M3: correct ALPN + HTTP request on admission stream 0 closes with 0x1003.
            EnterStage("malformed-admission-probe");
            var malformedProbe = new JsonObject();
            (MsQuicConnection malformedConnection, _) = await ConnectRawAsync(
                host.TunnelEndpoint, HostConfigJson.Domain, QuicStreamProtocol.AlpnText);
            await using (malformedConnection)
            {
                await using MsQuicStream stream = await malformedConnection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional);
                byte[] http = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
                await stream.WriteAsync(http, completeWrites: true);
                try
                {
                    byte[] scratch = new byte[16];
                    using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    malformedProbe["streamRead"] = await stream.ReadAsync(scratch, readCts.Token);
                }
                catch (Exception exception)
                {
                    malformedProbe["streamReadException"] = exception.GetType().Name;
                }
                try
                {
                    MsQuicException closed = await malformedConnection.Closed.WaitAsync(TimeSpan.FromSeconds(15));
                    malformedProbe["applicationError"] = "0x" + (closed.ApplicationErrorCode ?? 0).ToString("x");
                    malformedProbe["transportError"] = "0x" + (closed.TransportErrorCode ?? 0).ToString("x");
                    Assert.Equal(0x1003, closed.ApplicationErrorCode);
                }
                catch (TimeoutException)
                {
                    malformedProbe["closed"] = false;
                    throw;
                }
            }
            report["malformedAdmission"] = malformedProbe;

            // M3: canonical-length wrong bearer receives one 0x01 byte and connection close 0x1001.
            EnterStage("wrong-bearer-probe");
            var wrongTokenProbe = new JsonObject();
            (MsQuicConnection wrongTokenConnection, _) = await ConnectRawAsync(
                host.TunnelEndpoint, HostConfigJson.Domain, QuicStreamProtocol.AlpnText);
            await using (wrongTokenConnection)
            {
                await using MsQuicStream stream = await wrongTokenConnection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional);
                await stream.WriteAsync(AdmissionFrame(new string('A', 43)), completeWrites: false);
                byte[] reply = new byte[1];
                using var replyCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                int read = await stream.ReadAsync(reply, replyCts.Token);
                wrongTokenProbe["replyByte"] = "0x" + reply[0].ToString("x");
                wrongTokenProbe["replyLength"] = read;
                Assert.Equal(1, read);
                Assert.Equal(0x01, reply[0]);
                MsQuicException closed = await wrongTokenConnection.Closed.WaitAsync(TimeSpan.FromSeconds(15));
                wrongTokenProbe["applicationError"] = "0x" + (closed.ApplicationErrorCode ?? 0).ToString("x");
                wrongTokenProbe["transportError"] = "0x" + (closed.TransportErrorCode ?? 0).ToString("x");
                Assert.Equal(0x1001, closed.ApplicationErrorCode);
            }
            report["wrongBearerAdmission"] = wrongTokenProbe;

            // M5: arbitrary SNI currently completes with the same single certificate (no SNI selection yet).
            EnterStage("mismatched-sni-probe");
            var sniProbe = new JsonObject();
            (MsQuicConnection sniConnection, string sniFingerprint) = await ConnectRawAsync(
                host.TunnelEndpoint, "other.example", QuicStreamProtocol.AlpnText);
            await using (sniConnection)
            {
                sniProbe["handshakeSucceeded"] = true;
                sniProbe["certFingerprint"] = sniFingerprint;
                sniProbe["matchesCover"] = string.Equals(sniFingerprint, certFingerprint, StringComparison.Ordinal);
                Assert.Equal(certFingerprint, sniFingerprint);
            }
            report["mismatchedSniProbe"] = sniProbe;

            EnterStage("report-write");
            report["elapsedMs"] = probeWatch.ElapsedMilliseconds;
            report["stageDurationsMs"] = stageTimings;
            WriteProbeReport(report, _output, writeFailureCopy: false);
            bodySucceeded = true;
        }
        catch (Exception exception)
        {
            report["failedStage"] = stage;
            report["elapsedMs"] = probeWatch.ElapsedMilliseconds;
            report["stageDurationsMs"] = stageTimings;
            report["failure"] = exception.ToString();
            WriteProbeReport(report, _output, writeFailureCopy: true);
            throw;
        }
        finally
        {
            try
            {
                try
                {
                    await host.DisposeAsync();
                }
                catch (Exception disposeException)
                {
                    report["disposeFailure"] = disposeException.ToString();
                    _output.WriteLine("Probe host dispose failed: " + disposeException);
                    if (bodySucceeded)
                    {
                        WriteProbeReport(report, _output, writeFailureCopy: true);
                        throw;
                    }
                }
            }
            finally
            {
                tcpPortReservation?.Dispose();
            }
        }
    }

    [ThinQuicFact]
    public async Task Host_start_retry_after_tcp_reservation_conflict_uses_fresh_certificate_source()
    {
        using var workspace = new TestDirectory();
        string store = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(store);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await tokens.IssueAsync("probe-retry-lifetime", TimeSpan.FromMinutes(10));
        CertificateLoadResult initial = await ScriptedCertificates.CreateSelfSignedAsync();
        byte[] certificatePfx;
        string certFingerprint;
        using (X509Certificate2 template = initial.Certificate!)
        {
            certFingerprint = Convert.ToHexStringLower(SHA256.HashData(template.RawData));
            certificatePfx = template.Export(X509ContentType.Pfx);
        }
        var createdSources = new List<ScriptedCertificateSource>();
        var provider = CreateFreshCertificateProvider(certificatePfx, createdSources);
        var hostOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        };
        var document = ServerHostQuicStreamConfigurationTests.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, "127.0.0.1", 4443);
        var config = HostConfigJson.Parse(document);
        var created = await QuicStreamServerConfiguration.CreateAsync(config, hostOptions, CancellationToken.None);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        var report = new JsonObject();
        int reservationAttempts = 0;
        (QuicStreamServerHost Host, TcpPortReservation? Reservation) result =
            await StartHostWithExclusiveTcpPortAsync(
                config, created.Options!, hostOptions, report,
                port =>
                {
                    reservationAttempts++;
                    return reservationAttempts == 1 ? null : TcpPortReservation.TryAcquire(port);
                });
        try
        {
            Assert.Equal(2, reservationAttempts);
            Assert.Equal(2, provider.Calls);
            Assert.Equal(2, report["hostStartAttempts"]!.GetValue<int>());
            Assert.True(report["tcpPortReservationHeld"]!.GetValue<bool>());
            Assert.NotNull(result.Reservation);
            Assert.Equal(2, createdSources.Count);
            Assert.True(createdSources[0].Disposed);
            Assert.False(createdSources[1].Disposed);
            Assert.Equal(certFingerprint, result.Host.CurrentCertificateFingerprint);
            Assert.True(result.Host.Host.CertificateStatus.HasActiveCertificate);
            Assert.Null(result.Host.Host.CertificateStatus.LastReloadError);
        }
        finally
        {
            await result.Host.DisposeAsync();
            result.Reservation?.Dispose();
        }
    }
}
