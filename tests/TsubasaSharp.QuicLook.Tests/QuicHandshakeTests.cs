using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TsubasaSharp.QuicLook;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class QuicHandshakeTests
{
    [Fact]
    public void Rfc9001InitialKeyVector_MatchesClientAndServerDerivation()
    {
        byte[] dcid = Convert.FromHexString("8394c8f03e515708");
        QuicPacketProtectionKeys client = Tls13KeySchedule.DeriveServerInitialKeys(dcid, Tls13KeySchedule.ShuttleDirection.Client);
        QuicPacketProtectionKeys server = Tls13KeySchedule.DeriveServerInitialKeys(dcid, Tls13KeySchedule.ShuttleDirection.Server);
        Assert.Equal("1f369613dd76d5467730efcbe3b1a22d", Convert.ToHexString(client.Key).ToLowerInvariant());
        Assert.Equal("fa044b2f42a3fd3b46fb255c", Convert.ToHexString(client.Iv).ToLowerInvariant());
        Assert.Equal("9f50449e04a0e810283a1e9933adedd2", Convert.ToHexString(client.HeaderProtectionKey).ToLowerInvariant());
        Assert.Equal("cf3a5331653c364c88f0f379b6067e37", Convert.ToHexString(server.Key).ToLowerInvariant());
        Assert.Equal("0ac1493ca1905853b0bba03e", Convert.ToHexString(server.Iv).ToLowerInvariant());
        Assert.Equal("c206b8d9b9f0f37644430b490eeaa314", Convert.ToHexString(server.HeaderProtectionKey).ToLowerInvariant());
    }

    [Fact]
    public void Tls13KeySchedule_MatchesRfc8448EarlySecretAndRfc5869HkdfVector()
    {
        Assert.Equal("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a", Convert.ToHexString(Tls13KeySchedule.ComputeEarlySecret(HashAlgorithmName.SHA256)).ToLowerInvariant());
        byte[] ikm = Enumerable.Repeat((byte)0x0b, 22).ToArray();
        byte[] salt = Enumerable.Range(0, 13).Select(i => (byte)i).ToArray();
        byte[] info = Enumerable.Range(0xf0, 10).Select(i => (byte)i).ToArray();
        byte[] prk = Tls13KeySchedule.HkdfExtract(HashAlgorithmName.SHA256, salt, ikm);
        Assert.Equal("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", Convert.ToHexString(prk).ToLowerInvariant());
        byte[] okm = Tls13KeySchedule.HkdfExpand(HashAlgorithmName.SHA256, prk, info, 42);
        Assert.Equal("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", Convert.ToHexString(okm).ToLowerInvariant());
    }

    [Fact]
    public void DecodePacketNumber_MatchesRfc9000Example()
    {
        ulong packetNumber = QuicPacketProtection.DecodePacketNumber(0xa82f30ea, 0x9b32, 2);
        Assert.Equal(0xa82f9b32UL, packetNumber);
    }

    [Theory]
    [InlineData((ushort)0x1301)]
    [InlineData((ushort)0x1302)]
    [InlineData((ushort)0x1303)]
    public void PacketProtection_RoundtripsLongAndShortHeadersAndRejectsTampering(ushort cipherId)
    {
        Tls13CipherSuiteInfo suite = Tls13CipherSuites.Resolve(cipherId);
        var keys = new QuicPacketProtectionKeys(RandomNumberGenerator.GetBytes(suite.AeadKeyLength), RandomNumberGenerator.GetBytes(12), RandomNumberGenerator.GetBytes(suite.HeaderProtectionKeyLength));
        byte[] dcid = Convert.FromHexString("0102030405060708");
        byte[] scid = Convert.FromHexString("1112131415161718");
        byte[] token = Convert.FromHexString("aabbcc");
        byte[] plaintext = RandomNumberGenerator.GetBytes(211);
        byte[] packet = QuicPacketProtection.ProtectLongHeader(QuicLongHeaderPacketType.Initial, dcid, scid, token, 0x1234, 2, plaintext, keys, suite);
        QuicDecryptedLongHeaderPacket decoded = QuicPacketProtection.UnprotectLongHeader(packet, keys, suite, 0x1200);
        Assert.Equal(QuicLongHeaderPacketType.Initial, decoded.PacketType);
        Assert.Equal(1U, decoded.Version);
        Assert.Equal(dcid, decoded.DestinationConnectionId);
        Assert.Equal(scid, decoded.SourceConnectionId);
        Assert.Equal(token, decoded.Token);
        Assert.Equal(0x1234UL, decoded.PacketNumber);
        Assert.Equal(plaintext, decoded.Plaintext);
        Assert.Equal(packet.Length, decoded.BytesConsumed);
        byte[] tampered = packet.ToArray();
        tampered[^1] ^= 0x01;
        Assert.Throws<QuicProtocolException>(() => QuicPacketProtection.UnprotectLongHeader(tampered, keys, suite, 0x1200));

        byte[] shortPlaintext = RandomNumberGenerator.GetBytes(47);
        byte[] shortPacket = QuicPacketProtection.ProtectShortHeader(dcid, 7, 2, false, shortPlaintext, keys, suite);
        QuicDecryptedShortHeaderPacket decodedShort = QuicPacketProtection.UnprotectShortHeader(shortPacket, dcid.Length, keys, suite, 5);
        Assert.Equal(7UL, decodedShort.PacketNumber);
        Assert.Equal(shortPlaintext, decodedShort.Plaintext);
        byte[] badShort = shortPacket.ToArray();
        badShort[^2] ^= 0x02;
        Assert.Throws<QuicProtocolException>(() => QuicPacketProtection.UnprotectShortHeader(badShort, dcid.Length, keys, suite, 5));
    }

    [Fact]
    public void FrameParser_ParsesServerFramesAndRejectsUnknownType()
    {
        using var stream = new MemoryStream();
        stream.Write([0x01]);
        stream.Write(new byte[300]);
        stream.Write(QuicFrameParser.BuildAckFrame(5, 17));
        stream.Write(QuicFrameParser.BuildCryptoFrame(0, [1, 2, 3, 4]));
        stream.Write([0x0a, 0x00, 0x03, 9, 8, 7]);
        stream.Write([0x1e]);
        stream.Write([0x1c, 0x0a, 0x06, 0x03, (byte)'b', (byte)'a', (byte)'d']);
        IReadOnlyList<QuicFrame> frames = QuicFrameParser.Parse(stream.ToArray());
        Assert.IsType<QuicPingFrame>(frames[0]);
        QuicPaddingFrame padding = Assert.IsType<QuicPaddingFrame>(frames[1]);
        Assert.Equal(300, padding.Length);
        QuicAckFrame ack = Assert.IsType<QuicAckFrame>(frames[2]);
        Assert.Equal(5UL, ack.LargestAcknowledged);
        Assert.Equal(17UL, ack.AckDelay);
        QuicCryptoFrame crypto = Assert.IsType<QuicCryptoFrame>(frames[3]);
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, crypto.Data);
        QuicStreamFrame streamFrame = Assert.IsType<QuicStreamFrame>(frames[4]);
        Assert.Equal(0UL, streamFrame.StreamId);
        Assert.Equal(new byte[] { 9, 8, 7 }, streamFrame.Data);
        Assert.IsType<QuicHandshakeDoneFrame>(frames[5]);
        QuicConnectionCloseFrame close = Assert.IsType<QuicConnectionCloseFrame>(frames[6]);
        Assert.Equal(10UL, close.ErrorCode);
        Assert.Equal("bad", close.Reason);
        Assert.Throws<QuicProtocolException>(() => QuicFrameParser.Parse(new byte[] { 0x3f }));
    }

    [Theory]
    [InlineData((ushort)0x1302, (ushort)0x001d)]
    [InlineData((ushort)0x1301, (ushort)0x11ec)]
    [InlineData((ushort)0x1303, (ushort)0x001d)]
    public async Task SyntheticServer_FullHandshake_RunsWithStrictValidation(ushort cipherSuite, ushort keyShareGroup)
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions(cipherSuite, keyShareGroup));
        LookCertificateValidationOptions options = server.CreateClientOptions();
        QuicHandshakeResult result = QuicHandshakeClient.Connect("127.0.0.1", server.Port, options, timeoutMilliseconds: 8000);
        SyntheticServerOutcome outcome = await server.Completion;
        Assert.True(result.HandshakeDoneReceived);
        Assert.True(result.ClientFinishedSent);
        Assert.True(result.ClientInitialAcknowledged);
        Assert.Equal(cipherSuite, result.CipherSuiteId);
        Assert.Equal(keyShareGroup, result.KeyShareGroup);
        Assert.Equal(Convert.FromHexString("a1a2a3a4a5a6a7a8"), result.ServerConnectionId);
        Assert.Equal(2, result.FirstFlightDatagrams.Count);
        Assert.All(result.FirstFlightDatagrams, datagram => Assert.Equal(1250, datagram.Length));
        Assert.True(result.ServerInitialPackets >= 1);
        Assert.True(result.ServerHandshakePackets >= 1);
        Assert.True(result.ServerApplicationPackets >= 1);
        Assert.True(result.ClientHandshakePackets >= 1);
        Assert.Equal("localhost", result.ServerCertificate.Subject.Contains("localhost", StringComparison.Ordinal) ? "localhost" : result.ServerCertificate.Subject);
        Assert.True(outcome.ClientInitialAckReceived);
        Assert.True(outcome.ClientFinishedValid);
        Assert.True(outcome.HandshakeDoneSent);
        DecodedFirstFlight decoded = QuicInitialCaptureDecoder.Decode(result.FirstFlightCapture);
        LookSampleEvaluation evaluation = LookInvariantOracle.EvaluateSample(decoded, "localhost");
        Assert.True(evaluation.Pass, string.Join(Environment.NewLine, evaluation.H3Violations.Concat(evaluation.H4Violations)));
    }

    [Fact]
    public async Task SyntheticServer_WaitsForLateClientInsteadOfAbandoningHandshake()
    {
        // Regression for the CI flake where two synthetic-server tests failed together with
        // "QUIC handshake timed out after 10000 ms (serverHello=False, ...=False)". The fixture
        // used to set a 5 s socket ReceiveTimeout on every handshake wait; when a saturated CI
        // runner delayed the client beyond that, the server exited silently. An idle handshake
        // wait must only end when the server is disposed.
        using var server = new SyntheticQuicServer(new SyntheticServerOptions());
        await Task.Delay(TimeSpan.FromMilliseconds(5300));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        SyntheticServerOutcome outcome = await server.Completion.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(connection.IsHandshakeDone);
        Assert.True(outcome.ClientInitialAckReceived);
        Assert.True(outcome.ClientFinishedValid);
        Assert.True(outcome.HandshakeDoneSent);
        Assert.Null(outcome.Error);
    }

    [Fact]
    public async Task SyntheticServer_RetransmitsServerHelloWhenClientRepeatsInitial()
    {
        // Directed loss injection: the server drops its first ServerHello response. The client
        // retransmits its Initial flight and the server must answer it again, as a real QUIC
        // server does, instead of waiting for an ACK that can never arrive.
        using var server = new SyntheticQuicServer(new SyntheticServerOptions(DropServerInitialResponseOnce: true));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(), cancellationToken: cts.Token);
        SyntheticServerOutcome outcome = await server.Completion.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(connection.IsHandshakeDone);
        Assert.True(outcome.ClientInitialAckReceived);
        Assert.True(outcome.ClientFinishedValid);
        Assert.True(outcome.HandshakeDoneSent);
        Assert.Null(outcome.Error);
    }

    [Fact]
    public async Task SyntheticServer_WrongTrustRoot_FailsClosed()
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions(ExpectClientReject: true));
        X509Certificate2Collection wrongRoots = SyntheticQuicServer.CreateUnrelatedRoot();
        var options = new LookCertificateValidationOptions { TrustRoots = wrongRoots, ExpectedServerName = "localhost" };
        QuicHandshakeException error = Assert.Throws<QuicHandshakeException>(() => QuicHandshakeClient.Connect("127.0.0.1", server.Port, options, timeoutMilliseconds: 6000));
        Assert.Contains("certificate chain", error.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.False((await server.Completion).ClientFinishedValid);
    }

    [Fact]
    public async Task SyntheticServer_ExpiredCertificate_FailsClosed()
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions(ExpiredCertificate: true, ExpectClientReject: true));
        QuicHandshakeException error = Assert.Throws<QuicHandshakeException>(() => QuicHandshakeClient.Connect("127.0.0.1", server.Port, server.CreateClientOptions(), timeoutMilliseconds: 6000));
        Assert.Contains("certificate chain", error.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.False((await server.Completion).ClientFinishedValid);
    }

    [Fact]
    public async Task SyntheticServer_WrongSni_FailsClosed()
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions(ExpectClientReject: true));
        LookCertificateValidationOptions options = server.CreateClientOptions("other.localhost");
        QuicHandshakeException error = Assert.Throws<QuicHandshakeException>(() => QuicHandshakeClient.Connect("127.0.0.1", server.Port, options, timeoutMilliseconds: 6000));
        Assert.Contains("SAN does not match", error.ToString(), StringComparison.Ordinal);
        Assert.False((await server.Completion).ClientFinishedValid);
    }

    [Fact]
    public async Task SyntheticServer_TamperedFinished_FailsClosed()
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions(CorruptFinished: true, ExpectClientReject: true));
        QuicHandshakeException error = Assert.Throws<QuicHandshakeException>(() => QuicHandshakeClient.Connect("127.0.0.1", server.Port, server.CreateClientOptions(), timeoutMilliseconds: 6000));
        Assert.Contains("Finished verify_data is invalid", error.ToString(), StringComparison.Ordinal);
        Assert.False((await server.Completion).ClientFinishedValid);
    }

    [Fact]
    public async Task SyntheticServer_TamperedCertificateVerify_FailsClosed()
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions(CorruptCertificateVerify: true, ExpectClientReject: true));
        QuicHandshakeException error = Assert.Throws<QuicHandshakeException>(() => QuicHandshakeClient.Connect("127.0.0.1", server.Port, server.CreateClientOptions(), timeoutMilliseconds: 6000));
        Assert.Contains("CertificateVerify", error.ToString(), StringComparison.Ordinal);
        Assert.False((await server.Completion).ClientFinishedValid);
    }

    [Fact]
    public void TlsHandshake_RejectsHelloRetryRequestAndUnsupportedCipher()
    {
        LookProfileMaterial material = new LookProfile("localhost").Generate();
        X509Certificate2Collection roots = SyntheticQuicServer.CreateUnrelatedRoot();
        var options = new LookCertificateValidationOptions { TrustRoots = roots, ExpectedServerName = "localhost" };
        var retryTls = new Tls13Handshake(material, options);
        byte[] retryRandom = Convert.FromHexString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c");
        byte[] retryHello = BuildServerHelloForTest(0x1301, 0x001d, new byte[32], retryRandom);
        Tls13HandshakeException retryError = Assert.Throws<Tls13HandshakeException>(() => retryTls.AppendInitialCrypto(retryHello));
        Assert.Contains("HelloRetryRequest", retryError.Message, StringComparison.Ordinal);

        var cipherTls = new Tls13Handshake(material, options);
        byte[] unsupportedHello = BuildServerHelloForTest(0x1304, 0x001d, new byte[32], new byte[32]);
        Tls13HandshakeException cipherError = Assert.Throws<Tls13HandshakeException>(() => cipherTls.AppendInitialCrypto(unsupportedHello));
        Assert.Contains("unsupported cipher suite", cipherError.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CertificateValidator_RequiresDigitalSignatureKeyUsageWhenExtensionPresent()
    {
        using ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=Tsubasa QuicLook KeyUsage Test Root", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using X509Certificate2 ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(30));
        byte[] serial = [1, 2, 3, 4, 5, 6, 7, 8];
        X509Certificate2 CreateLeaf(bool includeKeyUsage, X509KeyUsageFlags keyUsage)
        {
            var leafRequest = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256);
            leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            if (includeKeyUsage) leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, true));
            leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("localhost");
            leafRequest.CertificateExtensions.Add(san.Build());
            return leafRequest.Create(ca, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10), serial);
        }
        var options = new LookCertificateValidationOptions { ExpectedServerName = "localhost" };
        options.TrustRoots.Add(ca);
        using (X509Certificate2 enciphermentOnly = CreateLeaf(includeKeyUsage: true, X509KeyUsageFlags.KeyEncipherment))
        {
            var presented = new X509Certificate2Collection { enciphermentOnly };
            LookCertificateValidationException error = Assert.Throws<LookCertificateValidationException>(() => LookCertificateValidator.ValidateServerChain(presented, options));
            Assert.Contains("digitalSignature", error.Message, StringComparison.Ordinal);
        }
        using (X509Certificate2 noKeyUsageExtension = CreateLeaf(includeKeyUsage: false, X509KeyUsageFlags.KeyEncipherment))
        {
            var presented = new X509Certificate2Collection { noKeyUsageExtension };
            X509Certificate2 accepted = LookCertificateValidator.ValidateServerChain(presented, options);
            Assert.Equal(noKeyUsageExtension.Thumbprint, accepted.Thumbprint);
        }
    }

    private static byte[] BuildServerHelloForTest(ushort cipherSuite, ushort group, byte[] serverShare, byte[] random)
    {
        static byte[] U16(ushort value) { byte[] data = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(data, value); return data; }
        static byte[] Vec16(byte[] data) { byte[] result = new byte[2 + data.Length]; BinaryPrimitives.WriteUInt16BigEndian(result, (ushort)data.Length); data.CopyTo(result, 2); return result; }
        byte[] supportedVersions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        byte[] keyShareEntry = [.. U16(group), .. Vec16(serverShare)];
        byte[] keyShare = [0x00, 0x33, .. Vec16(keyShareEntry)];
        byte[] extensions = [.. supportedVersions, .. keyShare];
        byte[] body = [0x03, 0x03, .. random, 0x00, .. U16(cipherSuite), 0x00, .. Vec16(extensions)];
        byte[] message = new byte[4 + body.Length];
        message[0] = 2;
        message[1] = (byte)(body.Length >> 16);
        message[2] = (byte)(body.Length >> 8);
        message[3] = (byte)body.Length;
        body.CopyTo(message, 4);
        return message;
    }
}
