using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Lingran.TlsPortable.Tests;

public sealed class PortableTls13ValidationTests : IClassFixture<TestPki>
{
    private readonly TestPki _pki;

    public PortableTls13ValidationTests(TestPki pki) => _pki = pki;

    [Fact]
    public async Task Client_RejectsWrongTrustRoot_AndFailedHandshakeDisposesBothTransports()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        using var otherPki = new TestPki();
        var clientTransport = new TrackingStream(pair.ClientStream);
        var serverTransport = new TrackingStream(pair.ServerStream);

        (Exception? clientException, Exception? serverException) = await RunExpectingFailureAsync(
            clientTransport,
            serverTransport,
            _pki.ClientOptions(roots: [otherPki.Root]),
            _pki.ServerOptions());

        TestHelpers.AssertAuthenticationFailure(clientException, "chain validation failed");
        var serverFailure = Assert.IsType<AuthenticationException>(serverException);
        Assert.False(string.IsNullOrWhiteSpace(serverFailure.Message));
        Assert.True(clientTransport.IsDisposed, "The failed client handshake must dispose its transport.");
        Assert.True(serverTransport.IsDisposed, "The failed server handshake must dispose its transport.");
        Assert.Equal(1, clientTransport.DisposeCount);
        Assert.Equal(1, serverTransport.DisposeCount);
    }

    [Fact]
    public async Task Client_RejectsWrongHostname()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Exception? clientException, Exception? serverException) = await RunExpectingFailureAsync(
            pair.ClientStream,
            pair.ServerStream,
            _pki.ClientOptions(targetHost: "wrong.example"),
            _pki.ServerOptions());

        TestHelpers.AssertAuthenticationFailure(clientException, "not valid for host");
        Assert.IsType<AuthenticationException>(serverException);
    }

    [Fact]
    public async Task Client_RequiresSubjectAlternativeName_AndRejectsCommonNameOnlyCertificate()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Exception? clientException, Exception? serverException) = await RunExpectingFailureAsync(
            pair.ClientStream,
            pair.ServerStream,
            _pki.ClientOptions(targetHost: "cn-only.example"),
            _pki.ServerOptions(leaf: _pki.CnOnlyLeaf));

        TestHelpers.AssertAuthenticationFailure(clientException, "not valid for host");
        Assert.IsType<AuthenticationException>(serverException);
    }

    [Fact]
    public async Task Client_AcceptsWildcardMatchingOneLabel_AndRejectsWildcardSpanningTwoLabels()
    {
        using (LoopbackPair pair = await LoopbackPair.CreateAsync())
        {
            (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
                pair.ClientStream,
                pair.ServerStream,
                _pki.ClientOptions(targetHost: "api.wild.example"),
                _pki.ServerOptions(leaf: _pki.WildcardLeaf));
            await client.DisposeAsync();
            await server.DisposeAsync();
        }

        using (LoopbackPair pair = await LoopbackPair.CreateAsync())
        {
            (Exception? clientException, Exception? serverException) = await RunExpectingFailureAsync(
                pair.ClientStream,
                pair.ServerStream,
                _pki.ClientOptions(targetHost: "a.b.wild.example"),
                _pki.ServerOptions(leaf: _pki.WildcardLeaf));
            TestHelpers.AssertAuthenticationFailure(clientException, "not valid for host");
            Assert.IsType<AuthenticationException>(serverException);
        }
    }

    public static IEnumerable<object[]> InvalidLeaves =>
    [
        ["ExpiredLeaf", "expired"],
        ["NotYetValidLeaf", "not yet valid"],
        ["WrongEkuLeaf", "serverAuth"],
        ["MissingEkuLeaf", "extended key usage"],
        ["WrongKeyUsageLeaf", "digitalSignature"],
        ["MissingKeyUsageLeaf", "digitalSignature"],
    ];

    [Theory]
    [MemberData(nameof(InvalidLeaves))]
    public async Task Client_RejectsInvalidValidityEkuOrKeyUsage(string leafProperty, string expectedMessage)
    {
        X509Certificate2 leaf = leafProperty switch
        {
            "ExpiredLeaf" => _pki.ExpiredLeaf,
            "NotYetValidLeaf" => _pki.NotYetValidLeaf,
            "WrongEkuLeaf" => _pki.WrongEkuLeaf,
            "MissingEkuLeaf" => _pki.MissingEkuLeaf,
            "WrongKeyUsageLeaf" => _pki.WrongKeyUsageLeaf,
            "MissingKeyUsageLeaf" => _pki.MissingKeyUsageLeaf,
            _ => throw new ArgumentOutOfRangeException(nameof(leafProperty)),
        };

        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Exception? clientException, Exception? serverException) = await RunExpectingFailureAsync(
            pair.ClientStream,
            pair.ServerStream,
            _pki.ClientOptions(),
            _pki.ServerOptions(leaf: leaf));

        TestHelpers.AssertAuthenticationFailure(clientException, expectedMessage);
        Assert.IsType<AuthenticationException>(serverException);
    }

    [Fact]
    public async Task Client_UsesSuppliedTimeProvider_ForCertificateValidityWindow()
    {
        using (LoopbackPair pair = await LoopbackPair.CreateAsync())
        {
            var clock = new ManualTimeProvider(DateTimeOffset.UtcNow.AddDays(2));
            (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
                pair.ClientStream,
                pair.ServerStream,
                _pki.ClientOptions(timeProvider: clock),
                _pki.ServerOptions(leaf: _pki.NotYetValidLeaf));
            try
            {
                byte[] payload = "not-yet-valid according to the system clock, valid according to TimeProvider"u8.ToArray();
                await client.WriteAsync(payload);
                byte[] received = new byte[payload.Length];
                await TestHelpers.ReadExactlyAsync(server, received, 0, received.Length);
                Assert.Equal(payload, received);
            }
            finally
            {
                await client.DisposeAsync();
                await server.DisposeAsync();
            }
        }

        using (LoopbackPair pair = await LoopbackPair.CreateAsync())
        {
            (Exception? clientException, Exception? serverException) = await RunExpectingFailureAsync(
                pair.ClientStream,
                pair.ServerStream,
                _pki.ClientOptions(timeProvider: TimeProvider.System),
                _pki.ServerOptions(leaf: _pki.NotYetValidLeaf));
            TestHelpers.AssertAuthenticationFailure(clientException, "not yet valid");
            Assert.IsType<AuthenticationException>(serverException);
        }
    }

    [Fact]
    public async Task Client_RequiresIntermediateCertificateFromServerChain()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Exception? clientException, Exception? serverException) = await RunExpectingFailureAsync(
            pair.ClientStream,
            pair.ServerStream,
            _pki.ClientOptions(),
            _pki.ServerOptions(leaf: _pki.LeafRsa, intermediates: Array.Empty<X509Certificate2>()));

        TestHelpers.AssertAuthenticationFailure(clientException, "chain validation failed");
        Assert.IsType<AuthenticationException>(serverException);
    }

    [Theory]
    [InlineData("other/1")]
    [InlineData("ts1-tls-tcp/1")]
    [InlineData("http/1.1")]
    [InlineData("h20")]
    [InlineData("H2")]
    public async Task Server_RejectsWrongAlpn_ExactByteMatchIsRequired(string clientAlpn)
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Exception? clientException, Exception? serverException) = await RunExpectingFailureAsync(
            pair.ClientStream,
            pair.ServerStream,
            _pki.ClientOptions(alpn: clientAlpn),
            _pki.ServerOptions(alpn: TestConstants.Alpn));

        TestHelpers.AssertAuthenticationFailure(clientException, "no_application_protocol");
        TestHelpers.AssertAuthenticationFailure(serverException, "ALPN");
    }

    [Fact]
    public async Task Server_RejectsRawTls13ClientWithoutAlpn()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var rawClient = new RawTls13Client(new BcTlsCrypto(), alpn: null);
        Task rawClientTask = RunRawClientAsync(pair.ClientStream, rawClient);
        Exception? serverException = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.AcceptAsync(pair.ServerStream, _pki.ServerOptions()));
        await rawClientTask.WaitAsync(TestConstants.DefaultTimeout);

        TestHelpers.AssertAuthenticationFailure(serverException, "ALPN");
    }

    [Fact]
    public async Task Server_RejectsRawTls13ClientWithWrongAlpn()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var rawClient = new RawTls13Client(new BcTlsCrypto(), alpn: "other/1");
        Task rawClientTask = RunRawClientAsync(pair.ClientStream, rawClient);
        Exception? serverException = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.AcceptAsync(pair.ServerStream, _pki.ServerOptions()));
        await rawClientTask.WaitAsync(TestConstants.DefaultTimeout);

        TestHelpers.AssertAuthenticationFailure(serverException, "ALPN");
    }

    [Fact]
    public async Task Server_RejectsTls12OnlyRawClient()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var rawClient = new RawTls13Client(
            new BcTlsCrypto(),
            TestConstants.Alpn,
            versions: [ProtocolVersion.TLSv12],
            cipherSuites: [CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]);
        Task rawClientTask = RunRawClientAsync(pair.ClientStream, rawClient);
        Exception? serverException = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.AcceptAsync(pair.ServerStream, _pki.ServerOptions()));
        await rawClientTask.WaitAsync(TestConstants.DefaultTimeout);

        TestHelpers.AssertAuthenticationFailure(serverException, "protocol_version");
    }

    [Fact]
    public async Task Client_RejectsTls12OnlyRawServer()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var crypto = new BcTlsCrypto();
        Certificate chain = RawPeerHelpers.CreateChain(crypto, _pki.LeafRsa, _pki.Intermediates);
        var rawServer = new RawTls12Server(crypto, chain, RawPeerHelpers.GetRsaPrivateKey(_pki.LeafRsa));
        Task rawServerTask = Task.Run(() =>
        {
            try
            {
                var protocol = new TlsServerProtocol(pair.ServerStream);
                protocol.Accept(rawServer);
            }
            catch (Exception)
            {
            }
        });

        Exception? clientException = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.ConnectAsync(pair.ClientStream, _pki.ClientOptions()));
        await rawServerTask.WaitAsync(TestConstants.DefaultTimeout);

        TestHelpers.AssertAuthenticationFailure(clientException, "TLS");
    }

    [Fact]
    public async Task Client_RejectsMaliciousTls12DowngradeServerHello()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        Task rawServerTask = Task.Run(async () =>
        {
            try
            {
                var header = new byte[5];
                await TestHelpers.ReadExactlyAsync(pair.ServerStream, header, 0, header.Length).ConfigureAwait(false);
                int recordLength = (header[3] << 8) | header[4];
                var clientHello = new byte[recordLength];
                await TestHelpers.ReadExactlyAsync(pair.ServerStream, clientHello, 0, clientHello.Length).ConfigureAwait(false);
                int sessionIdLength = clientHello[4 + 34];
                byte[] sessionId = clientHello.AsSpan(4 + 35, sessionIdLength).ToArray();

                var body = new byte[34 + 1 + sessionIdLength + 2 + 1 + 2];
                int offset = 0;
                body[offset++] = 0x03;
                body[offset++] = 0x03;
                for (int index = 0; index < 32; index++)
                    body[offset++] = 0x5A;
                body[offset++] = (byte)sessionId.Length;
                sessionId.CopyTo(body, offset);
                offset += sessionId.Length;
                body[offset++] = 0x13;
                body[offset++] = 0x01;
                body[offset++] = 0x00;
                body[offset++] = 0x00;
                body[offset++] = 0x00;

                var handshake = new byte[4 + body.Length];
                handshake[0] = 2;
                handshake[1] = (byte)(body.Length >> 16);
                handshake[2] = (byte)(body.Length >> 8);
                handshake[3] = (byte)body.Length;
                body.CopyTo(handshake, 4);

                var response = new byte[5 + handshake.Length];
                response[0] = 22;
                response[1] = 0x03;
                response[2] = 0x03;
                response[3] = (byte)(handshake.Length >> 8);
                response[4] = (byte)handshake.Length;
                handshake.CopyTo(response, 5);
                await pair.ServerStream.WriteAsync(response).ConfigureAwait(false);
                await pair.ServerStream.FlushAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        });

        Exception? clientException = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.ConnectAsync(pair.ClientStream, _pki.ClientOptions()));
        await rawServerTask.WaitAsync(TestConstants.DefaultTimeout);

        TestHelpers.AssertAuthenticationFailure(clientException, "TLS");
    }

    [Fact]
    public async Task Client_RejectsRawTls13ServerThatOmitsAlpn()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        Task rawServerTask = RunRawServerAsync(pair.ServerStream, offeredAlpn: null, forcedAlpn: null);
        Exception? clientException = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.ConnectAsync(pair.ClientStream, _pki.ClientOptions()));
        await rawServerTask.WaitAsync(TestConstants.DefaultTimeout);

        TestHelpers.AssertAuthenticationFailure(clientException, "ALPN");
    }

    [Fact]
    public async Task Client_RejectsRawTls13ServerThatSelectsUnrequestedAlpn()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        Task rawServerTask = RunRawServerAsync(pair.ServerStream, offeredAlpn: null, forcedAlpn: "other/1");
        Exception? clientException = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.ConnectAsync(pair.ClientStream, _pki.ClientOptions()));
        await rawServerTask.WaitAsync(TestConstants.DefaultTimeout);

        TestHelpers.AssertAuthenticationFailure(clientException, "ALPN");
    }

    [Fact]
    public async Task Server_RejectsClientHelloWithEarlyDataExtension_EvenWithExactAlpn()
    {
        byte[] mutatedClientHello = await CaptureMutatedClientHelloAsync(earlyData: true, preSharedKey: false);
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        Task rawClientTask = Task.Run(async () =>
        {
            try
            {
                await pair.ClientStream.WriteAsync(mutatedClientHello).ConfigureAwait(false);
                await pair.ClientStream.FlushAsync().ConfigureAwait(false);
                byte[] drain = new byte[4096];
                while (await pair.ClientStream.ReadAsync(drain).ConfigureAwait(false) > 0)
                {
                }
            }
            catch (Exception)
            {
            }
        });

        Exception? serverException = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.AcceptAsync(pair.ServerStream, _pki.ServerOptions()));
        await rawClientTask.WaitAsync(TestConstants.DefaultTimeout);

        TestHelpers.AssertAuthenticationFailure(serverException, "Early data");
    }

    [Fact]
    public async Task Server_RejectsClientHelloWithPreSharedKeyExtension()
    {
        byte[] mutatedClientHello = await CaptureMutatedClientHelloAsync(earlyData: false, preSharedKey: true);
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        Task rawClientTask = Task.Run(async () =>
        {
            try
            {
                await pair.ClientStream.WriteAsync(mutatedClientHello).ConfigureAwait(false);
                await pair.ClientStream.FlushAsync().ConfigureAwait(false);
                byte[] drain = new byte[4096];
                while (await pair.ClientStream.ReadAsync(drain).ConfigureAwait(false) > 0)
                {
                }
            }
            catch (Exception)
            {
            }
        });

        Exception? serverException = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.AcceptAsync(pair.ServerStream, _pki.ServerOptions()));
        await rawClientTask.WaitAsync(TestConstants.DefaultTimeout);

        TestHelpers.AssertAuthenticationFailure(serverException, "pre-shared keys");
    }

    [Fact]
    public void PublicApi_ExposesNoZeroRttResumptionTicketPskRenegotiationOrBouncyCastleTypes()
    {
        string[] forbiddenFragments =
        [
            "earlydata", "early_data", "0rtt", "zerortt", "resume", "resumption", "ticket", "psk", "renegotiat",
        ];
        Assembly assembly = typeof(PortableTls13).Assembly;
        Type[] exportedTypes = assembly.GetExportedTypes();
        Assert.NotEmpty(exportedTypes);
        foreach (Type type in exportedTypes)
        {
            Assert.DoesNotContain(forbiddenFragments, fragment => type.Name.Contains(fragment, StringComparison.OrdinalIgnoreCase));
            foreach (MemberInfo member in type.GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
            {
                Assert.DoesNotContain(forbiddenFragments, fragment => member.Name.Contains(fragment, StringComparison.OrdinalIgnoreCase));
                Type? memberType = member switch
                {
                    MethodInfo method => method.ReturnType,
                    PropertyInfo property => property.PropertyType,
                    _ => null,
                };
                if (memberType is not null)
                    AssertNotBouncyCastleType(memberType);
                if (member is MethodInfo publicMethod)
                {
                    foreach (ParameterInfo parameter in publicMethod.GetParameters())
                        AssertNotBouncyCastleType(parameter.ParameterType);
                }
            }
        }
    }

    [Fact]
    public async Task Options_InvalidArguments_AreRejectedWithoutDisposingTheTransport()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var clientTransport = new TrackingStream(pair.ClientStream);
        foreach (PortableTls13ClientOptions invalid in new[]
        {
            _pki.ClientOptions(targetHost: ""),
            _pki.ClientOptions(targetHost: "bad host"),
            _pki.ClientOptions(targetHost: "*.example.com"),
            _pki.ClientOptions(roots: Array.Empty<X509Certificate2>()),
            _pki.ClientOptions(roots: [null!]),
            _pki.ClientOptions(alpn: ""),
            _pki.ClientOptions(alpn: "bad\u00a0alpn"),
            _pki.ClientOptions(alpn: new string('a', 256)),
            _pki.ClientOptions(timeout: TimeSpan.Zero),
            _pki.ClientOptions(timeout: TimeSpan.FromSeconds(-1)),
            _pki.ClientOptions(timeout: TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1)),
            new PortableTls13ClientOptions { TargetHost = TestConstants.Host, TrustRoots = [_pki.Root], AlpnProtocol = TestConstants.Alpn, TimeProvider = null! },
        })
        {
            await Assert.ThrowsAnyAsync<ArgumentException>(
                () => PortableTls13.ConnectAsync(clientTransport, invalid, CancellationToken.None));
            Assert.False(clientTransport.IsDisposed, "Argument validation must not dispose the transport.");
        }

        var serverTransport = new TrackingStream(pair.ServerStream);
        foreach (PortableTls13ServerOptions invalid in new[]
        {
            new PortableTls13ServerOptions { ServerCertificate = null, AlpnProtocol = TestConstants.Alpn },
            _pki.ServerOptions(leaf: _pki.Root),
            _pki.ServerOptions(intermediates: [null!]),
            _pki.ServerOptions(alpn: ""),
            _pki.ServerOptions(alpn: "bad\u00a0alpn"),
            _pki.ServerOptions(timeout: TimeSpan.Zero),
            _pki.ServerOptions(timeout: TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1)),
        })
        {
            await Assert.ThrowsAnyAsync<ArgumentException>(
                () => PortableTls13.AcceptAsync(serverTransport, invalid, CancellationToken.None));
            Assert.False(serverTransport.IsDisposed, "Argument validation must not dispose the transport.");
        }
    }

    private static void AssertNotBouncyCastleType(Type type)
    {
        Type? namespaceType = type.HasElementType ? type.GetElementType() : type;
        Assert.False(
            namespaceType?.Namespace?.StartsWith("Org.BouncyCastle", StringComparison.Ordinal) == true,
            $"Public API leaks BouncyCastle type {type.FullName}.");
        if (type.IsGenericType)
        {
            foreach (Type argument in type.GetGenericArguments())
                AssertNotBouncyCastleType(argument);
        }
    }

    private static async Task<(Exception? Client, Exception? Server)> RunExpectingFailureAsync(
        Stream clientTransport,
        Stream serverTransport,
        PortableTls13ClientOptions clientOptions,
        PortableTls13ServerOptions serverOptions)
    {
        Task<Stream> clientTask = PortableTls13.ConnectAsync(clientTransport, clientOptions);
        Task<Stream> serverTask = PortableTls13.AcceptAsync(serverTransport, serverOptions);
        Exception? clientException = await TestHelpers.CaptureExceptionAsync(() => clientTask);
        Exception? serverException = await TestHelpers.CaptureExceptionAsync(() => serverTask);
        return (clientException, serverException);
    }

    private static Task RunRawClientAsync(Stream clientTransport, RawTls13Client rawClient)
        => Task.Run(() =>
        {
            try
            {
                var protocol = new TlsClientProtocol(clientTransport);
                protocol.Connect(rawClient);
            }
            catch (Exception)
            {
            }
        });

    private Task RunRawServerAsync(Stream serverTransport, string? offeredAlpn, string? forcedAlpn)
    {
        BcTlsCrypto crypto = new();
        Certificate chain = RawPeerHelpers.CreateChain(crypto, _pki.LeafRsa, _pki.Intermediates);
        var rawServer = new RawTls13Server(
            crypto,
            chain,
            RawPeerHelpers.GetRsaPrivateKey(_pki.LeafRsa),
            SignatureAndHashAlgorithm.rsa_pss_rsae_sha256,
            offeredAlpn,
            forcedAlpn);
        return Task.Run(() =>
        {
            try
            {
                var protocol = new TlsServerProtocol(serverTransport);
                protocol.Accept(rawServer);
            }
            catch (Exception)
            {
            }
        });
    }

    private async Task<byte[]> CaptureMutatedClientHelloAsync(bool earlyData, bool preSharedKey)
    {
        byte[] recorded;
        using (LoopbackPair capturePair = await LoopbackPair.CreateAsync())
        {
            var recording = new RecordingStream(capturePair.ClientStream);
            (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
                recording,
                capturePair.ServerStream,
                _pki.ClientOptions(),
                _pki.ServerOptions());
            await client.DisposeAsync();
            await server.DisposeAsync();
            recorded = recording.RecordedBytes;
        }
        ClientHelloInfo parsed = ClientHelloInspector.ParseFirstClientHello(recorded);
        Assert.True(parsed.Extensions.ContainsKey(16));
        if (earlyData)
            return ClientHelloInspector.AddEmptyExtensionToFirstClientHello(recorded, 42);

        // A well-formed OfferedPsks payload (one identity, one binder) so BouncyCastle's ClientHello
        // parser reaches the portable server's explicit pre_shared_key rejection.
        byte[] identity = "dummy-identity"u8.ToArray();
        byte[] payload = new byte[43 + identity.Length];
        int offset = 0;
        int identitiesLength = 6 + identity.Length;
        payload[offset++] = (byte)(identitiesLength >> 8);
        payload[offset++] = (byte)identitiesLength;
        payload[offset++] = (byte)(identity.Length >> 8);
        payload[offset++] = (byte)identity.Length;
        identity.CopyTo(payload, offset);
        offset += identity.Length;
        offset += 4; // obfuscated_ticket_age (zero)
        payload[offset++] = 0;
        payload[offset++] = 33; // binders vector length
        payload[offset++] = 32; // binder length
        offset += 32;
        Assert.Equal(payload.Length, offset);
        byte[] withPskModes = ClientHelloInspector.AddExtensionToFirstClientHello(recorded, 45, [0x01, 0x01]);
        return ClientHelloInspector.AddExtensionToFirstClientHello(withPskModes, 41, payload);
    }
}
