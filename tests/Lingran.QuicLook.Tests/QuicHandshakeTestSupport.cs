using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Lingran.QuicLook;
using Lingran.QuicLook.Probe;

namespace Lingran.QuicLook.Tests;

internal sealed record SyntheticServerOptions(
    ushort CipherSuiteId = Tls13CipherSuites.Aes128GcmSha256,
    ushort KeyShareGroup = U2LookSpec.GroupX25519,
    bool CorruptFinished = false,
    bool CorruptCertificateVerify = false,
    bool ExpiredCertificate = false,
    bool ExpectClientReject = false,
    int InitialMaxStreamsBidi = 0,
    int InitialMaxStreamsUni = 0,
    ulong InitialMaxData = 0,
    ulong InitialMaxStreamDataBidiRemote = 0,
    ulong InitialMaxStreamDataUni = 0,
    ulong MaxUdpPayloadSize = 0,
    bool SendForgedInitialBeforeFinished = false,
    bool SendForgedHandshakeBeforeFinished = false,
    SyntheticHttp3Mode Http3Mode = SyntheticHttp3Mode.None,
    ulong MaxIdleTimeoutMs = 0,
    bool DropServerInitialResponseOnce = false);

public enum SyntheticHttp3Mode
{
    None,
    Normal,
    DuplicateControlStream,
    CloseControlStream,
    DuplicateQpackEncoderStream,
    CloseQpackEncoderStream,
    OversizedResponseHeaders,
    ServerBidiStream,
    ServerPushStream,
    WrappedStaticResponseHeaders,
    KeepAliveResume,
    Manual,
}

internal sealed record SyntheticServerOutcome(
    int ClientHelloLength,
    bool ClientInitialAckReceived,
    bool ClientFinishedValid,
    bool HandshakeDoneSent,
    ushort CipherSuiteId,
    ushort KeyShareGroup,
    string? Error = null);

/// <summary>Minimal loopback QUIC/TLS server used only by unit tests to exercise the real client state machine and failures.</summary>
internal sealed class SyntheticQuicServer : IDisposable
{
    private readonly SyntheticServerOptions _options;
    private readonly Socket _socket;
    private readonly X509Certificate2 _caCertificate;
    private readonly X509Certificate2 _leafCertificate;
    private readonly ECDsa _leafKey;
    private readonly Task<SyntheticServerOutcome> _completion;
    private readonly byte[] _serverCid = Convert.FromHexString("a1a2a3a4a5a6a7a8");
    private readonly object _sendGate = new();
    private readonly object _http3StateGate = new();
    private readonly HashSet<ulong> _manualRequestStreams = new();
    private ulong _serverControlOffset;
    private QuicPacketProtectionKeys? _storedInitialKeys;
    private QuicPacketProtectionKeys? _storedHandshakeKeys;
    private QuicPacketProtectionKeys? _storedApplicationKeys;
    private QuicPacketProtectionKeys? _storedClientApplicationKeys;
    private Tls13CipherSuiteInfo? _storedSuite;
    private EndPoint? _clientRemote;
    private int _nextServerInitialPn = 1;
    private int _nextServerHandshakePn = 1;
    private int _nextServerOneRttPn = 1;
    private int _clientPingFramesObserved;
    private int _requestStreamsHandled;
    private bool _resumeChunkReady;
    private ulong _resumeStreamId;
    private ulong _resumeStreamOffset;
    private const int ReceivePollMilliseconds = 50;
    private volatile bool _disposing;
    private bool _serverInitialResponseDropped;

    public int Port { get; }
    public X509Certificate2Collection TrustRoots { get; }
    public Task<SyntheticServerOutcome> Completion => _completion;
    internal QuicPacketProtectionKeys? StoredClientApplicationKeysForTests => _storedClientApplicationKeys;
    internal Tls13CipherSuiteInfo? StoredSuiteForTests => _storedSuite;
    internal int ClientPingFramesObserved => Volatile.Read(ref _clientPingFramesObserved);
    internal int RequestStreamsHandled => Volatile.Read(ref _requestStreamsHandled);

    internal void SendKeepAliveResumeChunk()
    {
        ulong streamId;
        ulong offset;
        lock (_sendGate)
        {
            if (!_resumeChunkReady) throw new InvalidOperationException("The synthetic server has not sent the first resume response chunk yet.");
            _resumeChunkReady = false;
            streamId = _resumeStreamId;
            offset = _resumeStreamOffset;
        }
        byte[] data = Http3Protocol.BuildFrame(Http3Protocol.DataFrameType, Encoding.ASCII.GetBytes("second"));
        SendServerStreamData(streamId, offset, true, data);
    }

    public SyntheticQuicServer(SyntheticServerOptions options)
    {
        _options = options;
        (_caCertificate, _leafCertificate, _leafKey) = CreateCertificateChain(options.ExpiredCertificate);
        TrustRoots = new X509Certificate2Collection(_caCertificate);
        _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)_socket.LocalEndPoint!).Port;
        // Socket receive timeouts must never act as a handshake deadline: when a busy CI runner
        // delays the client, an idle synthetic server would exit silently and the client would
        // hang until its own handshake timeout. Poll(SelectRead) only bounds how quickly Dispose
        // can stop the loop; the datagram itself is read with an untimed ReceiveFrom after Poll
        // reports it ready. LongRunning keeps the blocking receive loop off the thread pool that
        // also schedules the in-process client.
        _socket.ReceiveTimeout = 0;
        _completion = Task.Factory.StartNew(Run, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    public LookCertificateValidationOptions CreateClientOptions(string expectedServerName = "localhost") =>
        new() { TrustRoots = TrustRoots, ExpectedServerName = expectedServerName };

    internal static X509Certificate2Collection CreateUnrelatedRoot()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Unrelated Test Root", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-5), DateTimeOffset.UtcNow.AddDays(30));
        return new X509Certificate2Collection(certificate);
    }

    public void Dispose()
    {
        _disposing = true;
        _socket.Dispose();
        try { _completion.Wait(TimeSpan.FromSeconds(2)); }
        catch (AggregateException) { }
        _leafKey.Dispose();
        _leafCertificate.Dispose();
        _caCertificate.Dispose();
    }

    private bool TryReceive(byte[] receiveBuffer, ref EndPoint remote, out int received)
    {
        while (!_disposing)
        {
            try
            {
                // Wait for readiness with a disposable poll interval, then take the datagram with
                // an untimed receive. Polling with a socket receive timeout was observed to lose
                // an arriving client Finished datagram under heavy CI scheduling load.
                if (!_socket.Poll(ReceivePollMilliseconds * 1000, SelectMode.SelectRead)) continue;
                received = _socket.ReceiveFrom(receiveBuffer, ref remote);
                return true;
            }
            catch (SocketException) when (_disposing)
            {
                break;
            }
            catch (ObjectDisposedException) when (_disposing)
            {
                break;
            }
        }
        received = 0;
        return false;
    }

    private void SendServerInitialResponse(byte[] serverInitialPacket, EndPoint remote)
    {
        if (_options.DropServerInitialResponseOnce && !_serverInitialResponseDropped)
        {
            _serverInitialResponseDropped = true;
            return;
        }
        _socket.SendTo(serverInitialPacket, remote);
    }

    public void SendServerInitialPacket(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        lock (_sendGate)
        {
            if (_storedInitialKeys is null || _storedSuite is null || _clientRemote is null)
                throw new InvalidOperationException("Synthetic server Initial keys are not ready.");
            ulong packetNumber = (ulong)_nextServerInitialPn++;
            int pnLength = packetNumber <= 0xff ? 1 : packetNumber <= 0xffff ? 2 : 3;
            byte[] packet = QuicPacketProtection.ProtectLongHeader(
                QuicLongHeaderPacketType.Initial, [], _serverCid, [], packetNumber, pnLength,
                PadPlaintext(plaintext), _storedInitialKeys, _storedSuite);
            _socket.SendTo(packet, _clientRemote);
        }
    }

    public void SendServerHandshakePacket(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        lock (_sendGate)
        {
            if (_storedHandshakeKeys is null || _storedSuite is null || _clientRemote is null)
                throw new InvalidOperationException("Synthetic server Handshake keys are not ready.");
            ulong packetNumber = (ulong)_nextServerHandshakePn++;
            int pnLength = packetNumber <= 0xff ? 1 : packetNumber <= 0xffff ? 2 : 3;
            byte[] packet = QuicPacketProtection.ProtectLongHeader(
                QuicLongHeaderPacketType.Handshake, [], _serverCid, [], packetNumber, pnLength,
                PadPlaintext(plaintext), _storedHandshakeKeys, _storedSuite);
            _socket.SendTo(packet, _clientRemote);
        }
    }

    public void SendServerOneRttPacket(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        lock (_sendGate)
        {
            if (_storedApplicationKeys is null || _storedSuite is null || _clientRemote is null)
                throw new InvalidOperationException("Synthetic server 1-RTT keys are not ready.");
            ulong packetNumber = (ulong)_nextServerOneRttPn++;
            int pnLength = packetNumber <= 0xff ? 1 : packetNumber <= 0xffff ? 2 : 3;
            byte[] packet = QuicPacketProtection.ProtectShortHeader(
                [], packetNumber, pnLength, false, PadPlaintext(plaintext), _storedApplicationKeys, _storedSuite);
            _socket.SendTo(packet, _clientRemote);
        }
    }

    public void SendRawToClient(byte[] datagram)
    {
        ArgumentNullException.ThrowIfNull(datagram);
        lock (_sendGate)
        {
            if (_clientRemote is null) throw new InvalidOperationException("Synthetic server does not have a client endpoint yet.");
            _socket.SendTo(datagram, _clientRemote);
        }
    }

    public void SendServerStreamData(ulong streamId, ulong offset, bool fin, byte[] data)
    {
        const int chunkSize = 900;
        if (data.Length == 0)
        {
            SendServerOneRttPacket(QuicFrameParser.BuildStreamFrame(streamId, offset, fin, []));
            return;
        }
        for (int position = 0; position < data.Length; position += chunkSize)
        {
            int take = Math.Min(chunkSize, data.Length - position);
            bool last = position + take == data.Length;
            SendServerOneRttPacket(QuicFrameParser.BuildStreamFrame(streamId, offset + (ulong)position, fin && last, data.AsSpan(position, take).ToArray()));
        }
    }

    internal bool HasManualRequestStream(ulong streamId)
    {
        lock (_http3StateGate) return _manualRequestStreams.Contains(streamId);
    }

    internal void SendHttp3GoAway(ulong streamId)
    {
        if ((streamId & 3UL) != 0)
            throw new ArgumentException("GOAWAY stream ID must be a client-initiated bidirectional stream ID.", nameof(streamId));
        byte[] frame = Http3Protocol.BuildFrame(Http3Protocol.GoAwayFrameType, QuicVarInt.Encode(streamId));
        ulong offset;
        lock (_http3StateGate)
        {
            if (_serverControlOffset == 0)
                throw new InvalidOperationException("The synthetic server has not sent HTTP/3 SETTINGS yet.");
            offset = _serverControlOffset;
            _serverControlOffset += (ulong)frame.Length;
        }
        SendServerStreamData(3, offset, false, frame);
    }

    internal void SendHttp3Response(ulong streamId, string body)
    {
        byte[] headers = Http3Protocol.BuildFrame(Http3Protocol.HeadersFrameType,
            QpackCodec.EncodeFieldSection([new KeyValuePair<string, string>(":status", "200"), new KeyValuePair<string, string>("content-type", "text/plain")]));
        byte[] data = Http3Protocol.BuildFrame(Http3Protocol.DataFrameType, Encoding.ASCII.GetBytes(body));
        SendServerStreamData(streamId, 0, true, Concat(headers, data));
    }

    /// <summary>Sends a spoofed long header coalesced with a valid, protected 1-RTT packet carrying the supplied frames.</summary>
    internal void SendCoalescedSpoofedLongHeaderAndOneRttFrames(byte[] spoofedLongHeader, byte[] plaintextFrames)
    {
        ArgumentNullException.ThrowIfNull(spoofedLongHeader);
        ArgumentNullException.ThrowIfNull(plaintextFrames);
        lock (_sendGate)
        {
            if (_storedApplicationKeys is null || _storedSuite is null || _clientRemote is null)
                throw new InvalidOperationException("Synthetic server 1-RTT keys are not ready.");
            ulong packetNumber = (ulong)_nextServerOneRttPn++;
            int pnLength = packetNumber <= 0xff ? 1 : packetNumber <= 0xffff ? 2 : 3;
            byte[] packet = QuicPacketProtection.ProtectShortHeader(
                [], packetNumber, pnLength, false, PadPlaintext(plaintextFrames), _storedApplicationKeys, _storedSuite);
            _socket.SendTo(Concat(spoofedLongHeader, packet), _clientRemote);
        }
    }

    private static byte[] PadPlaintext(byte[] plaintext)
    {
        if (plaintext.Length >= 32) return plaintext.ToArray();
        byte[] padded = new byte[32];
        plaintext.CopyTo(padded, 0);
        return padded;
    }

    internal static byte[] BuildForbiddenFramesPlaintext(int length)
    {
        using var frames = new MemoryStream();
        frames.Write(QuicFrameParser.BuildStreamFrame(3, 0, false, Encoding.ASCII.GetBytes("FORGED-AT-INITIAL")));
        frames.Write(QuicFrameParser.BuildResetStreamFrame(3, 0, 5));
        frames.Write(QuicFrameParser.BuildStopSendingFrame(3, 0));
        frames.Write(QuicFrameParser.BuildMaxDataFrame(999_999_999));
        frames.Write(QuicFrameParser.BuildMaxStreamDataFrame(3, 999_999_999));
        frames.Write(QuicFrameParser.BuildMaxStreamsFrame(true, 999));
        frames.Write(QuicFrameParser.BuildMaxStreamsFrame(false, 999));
        frames.Write(QuicFrameParser.BuildDataBlockedFrame(999));
        frames.Write(QuicFrameParser.BuildStreamDataBlockedFrame(3, 999));
        frames.Write(QuicFrameParser.BuildStreamsBlockedFrame(true, 999));
        frames.WriteByte(0x1e);
        frames.Write(QuicFrameParser.BuildConnectionCloseFrame(true, 1, null, "forged"));
        frames.Write(new byte[] { 0x31, 0x02, 0xaa, 0xbb });
        byte[] forged = frames.ToArray();
        int total = Math.Max(length, forged.Length);
        byte[] result = new byte[total];
        forged.CopyTo(result, 0);
        return result;
    }

    private SyntheticServerOutcome Run()
    {
        byte[] receiveBuffer = new byte[65535];
        EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
        byte[]? originalDcid = null;
        QuicPacketProtectionKeys? clientInitialKeys = null;
        QuicPacketProtectionKeys? serverInitialKeys = null;
        Tls13CipherSuiteInfo initialSuite = Tls13CipherSuites.Resolve(Tls13CipherSuites.Aes128GcmSha256);
        var clientInitialCrypto = new SimpleCryptoReassembler();
        byte[]? clientHello = null;
        long largestClientInitialPn = -1;
        bool initialAckReceived = false;
        bool clientFinishedValid = false;
        bool handshakeDoneSent = false;
        Tls13CipherSuiteInfo? chosenSuite = null;
        string? error = null;
        try
        {
            while (clientHello is null)
            {
                if (!TryReceive(receiveBuffer, ref remote, out int received))
                    return new SyntheticServerOutcome(0, initialAckReceived, clientFinishedValid, handshakeDoneSent, chosenSuite?.Id ?? _options.CipherSuiteId, _options.KeyShareGroup);
                byte[] datagram = receiveBuffer.AsSpan(0, received).ToArray();
                if (originalDcid is null)
                {
                    if (datagram.Length < 8 || (datagram[0] & 0x80) == 0) throw new InvalidOperationException("Client did not send a QUIC long header.");
                    int dcidLength = datagram[5];
                    if (dcidLength < 8 || 6 + dcidLength > datagram.Length) throw new InvalidOperationException("Client Initial DCID is invalid.");
                    originalDcid = datagram.AsSpan(6, dcidLength).ToArray();
                    clientInitialKeys = Tls13KeySchedule.DeriveServerInitialKeys(originalDcid, Tls13KeySchedule.ShuttleDirection.Client);
                    serverInitialKeys = Tls13KeySchedule.DeriveServerInitialKeys(originalDcid, Tls13KeySchedule.ShuttleDirection.Server);
                }
                QuicDecryptedLongHeaderPacket packet = QuicPacketProtection.UnprotectLongHeader(datagram, clientInitialKeys!, initialSuite, largestClientInitialPn);
                largestClientInitialPn = Math.Max(largestClientInitialPn, (long)packet.PacketNumber);
                foreach (QuicFrame frame in QuicFrameParser.Parse(packet.Plaintext))
                {
                    if (frame is not QuicCryptoFrame crypto) continue;
                    byte[] fresh = clientInitialCrypto.Accept(crypto.Offset, crypto.Data);
                    if (fresh.Length == 0) continue;
                    byte[] all = clientInitialCrypto.Bytes;
                    if (all.Length >= 4)
                    {
                        int bodyLength = (all[1] << 16) | (all[2] << 8) | all[3];
                        if (all.Length >= 4 + bodyLength)
                        {
                            clientHello = all.AsSpan(0, 4 + bodyLength).ToArray();
                            break;
                        }
                    }
                }
            }
            if (originalDcid is null || clientInitialKeys is null || serverInitialKeys is null) throw new InvalidOperationException("Initial keys were not derived.");

            ushort suiteId = _options.CipherSuiteId;
            chosenSuite = Tls13CipherSuites.Resolve(suiteId);
            Dictionary<ushort, byte[]> keyShares = ParseClientHelloKeyShares(clientHello);
            if (!keyShares.TryGetValue(_options.KeyShareGroup, out byte[]? clientShare))
                throw new InvalidOperationException("ClientHello does not offer requested synthetic key_share group.");
            byte[] serverShare;
            byte[] sharedSecret;
            if (_options.KeyShareGroup == U2LookSpec.GroupX25519)
            {
                if (clientShare.Length != 32) throw new InvalidOperationException("Client X25519 share is not 32 bytes.");
                var serverX25519 = new X25519PrivateKeyParameters(new SecureRandom());
                serverShare = serverX25519.GeneratePublicKey().GetEncoded();
                var agreement = new X25519Agreement();
                agreement.Init(serverX25519);
                sharedSecret = new byte[32];
                agreement.CalculateAgreement(new X25519PublicKeyParameters(clientShare, 0), sharedSecret, 0);
            }
            else if (_options.KeyShareGroup == U2LookSpec.GroupX25519MlKem768)
            {
                if (clientShare.Length != 1216) throw new InvalidOperationException("Client hybrid share is not 1216 bytes.");
                byte[] mlKemPublic = clientShare.AsSpan(0, 1184).ToArray();
                byte[] x25519Public = clientShare.AsSpan(1184, 32).ToArray();
                var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
                encapsulator.Init(MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, mlKemPublic));
                byte[] ciphertext = new byte[encapsulator.EncapsulationLength];
                byte[] mlKemSecret = new byte[32];
                encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, mlKemSecret, 0, mlKemSecret.Length);
                var serverX25519 = new X25519PrivateKeyParameters(new SecureRandom());
                byte[] x25519ServerPublic = serverX25519.GeneratePublicKey().GetEncoded();
                var agreement = new X25519Agreement();
                agreement.Init(serverX25519);
                byte[] x25519Secret = new byte[32];
                agreement.CalculateAgreement(new X25519PublicKeyParameters(x25519Public, 0), x25519Secret, 0);
                serverShare = new byte[ciphertext.Length + x25519ServerPublic.Length];
                ciphertext.CopyTo(serverShare, 0);
                x25519ServerPublic.CopyTo(serverShare, ciphertext.Length);
                sharedSecret = new byte[64];
                mlKemSecret.CopyTo(sharedSecret, 0);
                x25519Secret.CopyTo(sharedSecret, 32);
            }
            else
            {
                throw new InvalidOperationException("Unsupported synthetic key share group.");
            }

            byte[] serverRandom = new byte[32];
            for (int i = 0; i < serverRandom.Length; i++) serverRandom[i] = (byte)(i + 1);
            byte[] serverHello = BuildServerHello(suiteId, _options.KeyShareGroup, serverShare, serverRandom);
            byte[] transcript = Concat(clientHello, serverHello);
            HashAlgorithmName hash = chosenSuite.HashAlgorithm;
            byte[] transcriptHash = Tls13KeySchedule.HashData(hash, transcript);
            byte[] emptyHash = Tls13KeySchedule.HashData(hash, []);
            byte[] earlySecret = Tls13KeySchedule.ComputeEarlySecret(hash);
            byte[] derivedSecret = Tls13KeySchedule.DeriveSecret(hash, earlySecret, "derived", emptyHash);
            byte[] handshakeSecret = Tls13KeySchedule.HkdfExtract(hash, derivedSecret, sharedSecret);
            byte[] clientHandshakeSecret = Tls13KeySchedule.DeriveSecret(hash, handshakeSecret, "c hs traffic", transcriptHash);
            byte[] serverHandshakeSecret = Tls13KeySchedule.DeriveSecret(hash, handshakeSecret, "s hs traffic", transcriptHash);
            QuicPacketProtectionKeys clientHandshakeKeys = Tls13KeySchedule.DeriveQuicKeys(chosenSuite, clientHandshakeSecret);
            QuicPacketProtectionKeys serverHandshakeKeys = Tls13KeySchedule.DeriveQuicKeys(chosenSuite, serverHandshakeSecret);

            byte[] encryptedExtensions = BuildEncryptedExtensions(originalDcid);
            byte[] certificate = BuildCertificateMessage();
            transcript = Concat(transcript, encryptedExtensions, certificate);
            byte[] certificateVerify = BuildCertificateVerify(transcript, chosenSuite);
            transcript = Concat(transcript, certificateVerify);
            byte[] transcriptBeforeFinished = Tls13KeySchedule.HashData(hash, transcript);
            byte[] serverVerifyData = LookCertificateValidator.ComputeFinished(serverHandshakeSecret, chosenSuite, transcriptBeforeFinished);
            if (_options.CorruptFinished) serverVerifyData[^1] ^= 0x01;
            byte[] serverFinished = BuildHandshakeMessage(20, serverVerifyData);
            transcript = Concat(transcript, serverFinished);
            byte[] transcriptThroughServerFinished = Tls13KeySchedule.HashData(hash, transcript);
            byte[] masterSecret = Tls13KeySchedule.HkdfExtract(hash, Tls13KeySchedule.DeriveSecret(hash, handshakeSecret, "derived", emptyHash), new byte[chosenSuite.HashLength]);
            byte[] serverApplicationSecret = Tls13KeySchedule.DeriveSecret(hash, masterSecret, "s ap traffic", transcriptThroughServerFinished);
            byte[] clientApplicationSecret = Tls13KeySchedule.DeriveSecret(hash, masterSecret, "c ap traffic", transcriptThroughServerFinished);
            QuicPacketProtectionKeys serverApplicationKeys = Tls13KeySchedule.DeriveQuicKeys(chosenSuite, serverApplicationSecret);
            QuicPacketProtectionKeys clientApplicationKeys = Tls13KeySchedule.DeriveQuicKeys(chosenSuite, clientApplicationSecret);
            lock (_sendGate)
            {
                _storedInitialKeys = serverInitialKeys;
                _storedHandshakeKeys = serverHandshakeKeys;
                _storedApplicationKeys = serverApplicationKeys;
                _storedClientApplicationKeys = clientApplicationKeys;
                _storedSuite = chosenSuite;
                _clientRemote = new IPEndPoint(((IPEndPoint)remote).Address, ((IPEndPoint)remote).Port);
            }

            byte[] serverHelloPlaintext = new byte[1200];
            byte[] serverHelloFrame = QuicFrameParser.BuildCryptoFrame(0, serverHello);
            serverHelloFrame.CopyTo(serverHelloPlaintext, 0);
            byte[] serverInitialPacket = QuicPacketProtection.ProtectLongHeader(
                QuicLongHeaderPacketType.Initial, [], _serverCid, [], 0, 1, serverHelloPlaintext, serverInitialKeys, initialSuite);
            SendServerInitialResponse(serverInitialPacket, remote);

            byte[] handshakeFlight = Concat(encryptedExtensions, certificate, certificateVerify, serverFinished);
            byte[] handshakeFrame = QuicFrameParser.BuildCryptoFrame(0, handshakeFlight);
            byte[] serverHandshakePacket = QuicPacketProtection.ProtectLongHeader(
                QuicLongHeaderPacketType.Handshake, [], _serverCid, [], 0, 1, handshakeFrame, serverHandshakeKeys, chosenSuite);
            if (_options.ExpectClientReject)
            {
                // Send both flights immediately; do not wait for a client ACK or Finished.
                // The client is expected to reject the handshake, so there is nothing to wait for,
                // and the outcome must not depend on its ACK arriving before a short server timeout.
                _socket.SendTo(serverHandshakePacket, remote);
                return new SyntheticServerOutcome(clientHello.Length, false, false, false, suiteId, _options.KeyShareGroup);
            }

            // Wait for the client's padded Initial ACK, then send the Handshake flight.
            // A repeated ClientHello means the client has not seen our ServerHello (UDP loss or a
            // late start), so retransmit the server Initial instead of giving up silently.
            while (!initialAckReceived)
            {
                if (!TryReceive(receiveBuffer, ref remote, out int received))
                    return new SyntheticServerOutcome(clientHello.Length, initialAckReceived, clientFinishedValid, handshakeDoneSent, suiteId, _options.KeyShareGroup);
                byte[] datagram = receiveBuffer.AsSpan(0, received).ToArray();
                if ((datagram[0] & 0x80) == 0) continue;
                int type = (datagram[0] >> 4) & 0x03;
                if (type != 0) continue;
                QuicDecryptedLongHeaderPacket ackPacket = QuicPacketProtection.UnprotectLongHeader(datagram, clientInitialKeys, initialSuite, largestClientInitialPn);
                largestClientInitialPn = Math.Max(largestClientInitialPn, (long)ackPacket.PacketNumber);
                bool acknowledgesInitial = false;
                foreach (QuicFrame frame in QuicFrameParser.Parse(ackPacket.Plaintext))
                {
                    if (frame is QuicAckFrame)
                    {
                        initialAckReceived = true;
                        acknowledgesInitial = true;
                    }
                }
                if (!acknowledgesInitial) _socket.SendTo(serverInitialPacket, remote);
            }

            if (_options.SendForgedInitialBeforeFinished)
                SendServerInitialPacket(BuildForbiddenFramesPlaintext(1200));

            _socket.SendTo(serverHandshakePacket, remote);

            if (_options.SendForgedHandshakeBeforeFinished)
                SendServerHandshakePacket(BuildForbiddenFramesPlaintext(160));

            while (!clientFinishedValid && !handshakeDoneSent)
            {
                if (!TryReceive(receiveBuffer, ref remote, out int received))
                    return new SyntheticServerOutcome(clientHello.Length, initialAckReceived, clientFinishedValid, handshakeDoneSent, suiteId, _options.KeyShareGroup);
                byte[] datagram = receiveBuffer.AsSpan(0, received).ToArray();
                if ((datagram[0] & 0x80) == 0) continue;
                int type = (datagram[0] >> 4) & 0x03;
                if (type == 0)
                {
                    // The client still has not received our ServerHello; resend the Initial flight.
                    _socket.SendTo(serverInitialPacket, remote);
                    continue;
                }
                if (type != 2) continue;
                QuicDecryptedLongHeaderPacket finishedPacket = QuicPacketProtection.UnprotectLongHeader(datagram, clientHandshakeKeys, chosenSuite, -1);
                if (finishedPacket.PacketType != QuicLongHeaderPacketType.Handshake) continue;
                byte[]? clientFinishedMessage = null;
                foreach (QuicFrame frame in QuicFrameParser.Parse(finishedPacket.Plaintext))
                {
                    if (frame is QuicCryptoFrame crypto && crypto.Offset == 0) clientFinishedMessage = crypto.Data;
                }
                if (clientFinishedMessage is null)
                {
                    // A Handshake-level ACK or retransmission from a client that has not seen the
                    // server Handshake flight yet: retransmit the flight.
                    _socket.SendTo(serverHandshakePacket, remote);
                    continue;
                }
                if (clientFinishedMessage.Length < 4 + chosenSuite.HashLength) throw new InvalidOperationException("Client Finished message is missing.");
                if (clientFinishedMessage[0] != 20) throw new InvalidOperationException("Client Finished type is not 20.");
                ReadOnlySpan<byte> verifyData = clientFinishedMessage.AsSpan(4);
                if (verifyData.Length != chosenSuite.HashLength) throw new InvalidOperationException("Client Finished verify_data length is invalid.");
                clientFinishedValid = LookCertificateValidator.VerifyFinished(clientHandshakeSecret, chosenSuite, transcriptThroughServerFinished, verifyData);
                if (!clientFinishedValid) return new SyntheticServerOutcome(clientHello.Length, initialAckReceived, false, false, suiteId, _options.KeyShareGroup);
                byte[] handshakeDonePlaintext = new byte[24];
                handshakeDonePlaintext[0] = 0x1e;
                byte[] handshakeDonePacket = QuicPacketProtection.ProtectShortHeader([], 0, 1, false, handshakeDonePlaintext, serverApplicationKeys, chosenSuite);
                _socket.SendTo(handshakeDonePacket, remote);
                handshakeDoneSent = true;
            }
            if (_options.Http3Mode != SyntheticHttp3Mode.None && clientFinishedValid)
                RunHttp3Session(clientApplicationKeys, chosenSuite);
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException or QuicProtocolException)
        {
            // The client may reject or close deliberately corrupted flights; report that in the
            // outcome instead of failing Dispose through an unobserved task exception.
            if (!_disposing) error = exception.GetType().Name + ": " + exception.Message;
        }
        return new SyntheticServerOutcome(clientHello?.Length ?? 0, initialAckReceived, clientFinishedValid, handshakeDoneSent, chosenSuite?.Id ?? _options.CipherSuiteId, _options.KeyShareGroup, error);
    }

    private void RunHttp3Session(QuicPacketProtectionKeys clientApplicationKeys, Tls13CipherSuiteInfo suite)
    {
        byte[] receiveBuffer = new byte[65535];
        long largestClientPacketNumber = -1;
        bool settingsSent = false;
        bool injected = false;
        bool keepAliveMode = _options.Http3Mode == SyntheticHttp3Mode.KeepAliveResume;
        bool manualMode = _options.Http3Mode == SyntheticHttp3Mode.Manual;
        bool resumeResponseStarted = false;
        ulong controlOffset = 0;
        int[] serverInitialOffsets = new int[4];
        _socket.ReceiveTimeout = 100;
        long lastActivity = Environment.TickCount64;
        long started = lastActivity;
        try
        {
            while (true)
            {
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                try
                {
                    int received = _socket.ReceiveFrom(receiveBuffer, ref remote);
                    lastActivity = Environment.TickCount64;
                    byte[] datagram = receiveBuffer.AsSpan(0, received).ToArray();
                    if ((datagram[0] & 0x80) != 0) continue;
                    QuicDecryptedShortHeaderPacket packet;
                    try
                    {
                        packet = QuicPacketProtection.UnprotectShortHeader(datagram, _serverCid.Length, clientApplicationKeys, suite, largestClientPacketNumber);
                    }
                    catch (Exception exception) when (exception is QuicProtocolException or CryptographicException or InvalidDataException or ArgumentException)
                    {
                        continue;
                    }
                    largestClientPacketNumber = Math.Max(largestClientPacketNumber, (long)packet.PacketNumber);
                    bool requestStarted = false;
                    bool clientClosing = false;
                    foreach (QuicFrame frame in QuicFrameParser.Parse(packet.Plaintext))
                    {
                        if (frame is QuicConnectionCloseFrame) { clientClosing = true; continue; }
                        if (frame is QuicPingFrame && keepAliveMode)
                        {
                            Interlocked.Increment(ref _clientPingFramesObserved);
                            continue;
                        }
                        if (frame is not QuicStreamFrame streamFrame) continue;
                        if (streamFrame.StreamId == 2 && streamFrame.Data.Length > 0 && !settingsSent)
                        {
                            settingsSent = true;
                            byte[] settings = Concat(new[] { (byte)0x00 }, Http3Protocol.BuildSettingsFrame([]));
                            SendServerStreamData(3, 0, false, settings);
                            controlOffset = (ulong)settings.Length;
                            lock (_http3StateGate) _serverControlOffset = controlOffset;
                            byte[] qpackEncoder = QuicVarInt.Encode(Http3Protocol.QpackEncoderStreamType);
                            byte[] qpackDecoder = QuicVarInt.Encode(Http3Protocol.QpackDecoderStreamType);
                            SendServerStreamData(7, 0, false, qpackEncoder);
                            serverInitialOffsets[1] = qpackEncoder.Length;
                            SendServerStreamData(11, 0, false, qpackDecoder);
                            serverInitialOffsets[2] = qpackDecoder.Length;
                        }
                        if (keepAliveMode)
                        {
                            if ((streamFrame.StreamId & 3UL) == 0 && streamFrame.Data.Length > 0 && !resumeResponseStarted)
                            {
                                Interlocked.Increment(ref _requestStreamsHandled);
                                resumeResponseStarted = true;
                                byte[] headers = Http3Protocol.BuildFrame(Http3Protocol.HeadersFrameType,
                                    QpackCodec.EncodeFieldSection([new KeyValuePair<string, string>(":status", "200"), new KeyValuePair<string, string>("content-type", "text/plain")]));
                                byte[] firstData = Http3Protocol.BuildFrame(Http3Protocol.DataFrameType, Encoding.ASCII.GetBytes("first"));
                                byte[] firstChunk = Concat(headers, firstData);
                                SendServerStreamData(streamFrame.StreamId, 0, false, firstChunk);
                                lock (_sendGate)
                                {
                                    _resumeStreamId = streamFrame.StreamId;
                                    _resumeStreamOffset = (ulong)firstChunk.Length;
                                    _resumeChunkReady = true;
                                }
                            }
                        }
                        else if (manualMode && (streamFrame.StreamId & 3UL) == 0 && streamFrame.Data.Length > 0)
                        {
                            bool added;
                            lock (_http3StateGate) added = _manualRequestStreams.Add(streamFrame.StreamId);
                            if (added) Interlocked.Increment(ref _requestStreamsHandled);
                        }
                        else if (streamFrame.StreamId == 0 && streamFrame.Data.Length > 0) requestStarted = true;
                    }
                    if (clientClosing) return;
                    if (keepAliveMode)
                    {
                        if (largestClientPacketNumber >= 0)
                            SendServerOneRttPacket(QuicFrameParser.BuildAckFrame((ulong)largestClientPacketNumber));
                    }
                    if (manualMode && largestClientPacketNumber >= 0)
                        SendServerOneRttPacket(QuicFrameParser.BuildAckFrame((ulong)largestClientPacketNumber));
                    if (!keepAliveMode && requestStarted && settingsSent && !injected)
                    {
                        injected = true;
                        switch (_options.Http3Mode)
                        {
                            case SyntheticHttp3Mode.Normal:
                            {
                                byte[] headers = Http3Protocol.BuildFrame(Http3Protocol.HeadersFrameType,
                                    QpackCodec.EncodeFieldSection([new KeyValuePair<string, string>(":status", "200"), new KeyValuePair<string, string>("content-type", "text/plain")]));
                                byte[] body = Http3Protocol.BuildFrame(Http3Protocol.DataFrameType, Encoding.ASCII.GetBytes("ok"));
                                SendServerStreamData(0, 0, true, Concat(headers, body));
                                break;
                            }
                            case SyntheticHttp3Mode.DuplicateControlStream:
                            {
                                byte[] settings = Concat(new[] { (byte)0x00 }, Http3Protocol.BuildSettingsFrame([]));
                                SendServerStreamData(15, 0, false, settings);
                                break;
                            }
                            case SyntheticHttp3Mode.CloseControlStream:
                                SendServerStreamData(3, controlOffset, true, []);
                                break;
                            case SyntheticHttp3Mode.DuplicateQpackEncoderStream:
                                SendServerStreamData(15, 0, false, QuicVarInt.Encode(Http3Protocol.QpackEncoderStreamType));
                                break;
                            case SyntheticHttp3Mode.CloseQpackEncoderStream:
                                SendServerStreamData(7, (ulong)serverInitialOffsets[1], true, []);
                                break;
                            case SyntheticHttp3Mode.OversizedResponseHeaders:
                                SendServerStreamData(0, 0, true, Concat(new byte[] { 0x01 }, QuicVarInt.Encode(65537)));
                                break;
                            case SyntheticHttp3Mode.ServerBidiStream:
                                SendServerStreamData(1, 0, false, new byte[] { 0x01 });
                                break;
                            case SyntheticHttp3Mode.ServerPushStream:
                                // Server unidirectional stream type 0x01 without any MAX_PUSH_ID from the client.
                                SendServerStreamData(15, 0, false, new byte[] { 0x01 });
                                break;
                            case SyntheticHttp3Mode.WrappedStaticResponseHeaders:
                            {
                                // Static indexed field lines for :status 200 and every RFC 9204 Appendix A
                                // entry whose value spans multiple lines in the specification table.
                                byte[] fieldSection = BuildStaticIndexedFieldSection(25, 30, 41, 44, 45, 47, 52, 54, 57, 58, 85);
                                byte[] headers = Http3Protocol.BuildFrame(Http3Protocol.HeadersFrameType, fieldSection);
                                SendServerStreamData(0, 0, true, headers);
                                break;
                            }
                        }
                    }
                    if (!keepAliveMode && injected && Environment.TickCount64 - lastActivity > 250) return;
                }
                catch (SocketException exception) when (exception.SocketErrorCode == SocketError.TimedOut)
                {
                    if (keepAliveMode)
                    {
                        if (Environment.TickCount64 - started > 120000) return;
                    }
                    else if (manualMode)
                    {
                        if (Environment.TickCount64 - started > 30000) return;
                    }
                    else if (injected || Environment.TickCount64 - lastActivity > 1500) return;
                }
            }
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException or QuicProtocolException)
        {
        }
    }

    private static byte[] BuildStaticIndexedFieldSection(params int[] indexes)
    {
        var output = new List<byte> { 0x00, 0x00 };
        foreach (int index in indexes)
        {
            if (index < 63)
            {
                output.Add((byte)(0xC0 | index));
                continue;
            }
            output.Add(0xFF);
            int remainder = index - 63;
            while (remainder >= 128)
            {
                output.Add((byte)((remainder & 0x7f) | 0x80));
                remainder >>= 7;
            }
            output.Add((byte)remainder);
        }
        return output.ToArray();
    }

    private static (X509Certificate2 Ca, X509Certificate2 Leaf, ECDsa LeafKey) CreateCertificateChain(bool expired)
    {
        ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var caRequest = new CertificateRequest("CN=Lingran QuicLook Synthetic Test Root", caKey, HashAlgorithmName.SHA256);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            X509Certificate2 ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-60), DateTimeOffset.UtcNow.AddDays(60));
            var leafRequest = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256);
            leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("localhost");
            leafRequest.CertificateExtensions.Add(san.Build());
            DateTimeOffset notBefore = expired ? DateTimeOffset.UtcNow.AddDays(-30) : DateTimeOffset.UtcNow.AddDays(-1);
            DateTimeOffset notAfter = expired ? DateTimeOffset.UtcNow.AddDays(-1) : DateTimeOffset.UtcNow.AddDays(10);
            X509Certificate2 leaf = leafRequest.Create(ca, notBefore, notAfter, new byte[] { 1, 2, 3, 4 });
            return (ca, leaf, leafKey);
        }
        catch
        {
            caKey.Dispose();
            leafKey.Dispose();
            throw;
        }
        finally
        {
            caKey.Dispose();
        }
    }

    private byte[] BuildServerHello(ushort cipherSuite, ushort group, byte[] serverShare, byte[] random)
    {
        byte[] supportedVersions = Concat(U16(0x002b), Vec16(new byte[] { 0x03, 0x04 }));
        byte[] keyShare = Concat(U16(0x0033), Vec16(Concat(U16(group), Vec16(serverShare))));
        byte[] extensions = Concat(supportedVersions, keyShare);
        byte[] body = Concat(U16(0x0303), random, Vec8([]), U16(cipherSuite), new byte[] { 0 }, Vec16(extensions));
        return BuildHandshakeMessage(2, body);
    }

    private byte[] BuildEncryptedExtensions(byte[] originalDcid)
    {
        byte[] alpn = Concat(U16(0x0010), Vec16(new byte[] { 0x00, 0x03, 0x02, (byte)'h', (byte)'3' }));
        using var parameters = new MemoryStream();
        WriteTransportParameter(parameters, 0x00, originalDcid);
        WriteTransportParameter(parameters, 0x0f, _serverCid);
        if (_options.InitialMaxStreamsBidi > 0) WriteVarIntParameter(parameters, 0x08, (ulong)_options.InitialMaxStreamsBidi);
        if (_options.InitialMaxStreamsUni > 0) WriteVarIntParameter(parameters, 0x09, (ulong)_options.InitialMaxStreamsUni);
        if (_options.InitialMaxData > 0) WriteVarIntParameter(parameters, 0x04, _options.InitialMaxData);
        if (_options.InitialMaxStreamDataBidiRemote > 0) WriteVarIntParameter(parameters, 0x06, _options.InitialMaxStreamDataBidiRemote);
        if (_options.InitialMaxStreamDataUni > 0) WriteVarIntParameter(parameters, 0x07, _options.InitialMaxStreamDataUni);
        if (_options.MaxUdpPayloadSize > 0) WriteVarIntParameter(parameters, 0x03, _options.MaxUdpPayloadSize);
        if (_options.MaxIdleTimeoutMs > 0) WriteVarIntParameter(parameters, 0x01, _options.MaxIdleTimeoutMs);
        byte[] transportParameters = parameters.ToArray();
        byte[] quicTransportParameters = Concat(U16(0x0039), Vec16(transportParameters));
        byte[] extensions = Concat(alpn, quicTransportParameters);
        return BuildHandshakeMessage(8, Vec16(extensions));
    }

    private static void WriteVarIntParameter(Stream stream, ulong id, ulong value)
    {
        byte[] encoded = QuicVarInt.Encode(value);
        WriteTransportParameter(stream, id, encoded);
    }

    private static void WriteTransportParameter(Stream stream, ulong id, byte[] value)
    {
        byte[] idBytes = QuicVarInt.Encode(id);
        byte[] lengthBytes = QuicVarInt.Encode((ulong)value.Length);
        stream.Write(idBytes);
        stream.Write(lengthBytes);
        stream.Write(value);
    }

    private byte[] BuildCertificateMessage()
    {
        byte[] leafDer = _leafCertificate.Export(X509ContentType.Cert);
        byte[] caDer = _caCertificate.Export(X509ContentType.Cert);
        byte[] entry = Concat(Vec24(leafDer), Vec16([]), Vec24(caDer), Vec16([]));
        return BuildHandshakeMessage(11, Concat(Vec8([]), Vec24(entry)));
    }

    private byte[] BuildCertificateVerify(byte[] transcriptBeforeCertificateVerify, Tls13CipherSuiteInfo suite)
    {
        byte[] transcriptHash = Tls13KeySchedule.HashData(suite.HashAlgorithm, transcriptBeforeCertificateVerify);
        byte[] content = new byte[64 + "TLS 1.3, server CertificateVerify".Length + 1 + transcriptHash.Length];
        content.AsSpan(0, 64).Fill(0x20);
        Encoding.ASCII.GetBytes("TLS 1.3, server CertificateVerify").CopyTo(content, 64);
        transcriptHash.CopyTo(content, 64 + "TLS 1.3, server CertificateVerify".Length + 1);
        byte[] signature = _leafKey.SignData(content, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        using (ECDsa? publicKey = _leafCertificate.GetECDsaPublicKey())
        {
            if (publicKey is null || !publicKey.VerifyData(content, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                throw new InvalidOperationException("Synthetic server CertificateVerify self-check failed; transcript hash " + Convert.ToHexString(transcriptHash) + ", content length " + content.Length + ".");
        }
        if (_options.CorruptCertificateVerify) signature[^1] ^= 0x01;
        return BuildHandshakeMessage(15, Concat(U16(0x0403), Vec16(signature)));
    }

    private static byte[] BuildHandshakeMessage(byte type, byte[] body)
    {
        byte[] message = new byte[4 + body.Length];
        message[0] = type;
        message[1] = (byte)(body.Length >> 16);
        message[2] = (byte)(body.Length >> 8);
        message[3] = (byte)body.Length;
        body.CopyTo(message, 4);
        return message;
    }

    private static Dictionary<ushort, byte[]> ParseClientHelloKeyShares(byte[] clientHello)
    {
        int position = 4 + 2 + 32;
        int sessionIdLength = clientHello[position++];
        position += sessionIdLength;
        int cipherSuitesLength = BinaryPrimitives.ReadUInt16BigEndian(clientHello.AsSpan(position, 2));
        position += 2 + cipherSuitesLength;
        int compressionLength = clientHello[position++];
        position += compressionLength;
        int extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(clientHello.AsSpan(position, 2));
        position += 2;
        int end = position + extensionsLength;
        var shares = new Dictionary<ushort, byte[]>();
        while (position + 4 <= end)
        {
            ushort id = BinaryPrimitives.ReadUInt16BigEndian(clientHello.AsSpan(position, 2));
            int length = BinaryPrimitives.ReadUInt16BigEndian(clientHello.AsSpan(position + 2, 2));
            position += 4;
            if (id == 0x0033)
            {
                int shareEnd = position + length;
                int inner = position + 2;
                while (inner + 4 <= shareEnd)
                {
                    ushort group = BinaryPrimitives.ReadUInt16BigEndian(clientHello.AsSpan(inner, 2));
                    int keyLength = BinaryPrimitives.ReadUInt16BigEndian(clientHello.AsSpan(inner + 2, 2));
                    inner += 4;
                    shares[group] = clientHello.AsSpan(inner, keyLength).ToArray();
                    inner += keyLength;
                }
            }
            position += length;
        }
        return shares;
    }

    private static byte[] U16(ushort value)
    {
        byte[] data = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(data, value);
        return data;
    }

    private static byte[] Vec8(ReadOnlySpan<byte> data)
    {
        byte[] result = new byte[1 + data.Length];
        result[0] = checked((byte)data.Length);
        data.CopyTo(result.AsSpan(1));
        return result;
    }

    private static byte[] Vec16(ReadOnlySpan<byte> data)
    {
        byte[] result = new byte[2 + data.Length];
        BinaryPrimitives.WriteUInt16BigEndian(result, checked((ushort)data.Length));
        data.CopyTo(result.AsSpan(2));
        return result;
    }

    private static byte[] Vec24(ReadOnlySpan<byte> data)
    {
        byte[] result = new byte[3 + data.Length];
        result[0] = checked((byte)((data.Length >> 16) & 0xFF));
        result[1] = checked((byte)((data.Length >> 8) & 0xFF));
        result[2] = checked((byte)(data.Length & 0xFF));
        data.CopyTo(result.AsSpan(3));
        return result;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        using var stream = new MemoryStream();
        foreach (byte[] part in parts) stream.Write(part);
        return stream.ToArray();
    }

    private sealed class SimpleCryptoReassembler
    {
        private readonly List<byte> _data = new();
        private readonly SortedDictionary<ulong, byte> _pending = new();
        public byte[] Bytes => _data.ToArray();

        public byte[] Accept(ulong offset, byte[] chunk)
        {
            for (int i = 0; i < chunk.Length; i++)
            {
                ulong position = checked(offset + (ulong)i);
                if (position > int.MaxValue) throw new InvalidOperationException("CRYPTO offset too large.");
                byte value = chunk[i];
                if (position < (ulong)_data.Count)
                {
                    if (_data[(int)position] != value) throw new InvalidOperationException("Conflicting client CRYPTO data.");
                    continue;
                }
                if (_pending.TryGetValue(position, out byte existing))
                {
                    if (existing != value) throw new InvalidOperationException("Conflicting pending client CRYPTO data.");
                    continue;
                }
                _pending.Add(position, value);
            }
            int start = _data.Count;
            while (_pending.Remove((ulong)_data.Count, out byte next)) _data.Add(next);
            return start == _data.Count ? [] : _data.GetRange(start, _data.Count - start).ToArray();
        }
    }
}
