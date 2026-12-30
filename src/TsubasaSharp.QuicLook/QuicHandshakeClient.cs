using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook;

public sealed class QuicHandshakeException : Exception
{
    public IReadOnlyList<CaptureDatagram> Trace { get; }
    public QuicHandshakeException(string message, IReadOnlyList<CaptureDatagram> trace, Exception? innerException = null) : base(message, innerException)
    {
        Trace = trace;
    }
}

public sealed record QuicHandshakeResult(
    string Host,
    int Port,
    string ServerName,
    byte[] DestinationConnectionId,
    byte[] ServerConnectionId,
    ushort CipherSuiteId,
    string CipherSuiteName,
    ushort KeyShareGroup,
    TlsServerCertificateInfo ServerCertificate,
    int ServerInitialPackets,
    int ServerHandshakePackets,
    int ServerApplicationPackets,
    int ClientInitialPackets,
    int ClientHandshakePackets,
    bool ClientInitialAcknowledged,
    bool ClientFinishedSent,
    bool HandshakeDoneReceived,
    double HandshakeMilliseconds,
    IReadOnlyList<byte[]> FirstFlightDatagrams,
    IReadOnlyList<CaptureDatagram> FirstFlightCapture,
    IReadOnlyList<CaptureDatagram> Trace);

/// <summary>Drives a real QUIC v1 / TLS 1.3 handshake with the U2 look client and strict certificate validation.</summary>
public static class QuicHandshakeClient
{
    public static QuicHandshakeResult Connect(
        string host,
        int port,
        LookCertificateValidationOptions validationOptions,
        int timeoutMilliseconds = 15000)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        ArgumentNullException.ThrowIfNull(validationOptions);
        if (port <= 0 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (timeoutMilliseconds < 1000) throw new ArgumentOutOfRangeException(nameof(timeoutMilliseconds));
        var trace = new List<CaptureDatagram>();
        try
        {
            return new HandshakeSession(host, port, validationOptions, timeoutMilliseconds, trace).Run();
        }
        catch (QuicHandshakeException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new QuicHandshakeException(ex.Message, trace.ToArray(), ex);
        }
    }

    private sealed class HandshakeSession
    {
        private readonly string _host;
        private readonly int _port;
        private readonly LookCertificateValidationOptions _validationOptions;
        private readonly int _timeoutMilliseconds;
        private readonly List<CaptureDatagram> _trace;
        private readonly Stopwatch _handshakeWatch = new();
        private LookProfileMaterial? _material;
        private QuicInitialFirstFlight? _firstFlight;
        private Tls13Handshake? _tls;
        private QuicPacketProtectionKeys? _initialClientKeys;
        private QuicPacketProtectionKeys? _initialServerKeys;
        private Tls13CipherSuiteInfo? _initialSuite;
        private readonly CryptoReassembler _initialCrypto = new();
        private readonly CryptoReassembler _handshakeCrypto = new();
        private byte[]? _serverConnectionId;
        private long _largestInitialServerPacketNumber = -1;
        private long _largestHandshakeServerPacketNumber = -1;
        private long _largestApplicationServerPacketNumber = -1;
        private int _serverInitialPackets;
        private int _serverHandshakePackets;
        private int _serverApplicationPackets;
        private int _clientInitialPackets;
        private int _clientHandshakePackets;
        private bool _clientInitialAcknowledged;
        private bool _clientFinishedSent;
        private bool _handshakeDone;

        public HandshakeSession(string host, int port, LookCertificateValidationOptions validationOptions, int timeoutMilliseconds, List<CaptureDatagram> trace)
        {
            _host = host;
            _port = port;
            _validationOptions = validationOptions;
            _timeoutMilliseconds = timeoutMilliseconds;
            _trace = trace;
        }

        public QuicHandshakeResult Run()
        {
            _material = new LookProfile(_validationOptions.ExpectedServerName).Generate();
            byte[] clientHello = ClientHelloBuilder.Build(_material);
            _firstFlight = QuicInitialPacketizer.CreateFirstFlight(_material, clientHello);
            byte[] originalDestinationConnectionId = _firstFlight.DestinationConnectionId;
            _tls = new Tls13Handshake(_material, _validationOptions);
            _initialSuite = Tls13CipherSuites.Resolve(Tls13CipherSuites.Aes128GcmSha256);
            _initialClientKeys = Tls13KeySchedule.DeriveServerInitialKeys(originalDestinationConnectionId, Tls13KeySchedule.ShuttleDirection.Client);
            _initialServerKeys = Tls13KeySchedule.DeriveServerInitialKeys(originalDestinationConnectionId, Tls13KeySchedule.ShuttleDirection.Server);
            CaptureDatagram[] firstFlightCapture = _firstFlight.Datagrams
                .Select((datagram, index) => CaptureDatagram.FromBytes(index, "c2s", datagram))
                .ToArray();
            IPAddress address = ResolveAddress(_host);
            using var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(new IPEndPoint(address, _port));
            _handshakeWatch.Start();
            foreach (byte[] datagram in _firstFlight.Datagrams)
            {
                Send(socket, datagram);
                _clientInitialPackets++;
            }
            byte[] receiveBuffer = new byte[65535];
            while (!_handshakeDone)
            {
                double elapsed = _handshakeWatch.Elapsed.TotalMilliseconds;
                if (elapsed >= _timeoutMilliseconds)
                    throw new TimeoutException(FormatTimeout(elapsed));
                int remaining = Math.Max(1, (int)Math.Ceiling(_timeoutMilliseconds - elapsed));
                socket.ReceiveTimeout = remaining;
                int received;
                try
                {
                    received = socket.Receive(receiveBuffer);
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
                {
                    throw new TimeoutException(FormatTimeout(_handshakeWatch.Elapsed.TotalMilliseconds));
                }
                byte[] datagram = receiveBuffer.AsSpan(0, received).ToArray();
                _trace.Add(CaptureDatagram.FromBytes(_handshakeWatch.Elapsed.TotalMilliseconds, "s2c", datagram));
                ProcessDatagram(datagram);
                if (_tls!.ServerHelloReceived && !_clientInitialAcknowledged && _serverConnectionId is not null)
                {
                    SendInitialAcknowledgment(socket);
                    _clientInitialAcknowledged = true;
                }
                if (_tls.ServerHandshakeComplete && !_clientFinishedSent)
                {
                    SendClientFinished(socket);
                    _clientFinishedSent = true;
                }
                if (_trace.Count > 1024) throw new QuicProtocolException("QUIC handshake trace exceeded 1024 datagrams.");
            }
            _handshakeWatch.Stop();
            if (!_tls.ServerHandshakeComplete || !_clientFinishedSent || !_handshakeDone || _tls.CipherSuiteId is null || _tls.KeyShareGroup is null || _tls.ServerCertificateInfo is null || _serverConnectionId is null)
                throw new QuicHandshakeException("QUIC handshake finished without complete state.", _trace.ToArray());
            return new QuicHandshakeResult(
                _host,
                _port,
                _validationOptions.ExpectedServerName,
                _firstFlight.DestinationConnectionId,
                _serverConnectionId,
                _tls.CipherSuiteId.Value,
                _tls.CipherSuiteName ?? _tls.CipherSuiteId.Value.ToString("x4"),
                _tls.KeyShareGroup.Value,
                _tls.ServerCertificateInfo,
                _serverInitialPackets,
                _serverHandshakePackets,
                _serverApplicationPackets,
                _clientInitialPackets,
                _clientHandshakePackets,
                _clientInitialAcknowledged,
                _clientFinishedSent,
                _handshakeDone,
                Math.Round(_handshakeWatch.Elapsed.TotalMilliseconds, 3),
                _firstFlight.Datagrams.ToArray(),
                firstFlightCapture,
                _trace.ToArray());
        }

        private void ProcessDatagram(byte[] datagram)
        {
            int offset = 0;
            while (offset < datagram.Length)
            {
                byte first = datagram[offset];
                if ((first & 0x80) != 0)
                {
                    int typeBits = (first >> 4) & 0x03;
                    if (typeBits == 3) throw new QuicProtocolException("Server sent Retry; Retry is not supported by the look handshake client.");
                    if (typeBits == 0)
                    {
                        QuicDecryptedLongHeaderPacket packet = QuicPacketProtection.UnprotectLongHeader(
                            datagram.AsSpan(offset), _initialServerKeys!, _initialSuite!, _largestInitialServerPacketNumber);
                        offset += packet.BytesConsumed;
                        if (packet.DestinationConnectionId.Length != 0)
                            throw new QuicProtocolException("Server Initial destination connection ID does not match the client's empty source connection ID.");
                        if (_serverConnectionId is null) _serverConnectionId = packet.SourceConnectionId.ToArray();
                        else if (!packet.SourceConnectionId.AsSpan().SequenceEqual(_serverConnectionId))
                            throw new QuicProtocolException("Server changed its source connection ID during the Initial flight.");
                        _largestInitialServerPacketNumber = Math.Max(_largestInitialServerPacketNumber, (long)packet.PacketNumber);
                        _serverInitialPackets++;
                        ProcessFrames(packet.Plaintext, QuicLongHeaderPacketType.Initial);
                    }
                    else if (typeBits == 2)
                    {
                        if (_tls!.ServerHandshakeKeys is null || _tls.CipherSuiteId is null)
                            throw new QuicProtocolException("Server Handshake packet arrived before ServerHello established keys.");
                        Tls13CipherSuiteInfo suite = Tls13CipherSuites.Resolve(_tls.CipherSuiteId.Value);
                        QuicDecryptedLongHeaderPacket packet = QuicPacketProtection.UnprotectLongHeader(
                            datagram.AsSpan(offset), _tls.ServerHandshakeKeys, suite, _largestHandshakeServerPacketNumber);
                        offset += packet.BytesConsumed;
                        if (packet.DestinationConnectionId.Length != 0)
                            throw new QuicProtocolException("Server Handshake destination connection ID does not match the client's empty source connection ID.");
                        _largestHandshakeServerPacketNumber = Math.Max(_largestHandshakeServerPacketNumber, (long)packet.PacketNumber);
                        _serverHandshakePackets++;
                        ProcessFrames(packet.Plaintext, QuicLongHeaderPacketType.Handshake);
                    }
                    else
                    {
                        throw new QuicProtocolException("Server sent an unexpected 0-RTT packet.");
                    }
                }
                else
                {
                    if (_tls!.ServerApplicationKeys is null || _tls.CipherSuiteId is null)
                        throw new QuicProtocolException("Server 1-RTT packet arrived before application keys were available.");
                    Tls13CipherSuiteInfo suite = Tls13CipherSuites.Resolve(_tls.CipherSuiteId.Value);
                    QuicDecryptedShortHeaderPacket packet = QuicPacketProtection.UnprotectShortHeader(
                        datagram.AsSpan(offset), 0, _tls.ServerApplicationKeys, suite, _largestApplicationServerPacketNumber);
                    _largestApplicationServerPacketNumber = Math.Max(_largestApplicationServerPacketNumber, (long)packet.PacketNumber);
                    _serverApplicationPackets++;
                    ProcessFrames(packet.Plaintext, encryptionLevel: null);
                    offset = datagram.Length;
                }
            }
        }

        private void ProcessFrames(byte[] plaintext, QuicLongHeaderPacketType? encryptionLevel)
        {
            foreach (QuicFrame frame in QuicFrameParser.Parse(plaintext))
            {
                switch (frame)
                {
                    case QuicCryptoFrame crypto:
                        if (encryptionLevel == QuicLongHeaderPacketType.Initial)
                        {
                            byte[] fresh = _initialCrypto.Accept(crypto.Offset, crypto.Data);
                            if (fresh.Length > 0) _tls!.AppendInitialCrypto(fresh);
                        }
                        else if (encryptionLevel == QuicLongHeaderPacketType.Handshake)
                        {
                            byte[] fresh = _handshakeCrypto.Accept(crypto.Offset, crypto.Data);
                            if (fresh.Length > 0) _tls!.AppendHandshakeCrypto(fresh);
                        }
                        break;
                    case QuicHandshakeDoneFrame:
                        if (encryptionLevel is not null) throw new QuicProtocolException("HANDSHAKE_DONE frame received at a non-application encryption level.");
                        if (!_clientFinishedSent) throw new QuicProtocolException("Server sent HANDSHAKE_DONE before the client Finished was sent.");
                        _handshakeDone = true;
                        break;
                    case QuicConnectionCloseFrame close:
                        string reason = string.IsNullOrEmpty(close.Reason) ? "" : " reason=\"" + close.Reason + "\"";
                        string frameTypeText = close.FrameType is null ? "" : " frameType=" + close.FrameType.Value;
                        throw new QuicProtocolException("Server closed the QUIC connection (" + (close.IsApplication ? "application" : "transport") + " error 0x" + close.ErrorCode.ToString("x") + frameTypeText + reason + ").");
                }
            }
        }

        private void SendInitialAcknowledgment(Socket socket)
        {
            byte[] serverCid = _serverConnectionId!;
            byte[] ackFrame = QuicFrameParser.BuildAckFrame((ulong)Math.Max(0, _largestInitialServerPacketNumber));
            QuicPacketProtectionKeys clientInitialKeys = Tls13KeySchedule.DeriveServerInitialKeys(_firstFlight!.DestinationConnectionId, Tls13KeySchedule.ShuttleDirection.Client);
            Tls13CipherSuiteInfo suite = Tls13CipherSuites.Resolve(Tls13CipherSuites.Aes128GcmSha256);
            int plaintextLength = ackFrame.Length + 1100;
            for (int attempt = 0; attempt < 16; attempt++)
            {
                byte[] plaintext = new byte[plaintextLength];
                ackFrame.CopyTo(plaintext, 0);
                byte[] packet = QuicPacketProtection.ProtectLongHeader(
                    QuicLongHeaderPacketType.Initial, serverCid, [], [], packetNumber: 2, packetNumberLength: 1, plaintext, clientInitialKeys, suite);
                if (packet.Length == 1200)
                {
                    Send(socket, packet);
                    _clientInitialPackets++;
                    return;
                }
                plaintextLength += 1200 - packet.Length;
                if (plaintextLength < ackFrame.Length) plaintextLength = ackFrame.Length;
            }
            throw new QuicProtocolException("Could not size the padded Initial ACK packet to 1200 bytes.");
        }

        private void SendClientFinished(Socket socket)
        {
            byte[] clientFinished = _tls!.ClientFinishedMessage;
            byte[] frame = QuicFrameParser.BuildCryptoFrame(0, clientFinished);
            Tls13CipherSuiteInfo suite = Tls13CipherSuites.Resolve(_tls.CipherSuiteId!.Value);
            byte[] packet = QuicPacketProtection.ProtectLongHeader(
                QuicLongHeaderPacketType.Handshake, _serverConnectionId!, [], [], packetNumber: 0, packetNumberLength: 1, frame, _tls.ClientHandshakeKeys!, suite);
            Send(socket, packet);
            _clientHandshakePackets++;
        }

        private void Send(Socket socket, byte[] datagram)
        {
            int sent = socket.Send(datagram);
            if (sent != datagram.Length) throw new IOException("UDP socket sent only " + sent + " of " + datagram.Length + " bytes.");
            _trace.Add(CaptureDatagram.FromBytes(_handshakeWatch.Elapsed.TotalMilliseconds, "c2s", datagram));
        }

        private string FormatTimeout(double elapsed)
        {
            return "QUIC handshake timed out after " + Math.Round(elapsed) + " ms (serverHello=" + (_tls?.ServerHelloReceived ?? false) + ", serverFinished=" + (_tls?.ServerHandshakeComplete ?? false) + ", clientFinishedSent=" + _clientFinishedSent + ", handshakeDone=" + _handshakeDone + ", initialPackets=" + _serverInitialPackets + ", handshakePackets=" + _serverHandshakePackets + ", applicationPackets=" + _serverApplicationPackets + ").";
        }

        private static IPAddress ResolveAddress(string host)
        {
            if (IPAddress.TryParse(host, out IPAddress? parsed) && parsed is not null) return parsed;
            IPAddress[] addresses = Dns.GetHostAddresses(host);
            if (addresses.Length == 0) throw new SocketException((int)SocketError.HostNotFound);
            return addresses.FirstOrDefault(address => address.AddressFamily == AddressFamily.InterNetwork) ?? addresses[0];
        }
    }

    private sealed class CryptoReassembler
    {
        private readonly List<byte> _data = new();
        private readonly SortedDictionary<ulong, byte> _pending = new();

        public byte[] Accept(ulong offset, byte[] chunk)
        {
            for (int i = 0; i < chunk.Length; i++)
            {
                ulong position = checked(offset + (ulong)i);
                if (position > (ulong)int.MaxValue) throw new QuicProtocolException("CRYPTO stream offset exceeds the supported range.");
                byte value = chunk[i];
                if (position < (ulong)_data.Count)
                {
                    if (_data[(int)position] != value)
                        throw new QuicProtocolException("Conflicting retransmitted CRYPTO data at offset " + position + ".");
                    continue;
                }
                if (_pending.TryGetValue(position, out byte existing))
                {
                    if (existing != value)
                        throw new QuicProtocolException("Conflicting pending CRYPTO data at offset " + position + ".");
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