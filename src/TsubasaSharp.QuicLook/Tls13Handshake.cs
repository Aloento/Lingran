using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook;

public sealed class Tls13HandshakeException : Exception
{
    public Tls13HandshakeException(string message) : base(message) { }
    public Tls13HandshakeException(string message, Exception innerException) : base(message, innerException) { }
}

public sealed record TlsServerCertificateInfo(string Subject, string Issuer, string Thumbprint, string SignatureAlgorithm, DateTime NotBeforeUtc, DateTime NotAfterUtc);

/// <summary>Client-side TLS 1.3 handshake over QUIC CRYPTO streams with strict server authentication.</summary>
public sealed class Tls13Handshake
{
    private static readonly byte[] HelloRetryRequestRandom = Convert.FromHexString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c");
    private const int MlKem768CiphertextLength = 1088;
    private const int X25519KeyLength = 32;
    private readonly LookProfileMaterial _material;
    private readonly LookCertificateValidationOptions _options;
    private readonly byte[] _clientHello;
    private readonly MemoryStream _transcript = new();
    private readonly MemoryStream _initialCryptoBuffer = new();
    private readonly MemoryStream _handshakeCryptoBuffer = new();
    private Tls13CipherSuiteInfo? _suite;
    private ushort _keyShareGroup;
    private byte[]? _handshakeSecret;
    private byte[]? _masterSecret;
    private byte[]? _clientHandshakeSecret;
    private byte[]? _serverHandshakeSecret;
    private byte[]? _clientApplicationSecret;
    private byte[]? _serverApplicationSecret;
    private X509Certificate2? _serverLeafCertificate;
    private TlsServerCertificateInfo? _serverCertificateInfo;
    private byte[]? _clientFinishedMessage;
    private int _handshakeStage;
    private bool _serverHelloReceived;
    private bool _serverHandshakeComplete;
    private bool _handshakeKeyContextCleared;

    internal bool HandshakeKeyContextClearedForTests => _handshakeKeyContextCleared && _handshakeSecret is null
        && _clientHandshakeSecret is null && _serverHandshakeSecret is null && _masterSecret is null
        && _clientApplicationSecret is null && _serverApplicationSecret is null
        && _transcript.Length == 0 && _initialCryptoBuffer.Length == 0 && _handshakeCryptoBuffer.Length == 0
        && ClientHandshakeKeys is null && ServerHandshakeKeys is null && _clientFinishedMessage is null
        && _serverLeafCertificate is null;

    public Tls13Handshake(LookProfileMaterial material, LookCertificateValidationOptions options)
    {
        ArgumentNullException.ThrowIfNull(material);
        ArgumentNullException.ThrowIfNull(options);
        if (!string.Equals(material.ServerName, options.ExpectedServerName, StringComparison.Ordinal))
            throw new ArgumentException("Certificate validation server name must equal the ClientHello look-name.", nameof(options));
        if (options.TrustRoots.Count == 0) throw new ArgumentException("At least one trust root is required.", nameof(options));
        _material = material;
        _options = options;
        _clientHello = ClientHelloBuilder.Build(material);
    }

    public byte[] ClientHello => _clientHello.ToArray();
    public bool ServerHelloReceived => _serverHelloReceived;
    public bool ServerHandshakeComplete => _serverHandshakeComplete;
    public ushort? CipherSuiteId => _suite?.Id;
    public string? CipherSuiteName => _suite?.Name;
    public ushort? KeyShareGroup => _serverHelloReceived ? _keyShareGroup : null;
    public TlsServerCertificateInfo? ServerCertificateInfo => _serverCertificateInfo;
    public QuicTransportParameters? ServerTransportParameters { get; private set; }
    public QuicPacketProtectionKeys? ClientHandshakeKeys { get; private set; }
    public QuicPacketProtectionKeys? ServerHandshakeKeys { get; private set; }
    public QuicPacketProtectionKeys? ClientApplicationKeys { get; private set; }
    public QuicPacketProtectionKeys? ServerApplicationKeys { get; private set; }
    public byte[] ClientFinishedMessage => _clientFinishedMessage?.ToArray() ?? throw new InvalidOperationException("Server Finished has not been validated yet.");

    public void AppendInitialCrypto(ReadOnlySpan<byte> data)
    {
        if (_serverHelloReceived)
        {
            if (data.Length > 0) throw new Tls13HandshakeException("Unexpected Initial CRYPTO data after ServerHello.");
            return;
        }
        _initialCryptoBuffer.Write(data);
        byte[] buffer = _initialCryptoBuffer.ToArray();
        if (buffer.Length < 4) return;
        int bodyLength = (buffer[1] << 16) | (buffer[2] << 8) | buffer[3];
        int totalLength = checked(4 + bodyLength);
        if (buffer.Length < totalLength) return;
        if (buffer.Length > totalLength) throw new Tls13HandshakeException("Unexpected trailing bytes after ServerHello at Initial encryption level.");
        _initialCryptoBuffer.SetLength(0);
        ProcessServerHello(buffer);
    }

    public void AppendHandshakeCrypto(ReadOnlySpan<byte> data)
    {
        if (_serverHandshakeComplete)
        {
            if (data.Length > 0) throw new Tls13HandshakeException("Unexpected Handshake CRYPTO data after server Finished.");
            return;
        }
        _handshakeCryptoBuffer.Write(data);
        while (!_serverHandshakeComplete)
        {
            byte[] buffer = _handshakeCryptoBuffer.ToArray();
            if (buffer.Length < 4) break;
            int bodyLength = (buffer[1] << 16) | (buffer[2] << 8) | buffer[3];
            int totalLength = checked(4 + bodyLength);
            if (buffer.Length < totalLength) break;
            byte[] message = buffer.AsSpan(0, totalLength).ToArray();
            _handshakeCryptoBuffer.SetLength(0);
            _handshakeCryptoBuffer.Write(buffer, totalLength, buffer.Length - totalLength);
            ProcessServerHandshakeMessage(message[0], message);
            if (_serverHandshakeComplete && _handshakeCryptoBuffer.Length > 0)
                throw new Tls13HandshakeException("Unexpected Handshake CRYPTO data after server Finished.");
        }
    }

    private void ProcessServerHello(byte[] message)
    {
        if (_serverHelloReceived) throw new Tls13HandshakeException("Duplicate ServerHello.");
        if (message[0] != 2) throw new Tls13HandshakeException("Expected ServerHello, got handshake type " + message[0] + ".");
        var reader = new TlsReader(message.AsSpan(4));
        if (reader.ReadU16() != 0x0303) throw new Tls13HandshakeException("ServerHello legacy_version is not 0x0303.");
        byte[] random = reader.ReadBytes(32);
        if (random.AsSpan().SequenceEqual(HelloRetryRequestRandom)) throw new Tls13HandshakeException("HelloRetryRequest is not supported by the look client.");
        byte[] sessionIdEcho = reader.ReadVector8();
        if (sessionIdEcho.Length != 0) throw new Tls13HandshakeException("ServerHello session_id_echo must be empty.");
        ushort cipherId = reader.ReadU16();
        Tls13CipherSuiteInfo suite;
        try { suite = Tls13CipherSuites.Resolve(cipherId); }
        catch (NotSupportedException ex) { throw new Tls13HandshakeException("Server selected unsupported cipher suite 0x" + cipherId.ToString("x4") + ".", ex); }
        if (reader.ReadU8() != 0) throw new Tls13HandshakeException("ServerHello legacy_compression_method is not zero.");
        byte[] extensionBytes = reader.ReadVector16();
        if (reader.Remaining != 0) throw new Tls13HandshakeException("Trailing bytes in ServerHello.");
        List<(ushort Id, byte[] Data)> extensions = ParseExtensions(extensionBytes);
        foreach ((ushort id, byte[] _) in extensions)
        {
            if (id != 0x002b && id != 0x0033)
                throw new Tls13HandshakeException("Unexpected ServerHello extension 0x" + id.ToString("x") + ".");
        }
        byte[]? supportedVersion = FindExtension(extensions, 0x002b);
        if (supportedVersion is null || !supportedVersion.AsSpan().SequenceEqual(new byte[] { 0x03, 0x04 }))
            throw new Tls13HandshakeException("ServerHello did not select TLS 1.3 via supported_versions.");
        byte[]? keyShare = FindExtension(extensions, 0x0033);
        if (keyShare is null) throw new Tls13HandshakeException("ServerHello did not include a key_share extension.");
        var keyShareReader = new TlsReader(keyShare);
        ushort group = keyShareReader.ReadU16();
        byte[] serverShare = keyShareReader.ReadVector16();
        if (keyShareReader.Remaining != 0) throw new Tls13HandshakeException("Trailing bytes in ServerHello key_share.");
        if (group != U2LookSpec.GroupX25519MlKem768 && group != U2LookSpec.GroupX25519)
            throw new Tls13HandshakeException("Server selected key_share group 0x" + group.ToString("x4") + " that was not offered.");
        byte[] sharedSecret = DeriveSharedSecret(group, serverShare);

        _suite = suite;
        _keyShareGroup = group;
        _transcript.Write(_clientHello);
        _transcript.Write(message);
        byte[] transcriptHash = TranscriptHash(suite);
        byte[] emptyTranscriptHash = Tls13KeySchedule.HashData(suite.HashAlgorithm, []);
        byte[] earlySecret = Tls13KeySchedule.ComputeEarlySecret(suite.HashAlgorithm);
        byte[] derivedSecret = Tls13KeySchedule.DeriveSecret(suite.HashAlgorithm, earlySecret, "derived", emptyTranscriptHash);
        byte[] handshakeSecret = Tls13KeySchedule.HkdfExtract(suite.HashAlgorithm, derivedSecret, sharedSecret);
        _handshakeSecret = handshakeSecret;
        _clientHandshakeSecret = Tls13KeySchedule.DeriveSecret(suite.HashAlgorithm, handshakeSecret, "c hs traffic", transcriptHash);
        _serverHandshakeSecret = Tls13KeySchedule.DeriveSecret(suite.HashAlgorithm, handshakeSecret, "s hs traffic", transcriptHash);
        ClientHandshakeKeys = Tls13KeySchedule.DeriveQuicKeys(suite, _clientHandshakeSecret);
        ServerHandshakeKeys = Tls13KeySchedule.DeriveQuicKeys(suite, _serverHandshakeSecret);
        _serverHelloReceived = true;
        _handshakeStage = 1;
    }

    private void ProcessServerHandshakeMessage(byte messageType, byte[] message)
    {
        if (!_serverHelloReceived || _suite is null) throw new Tls13HandshakeException("Handshake CRYPTO arrived before ServerHello.");
        switch (_handshakeStage)
        {
            case 1:
                RequireType(messageType, 8, "EncryptedExtensions");
                ProcessEncryptedExtensions(message);
                _transcript.Write(message);
                _handshakeStage = 2;
                break;
            case 2:
                RequireType(messageType, 11, "Certificate");
                ProcessCertificate(message);
                _transcript.Write(message);
                _handshakeStage = 3;
                break;
            case 3:
                RequireType(messageType, 15, "CertificateVerify");
                ProcessCertificateVerify(message);
                _transcript.Write(message);
                _handshakeStage = 4;
                break;
            case 4:
                RequireType(messageType, 20, "Finished");
                ProcessServerFinished(message);
                break;
            default:
                throw new Tls13HandshakeException("Unexpected server handshake message type " + messageType + ".");
        }
    }

    private void ProcessEncryptedExtensions(byte[] message)
    {
        var reader = new TlsReader(message.AsSpan(4));
        byte[] extensionBytes = reader.ReadVector16();
        if (reader.Remaining != 0) throw new Tls13HandshakeException("Trailing bytes in EncryptedExtensions.");
        List<(ushort Id, byte[] Data)> extensions = ParseExtensions(extensionBytes);
        bool alpnFound = false;
        bool transportParametersFound = false;
        foreach ((ushort id, byte[] data) in extensions)
        {
            switch (id)
            {
                case 0x0000:
                    if (data.Length != 0) throw new Tls13HandshakeException("EncryptedExtensions server_name acknowledgment must be empty.");
                    break;
                case 0x0010:
                    string[] protocols = ParseAlpnProtocols(data);
                    if (protocols.Length != 1 || protocols[0] != U2LookSpec.Alpn)
                        throw new Tls13HandshakeException("Server negotiated ALPN different from h3.");
                    alpnFound = true;
                    break;
                case 0x0039:
                    ServerTransportParameters = ParseAndValidateTransportParameters(data);
                    transportParametersFound = true;
                    break;
                default:
                    throw new Tls13HandshakeException("Unexpected EncryptedExtensions extension 0x" + id.ToString("x") + ".");
            }
        }
        if (!alpnFound) throw new Tls13HandshakeException("Server did not negotiate ALPN h3.");
        if (!transportParametersFound) throw new Tls13HandshakeException("Server did not send QUIC transport parameters.");
    }

    private void ProcessCertificate(byte[] message)
    {
        var reader = new TlsReader(message.AsSpan(4));
        byte[] context = reader.ReadVector8();
        if (context.Length != 0) throw new Tls13HandshakeException("Server Certificate request_context must be empty.");
        byte[] list = reader.ReadVector24();
        if (reader.Remaining != 0) throw new Tls13HandshakeException("Trailing bytes in Certificate message.");
        var presented = new X509Certificate2Collection();
        var listReader = new TlsReader(list);
        while (listReader.Remaining > 0)
        {
            byte[] certificateData = listReader.ReadVector24();
            if (certificateData.Length == 0) throw new Tls13HandshakeException("Server sent an empty certificate entry.");
            byte[] entryExtensions = listReader.ReadVector16();
            _ = ParseExtensions(entryExtensions);
            presented.Add(X509CertificateLoader.LoadCertificate(certificateData));
        }
        if (presented.Count == 0) throw new Tls13HandshakeException("Server certificate list is empty.");
        X509Certificate2 leaf = LookCertificateValidator.ValidateServerChain(presented, _options);
        for (int i = 1; i < presented.Count; i++) presented[i].Dispose();
        _serverLeafCertificate?.Dispose();
        _serverLeafCertificate = leaf;
        _serverCertificateInfo = new TlsServerCertificateInfo(
            leaf.Subject,
            leaf.Issuer,
            leaf.Thumbprint,
            leaf.SignatureAlgorithm.FriendlyName ?? leaf.SignatureAlgorithm.Value ?? "",
            leaf.NotBefore.ToUniversalTime(),
            leaf.NotAfter.ToUniversalTime());
    }

    private void ProcessCertificateVerify(byte[] message)
    {
        if (_serverLeafCertificate is null) throw new Tls13HandshakeException("CertificateVerify arrived without a validated certificate.");
        var reader = new TlsReader(message.AsSpan(4));
        ushort scheme = reader.ReadU16();
        byte[] signature = reader.ReadVector16();
        if (reader.Remaining != 0) throw new Tls13HandshakeException("Trailing bytes in CertificateVerify.");
        byte[] transcriptHash = TranscriptHash(_suite!);
        try
        {
            LookCertificateValidator.VerifyCertificateVerify(_serverLeafCertificate, scheme, signature, transcriptHash);
        }
        catch (LookCertificateValidationException ex)
        {
            throw new Tls13HandshakeException(ex.Message, ex);
        }
    }

    private void ProcessServerFinished(byte[] message)
    {
        ReadOnlySpan<byte> verifyData = message.AsSpan(4);
        if (verifyData.Length != _suite!.HashLength)
            throw new Tls13HandshakeException("Server Finished verify_data length is invalid.");
        byte[] transcriptHash = TranscriptHash(_suite);
        if (!LookCertificateValidator.VerifyFinished(_serverHandshakeSecret!, _suite, transcriptHash, verifyData))
            throw new Tls13HandshakeException("Server Finished verify_data is invalid.");
        _transcript.Write(message);
        byte[] transcriptThroughServerFinished = TranscriptHash(_suite);
        byte[] emptyTranscriptHash = Tls13KeySchedule.HashData(_suite.HashAlgorithm, []);
        byte[] derivedSecret = Tls13KeySchedule.DeriveSecret(_suite.HashAlgorithm, _handshakeSecret!, "derived", emptyTranscriptHash);
        byte[] masterSecret = Tls13KeySchedule.HkdfExtract(_suite.HashAlgorithm, derivedSecret, new byte[_suite.HashLength]);
        _masterSecret = masterSecret;
        _clientApplicationSecret = Tls13KeySchedule.DeriveSecret(_suite.HashAlgorithm, masterSecret, "c ap traffic", transcriptThroughServerFinished);
        _serverApplicationSecret = Tls13KeySchedule.DeriveSecret(_suite.HashAlgorithm, masterSecret, "s ap traffic", transcriptThroughServerFinished);
        ClientApplicationKeys = Tls13KeySchedule.DeriveQuicKeys(_suite, _clientApplicationSecret);
        ServerApplicationKeys = Tls13KeySchedule.DeriveQuicKeys(_suite, _serverApplicationSecret);
        byte[] verifyDataToSend = LookCertificateValidator.ComputeFinished(_clientHandshakeSecret!, _suite, transcriptThroughServerFinished);
        byte[] finishedMessage = new byte[4 + verifyDataToSend.Length];
        finishedMessage[0] = 20;
        finishedMessage[1] = (byte)(verifyDataToSend.Length >> 16);
        finishedMessage[2] = (byte)(verifyDataToSend.Length >> 8);
        finishedMessage[3] = (byte)verifyDataToSend.Length;
        verifyDataToSend.CopyTo(finishedMessage, 4);
        _clientFinishedMessage = finishedMessage;
        _transcript.Write(finishedMessage);
        _serverHandshakeComplete = true;
        _handshakeStage = 5;
    }

    internal void ClearInitialHandshakeContext()
    {
        EraseBuffer(_initialCryptoBuffer);
    }

    internal void ClearHandshakeKeyContext()
    {
        if (_handshakeKeyContextCleared) return;
        _handshakeKeyContextCleared = true;
        ClientHandshakeKeys?.Clear();
        ServerHandshakeKeys?.Clear();
        ClientHandshakeKeys = null;
        ServerHandshakeKeys = null;
        ZeroAndNull(ref _handshakeSecret);
        ZeroAndNull(ref _clientHandshakeSecret);
        ZeroAndNull(ref _serverHandshakeSecret);
        ZeroAndNull(ref _masterSecret);
        ZeroAndNull(ref _clientApplicationSecret);
        ZeroAndNull(ref _serverApplicationSecret);
        ZeroAndNull(ref _clientFinishedMessage);
        EraseBuffer(_initialCryptoBuffer);
        EraseBuffer(_handshakeCryptoBuffer);
        EraseBuffer(_transcript);
        _serverLeafCertificate?.Dispose();
        _serverLeafCertificate = null;
    }

    private static void ZeroAndNull(ref byte[]? value)
    {
        if (value is null) return;
        CryptographicOperations.ZeroMemory(value);
        value = null;
    }

    private static void EraseBuffer(MemoryStream stream)
    {
        ArraySegment<byte> segment;
        if (stream.TryGetBuffer(out segment)) CryptographicOperations.ZeroMemory(segment.AsSpan(0, (int)stream.Length));
        stream.SetLength(0);
        stream.Position = 0;
    }

    private byte[] DeriveSharedSecret(ushort group, byte[] serverShare)
    {
        if (group == U2LookSpec.GroupX25519)
        {
            if (serverShare.Length != X25519KeyLength) throw new Tls13HandshakeException("Server X25519 key_share length is not 32 bytes.");
            var agreement = new X25519Agreement();
            agreement.Init(_material.KeyShares.X25519PrivateKey);
            byte[] secret = new byte[X25519KeyLength];
            agreement.CalculateAgreement(new X25519PublicKeyParameters(serverShare), secret, 0);
            return secret;
        }
        if (group == U2LookSpec.GroupX25519MlKem768)
        {
            if (serverShare.Length != MlKem768CiphertextLength + X25519KeyLength)
                throw new Tls13HandshakeException("Server X25519MLKEM768 key_share length is " + serverShare.Length + ", expected 1120 bytes.");
            var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
            decapsulator.Init(_material.KeyShares.MlKemPrivateKey);
            byte[] mlKemSecret = new byte[32];
            decapsulator.Decapsulate(serverShare, 0, MlKem768CiphertextLength, mlKemSecret, 0, mlKemSecret.Length);
            var agreement = new X25519Agreement();
            agreement.Init(_material.KeyShares.HybridX25519PrivateKey);
            byte[] x25519Secret = new byte[32];
            agreement.CalculateAgreement(new X25519PublicKeyParameters(serverShare.AsSpan(MlKem768CiphertextLength, X25519KeyLength).ToArray()), x25519Secret, 0);
            byte[] hybridSecret = new byte[64];
            mlKemSecret.CopyTo(hybridSecret, 0);
            x25519Secret.CopyTo(hybridSecret, 32);
            CryptographicOperations.ZeroMemory(mlKemSecret);
            CryptographicOperations.ZeroMemory(x25519Secret);
            return hybridSecret;
        }
        throw new Tls13HandshakeException("Unsupported key_share group 0x" + group.ToString("x4") + ".");
    }

    private byte[] TranscriptHash(Tls13CipherSuiteInfo suite) => Tls13KeySchedule.HashData(suite.HashAlgorithm, _transcript.ToArray());

    private static void RequireType(byte actual, byte expected, string name)
    {
        if (actual != expected) throw new Tls13HandshakeException("Expected " + name + " (" + expected + "), got handshake type " + actual + ".");
    }

    private static List<(ushort Id, byte[] Data)> ParseExtensions(byte[] data)
    {
        var reader = new TlsReader(data);
        var extensions = new List<(ushort Id, byte[] Data)>();
        var seen = new HashSet<ushort>();
        while (reader.Remaining > 0)
        {
            ushort id = reader.ReadU16();
            byte[] value = reader.ReadVector16();
            if (!seen.Add(id)) throw new Tls13HandshakeException("Duplicate TLS extension 0x" + id.ToString("x") + ".");
            extensions.Add((id, value));
        }
        return extensions;
    }

    private static byte[]? FindExtension(List<(ushort Id, byte[] Data)> extensions, ushort id)
    {
        foreach ((ushort extensionId, byte[] data) in extensions)
        {
            if (extensionId == id) return data;
        }
        return null;
    }

    private static string[] ParseAlpnProtocols(byte[] extensionData)
    {
        var reader = new TlsReader(extensionData);
        byte[] list = reader.ReadVector16();
        if (reader.Remaining != 0) throw new Tls13HandshakeException("Trailing bytes in ALPN extension.");
        var listReader = new TlsReader(list);
        var protocols = new List<string>();
        while (listReader.Remaining > 0)
        {
            byte[] protocol = listReader.ReadVector8();
            protocols.Add(Encoding.ASCII.GetString(protocol));
        }
        return protocols.ToArray();
    }

    private static QuicTransportParameters ParseAndValidateTransportParameters(byte[] data)
    {
        if (data.Length == 0) throw new Tls13HandshakeException("Server QUIC transport parameters are empty.");
        try
        {
            return QuicTransportParameters.Parse(data);
        }
        catch (Exception ex) when (ex is InvalidDataException or QuicProtocolException)
        {
            throw new Tls13HandshakeException("Malformed server QUIC transport parameters: " + ex.Message, ex);
        }
    }

    private ref struct TlsReader
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _position;
        public TlsReader(ReadOnlySpan<byte> data) { _data = data; _position = 0; }
        public int Remaining => _data.Length - _position;
        public byte ReadU8() { Ensure(1); return _data[_position++]; }
        public ushort ReadU16() { Ensure(2); ushort value = BinaryPrimitives.ReadUInt16BigEndian(_data[_position..]); _position += 2; return value; }
        public int ReadU24() { Ensure(3); int value = (_data[_position] << 16) | (_data[_position + 1] << 8) | _data[_position + 2]; _position += 3; return value; }
        public byte[] ReadBytes(int count) { Ensure(count); byte[] result = _data.Slice(_position, count).ToArray(); _position += count; return result; }
        public byte[] ReadVector8() => ReadBytes(ReadU8());
        public byte[] ReadVector16() => ReadBytes(ReadU16());
        public byte[] ReadVector24() => ReadBytes(ReadU24());
        private void Ensure(int count)
        {
            if (count < 0 || _position > _data.Length - count) throw new Tls13HandshakeException("Truncated TLS handshake structure.");
        }
    }
}