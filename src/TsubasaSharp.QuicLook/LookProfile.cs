using System.Buffers.Binary;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook;

public sealed record LookTransportParameter(ulong Id, byte[] Value);

public sealed class LookShareMaterial
{
    public byte[] HybridShare { get; }
    public byte[] X25519Share { get; }
    internal MLKemPrivateKeyParameters MlKemPrivateKey { get; }
    internal X25519PrivateKeyParameters HybridX25519PrivateKey { get; }
    internal X25519PrivateKeyParameters X25519PrivateKey { get; }

    internal LookShareMaterial(
        byte[] hybridShare,
        byte[] x25519Share,
        MLKemPrivateKeyParameters mlKemPrivateKey,
        X25519PrivateKeyParameters hybridX25519PrivateKey,
        X25519PrivateKeyParameters x25519PrivateKey)
    {
        HybridShare = hybridShare;
        X25519Share = x25519Share;
        MlKemPrivateKey = mlKemPrivateKey;
        HybridX25519PrivateKey = hybridX25519PrivateKey;
        X25519PrivateKey = x25519PrivateKey;
    }
}

public sealed class LookProfileMaterial
{
    public string ServerName { get; }
    public byte[] ClientRandom { get; }
    public ushort[] ExtensionOrder { get; }
    public byte[] EchPayload { get; }
    public byte[] TransportParametersRaw { get; }
    public IReadOnlyList<LookTransportParameter> TransportParameters { get; }
    public LookShareMaterial KeyShares { get; }

    internal LookProfileMaterial(
        string serverName,
        byte[] clientRandom,
        ushort[] extensionOrder,
        byte[] echPayload,
        byte[] transportParametersRaw,
        IReadOnlyList<LookTransportParameter> transportParameters,
        LookShareMaterial keyShares)
    {
        ServerName = serverName;
        ClientRandom = clientRandom;
        ExtensionOrder = extensionOrder;
        EchPayload = echPayload;
        TransportParametersRaw = transportParametersRaw;
        TransportParameters = transportParameters;
        KeyShares = keyShares;
    }
}

/// <summary>Per-connection U2-look generator: TLS presentation order, ECH envelope, QUIC TPs and key shares.</summary>
public sealed class LookProfile
{
    private const int MlKem768EncapsulationKeyLength = 1184;
    private const int X25519KeyLength = 32;
    private const int HybridKeyShareLength = MlKem768EncapsulationKeyLength + X25519KeyLength;
    private static readonly byte[] VersionOneBytes = [0, 0, 0, 1];
    private readonly LookRandomSource _random;
    private readonly SecureRandom _keyRandom;

    public string ServerName { get; }

    public LookProfile(string serverName, LookRandomSource? random = null, SecureRandom? keyRandom = null)
    {
        ValidateServerName(serverName);
        ServerName = serverName;
        _random = random ?? CryptoLookRandomSource.Instance;
        _keyRandom = keyRandom ?? new SecureRandom();
    }

    public LookProfileMaterial Generate()
    {
        byte[] clientRandom = new byte[32];
        _random.Fill(clientRandom);
        ushort[] extensionOrder = U2LookSpec.ExtensionIds.ToArray();
        _random.Shuffle(extensionOrder);
        byte[] echPayload = BuildEchEnvelope();
        List<LookTransportParameter> transportParameters = BuildTransportParameters();
        byte[] transportParametersRaw = EncodeTransportParameters(transportParameters);
        LookShareMaterial keyShares = GenerateKeyShares();
        return new LookProfileMaterial(
            ServerName,
            clientRandom,
            extensionOrder,
            echPayload,
            transportParametersRaw,
            transportParameters,
            keyShares);
    }

    private byte[] BuildEchEnvelope()
    {
        int[] lengths = [186, 218, 250, 282];
        int totalLength = lengths[_random.NextInt(lengths.Length)];
        byte[] ech = new byte[totalLength];
        ech[0] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(ech.AsSpan(1, 2), 0x0001);
        BinaryPrimitives.WriteUInt16BigEndian(ech.AsSpan(3, 2), 0x0001);
        ech[5] = 0xbe;
        BinaryPrimitives.WriteUInt16BigEndian(ech.AsSpan(6, 2), X25519KeyLength);
        _random.Fill(ech.AsSpan(8, X25519KeyLength));
        int payloadLength = totalLength - 42;
        BinaryPrimitives.WriteUInt16BigEndian(ech.AsSpan(40, 2), (ushort)payloadLength);
        _random.Fill(ech.AsSpan(42, payloadLength));
        return ech;
    }

    private List<LookTransportParameter> BuildTransportParameters()
    {
        var parameters = new List<LookTransportParameter>();
        foreach ((ulong id, string valueHex) in U2LookSpec.FixedTransportParameterValues())
            parameters.Add(new LookTransportParameter(id, Convert.FromHexString(valueHex)));

        byte[] versionInfo = new byte[12];
        VersionOneBytes.CopyTo(versionInfo, 0);
        byte[] grease = new byte[4];
        _random.Fill(grease);
        for (int i = 0; i < grease.Length; i++) grease[i] = (byte)((grease[i] & 0xF0) | 0x0A);
        if (_random.NextInt(2) == 0)
        {
            VersionOneBytes.CopyTo(versionInfo, 4);
            grease.CopyTo(versionInfo, 8);
        }
        else
        {
            grease.CopyTo(versionInfo, 4);
            VersionOneBytes.CopyTo(versionInfo, 8);
        }
        parameters.Add(new LookTransportParameter(U2LookSpec.VersionInformationTransportParameterId, versionInfo));

        ulong unknownId = NextUnknownTransportParameterId();
        byte[] unknownValue = new byte[1 + _random.NextInt(U2LookSpec.UnknownTransportParameterValueMaxLength)];
        _random.Fill(unknownValue);
        parameters.Add(new LookTransportParameter(unknownId, unknownValue));
        _random.Shuffle(parameters);
        return parameters;
    }

    private ulong NextUnknownTransportParameterId()
    {
        // U2 reference samples use 15/16-hex-digit 62-bit IDs. Sample uniformly from that exact
        // support [0x0100_0000_0000_0000 (2^56, 15 hex digits), 0x3fff_ffff_ffff_ffff] instead of forcing one leading bit.
        const ulong MinimumObservedHexId = 0x0100000000000000UL;
        const ulong Maximum62BitId = 0x3FFFFFFFFFFFFFFFUL;
        while (true)
        {
            Span<byte> bytes = stackalloc byte[8];
            _random.Fill(bytes);
            ulong id = BinaryPrimitives.ReadUInt64BigEndian(bytes) & Maximum62BitId;
            if (id < MinimumObservedHexId) continue;
            if (U2LookSpec.IsFixedTransportParameterId(id)) continue;
            if (U2LookSpec.DisallowedUnknownTransportParameterIds.IndexOf(id) >= 0) continue;
            return id;
        }
    }

    private static byte[] EncodeTransportParameters(IEnumerable<LookTransportParameter> parameters)
    {
        using var stream = new MemoryStream();
        foreach (LookTransportParameter parameter in parameters)
        {
            stream.Write(QuicVarInt.Encode(parameter.Id));
            stream.Write(QuicVarInt.Encode((ulong)parameter.Value.Length));
            stream.Write(parameter.Value);
        }
        return stream.ToArray();
    }

    private LookShareMaterial GenerateKeyShares()
    {
        var generator = new MLKemKeyPairGenerator();
        generator.Init(new MLKemKeyGenerationParameters(_keyRandom, MLKemParameters.ml_kem_768));
        AsymmetricCipherKeyPair keyPair = generator.GenerateKeyPair();
        var mlKemPublic = (MLKemPublicKeyParameters)keyPair.Public;
        var mlKemPrivate = (MLKemPrivateKeyParameters)keyPair.Private;
        byte[] mlKemPublicBytes = mlKemPublic.GetEncoded();
        if (mlKemPublicBytes.Length != MlKem768EncapsulationKeyLength)
            throw new InvalidOperationException("Unexpected ML-KEM-768 encapsulation key length " + mlKemPublicBytes.Length + ".");

        var hybridX25519Private = new X25519PrivateKeyParameters(_keyRandom);
        byte[] hybridX25519Public = hybridX25519Private.GeneratePublicKey().GetEncoded();
        var standaloneX25519Private = new X25519PrivateKeyParameters(_keyRandom);
        byte[] standaloneX25519Public = standaloneX25519Private.GeneratePublicKey().GetEncoded();
        if (hybridX25519Public.Length != X25519KeyLength || standaloneX25519Public.Length != X25519KeyLength)
            throw new InvalidOperationException("Unexpected X25519 public key length.");
        byte[] hybridShare = new byte[HybridKeyShareLength];
        mlKemPublicBytes.CopyTo(hybridShare, 0);
        hybridX25519Public.CopyTo(hybridShare, MlKem768EncapsulationKeyLength);
        return new LookShareMaterial(hybridShare, standaloneX25519Public, mlKemPrivate, hybridX25519Private, standaloneX25519Private);
    }

    private static void ValidateServerName(string serverName)
    {
        ArgumentException.ThrowIfNullOrEmpty(serverName);
        if (serverName.Length > 253) throw new ArgumentException("SNI look-name exceeds 253 characters.", nameof(serverName));
        foreach (char c in serverName)
        {
            if (c < 0x21 || c > 0x7e) throw new ArgumentException("SNI look-name must be visible ASCII without spaces.", nameof(serverName));
        }
    }
}