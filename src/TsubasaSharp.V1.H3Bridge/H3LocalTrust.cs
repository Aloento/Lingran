using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.H3Bridge;

/// <summary>
/// Per-launch local trust for the h2c introspection endpoint and the TCP fabric
/// listener. It authenticates both peers with HMAC-SHA256 using a 256-bit key
/// and issues single-use, short-lived, subject/token-bound fabric capabilities.
/// It does not encrypt either loopback hop and is not an OS process boundary.
/// </summary>
public sealed class H3LocalTrust
{
    /// <summary>Required local trust key size in bytes.</summary>
    public const int KeySize = 32;

    /// <summary>Fixed nonce and proof size in bytes.</summary>
    public const int ValueSize = 32;

    /// <summary>Single-use fabric capability size in bytes.</summary>
    public const int CapabilitySize = 32;

    /// <summary>Environment variable holding the canonical base64url key shared with h3-edge.</summary>
    public const string EnvKey = "H3_EDGE_LOCAL_TRUST_KEY";

    /// <summary>Introspection local-authentication phase header.</summary>
    public const string PhaseHeader = "X-Tsubasa-Local-Phase";

    /// <summary>Introspection client nonce header.</summary>
    public const string NonceHeader = "X-Tsubasa-Local-Nonce";

    /// <summary>Introspection server nonce header.</summary>
    public const string ServerNonceHeader = "X-Tsubasa-Local-Server-Nonce";

    /// <summary>Introspection local proof header.</summary>
    public const string ProofHeader = "X-Tsubasa-Local-Proof";

    /// <summary>Challenge phase name.</summary>
    public const string ChallengePhase = "challenge";

    /// <summary>Authenticated introspection phase name.</summary>
    public const string AuthenticatePhase = "authenticate";

    /// <summary>Phase that rechecks an already-authenticated bearer without issuing a fabric capability.</summary>
    public const string RevalidatePhase = "revalidate";

    /// <summary>JSON property carrying the single-use fabric capability.</summary>
    public const string CapabilityProperty = "fabricCapability";

    private const int MaxChallenges = 4096;
    private const int MaxCapabilities = 1024;
    private const string LabelIntrospectChallenge = "tsubasa-h3/local/introspect/challenge/v1";
    private const string LabelIntrospectReply = "tsubasa-h3/local/introspect/reply/v1";
    private const string LabelIntrospectAuth = "tsubasa-h3/local/introspect/authenticate/v1";
    private const string LabelIntrospectResponse = "tsubasa-h3/local/introspect/response/v1";
    private const string LabelIntrospectRevalidate = "tsubasa-h3/local/introspect/revalidate/v1";
    private const string LabelIntrospectRevalidateResponse = "tsubasa-h3/local/introspect/revalidate/response/v1";
    private const string LabelFabricHello = "tsubasa-h3/local/fabric/hello/v1";
    private const string LabelFabricChallenge = "tsubasa-h3/local/fabric/challenge/v1";

    private readonly byte[] _key;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _capabilityLifetime;
    private readonly TimeSpan _challengeLifetime = TimeSpan.FromSeconds(5);
    private readonly object _gate = new();
    private readonly Dictionary<string, ChallengeRecord> _challenges = new(StringComparer.Ordinal);
    private readonly Dictionary<string, CapabilityRecord> _capabilities = new(StringComparer.Ordinal);

    /// <summary>Creates local trust state from a non-zero 256-bit key.</summary>
    /// <param name="key">Exactly 32 random bytes, shared only with the local edge process.</param>
    /// <param name="timeProvider">Optional clock, for deterministic expiration tests.</param>
    /// <param name="capabilityLifetime">Optional single-use capability lifetime, 1 second to 5 minutes.</param>
    public H3LocalTrust(ReadOnlySpan<byte> key, TimeProvider? timeProvider = null, TimeSpan? capabilityLifetime = null)
    {
        bool nonZero = false;
        foreach (byte b in key)
        {
            nonZero |= b != 0;
        }

        if (key.Length != KeySize || !nonZero)
        {
            throw new ArgumentException("The local trust key must be 32 non-zero bytes.", nameof(key));
        }

        _key = key.ToArray();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _capabilityLifetime = capabilityLifetime ?? TimeSpan.FromSeconds(30);
        if (_capabilityLifetime < TimeSpan.FromSeconds(1) || _capabilityLifetime > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(capabilityLifetime), "Capability lifetime must be between 1 second and 5 minutes.");
        }
    }

    /// <summary>Decodes the environment-variable form: canonical unpadded base64url of 32 non-zero bytes.</summary>
    /// <param name="text">The shared local trust key text.</param>
    /// <param name="timeProvider">Optional clock used to expire challenges and capabilities.</param>
    /// <param name="capabilityLifetime">Optional capability lifetime from 1 second to 5 minutes; defaults to 30 seconds.</param>
    public static H3LocalTrust FromBase64Url(string text, TimeProvider? timeProvider = null, TimeSpan? capabilityLifetime = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (!TryDecode32(Encoding.ASCII.GetBytes(text), out byte[] key))
        {
            throw new FormatException("The local trust key must be canonical unpadded base64url of 32 non-zero bytes.");
        }

        return new H3LocalTrust(key, timeProvider, capabilityLifetime);
    }

    /// <summary>Creates 32 random bytes suitable for a per-launch local trust key.</summary>
    public static byte[] GenerateKey()
    {
        byte[] key = RandomNumberGenerator.GetBytes(KeySize);
        key[0] |= 1;
        return key;
    }

    /// <summary>Returns canonical unpadded base64url for key material.</summary>
    /// <param name="value">The bytes to encode.</param>
    public static string EncodeBase64Url(ReadOnlySpan<byte> value)
    {
        return Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>Strictly decodes canonical unpadded base64url into exactly 32 bytes.</summary>
    /// <param name="text">The field text.</param>
    /// <param name="value">The decoded bytes when valid.</param>
    public static bool TryDecodeBase64Url32(string? text, out byte[] value)
    {
        if (text is null)
        {
            value = [];
            return false;
        }

        return TryDecode32(Encoding.ASCII.GetBytes(text), out value);
    }

    internal bool VerifyIntrospectChallengeRequest(string path, ReadOnlySpan<byte> clientNonce, ReadOnlySpan<byte> proof)
    {
        byte[] expected = Mac(_key, LabelIntrospectChallenge, PathDigest(path), clientNonce.ToArray());
        return FixedTimeEquals(expected, proof);
    }

    internal (byte[] ServerNonce, byte[] Proof) BeginIntrospectChallenge(string connectionId, string path, ReadOnlySpan<byte> clientNonce)
    {
        byte[] serverNonce = RandomNumberGenerator.GetBytes(ValueSize);
        byte[] proof = Mac(_key, LabelIntrospectReply, PathDigest(path), clientNonce.ToArray(), serverNonce);
        lock (_gate)
        {
            Prune();
            if (!_challenges.ContainsKey(connectionId) && _challenges.Count >= MaxChallenges)
            {
                throw new InvalidOperationException("Local introspection challenge capacity is exhausted.");
            }

            _challenges[connectionId] = new ChallengeRecord(
                clientNonce.ToArray(),
                serverNonce,
                _timeProvider.GetUtcNow() + _challengeLifetime);
        }

        return (serverNonce, proof);
    }

    internal bool VerifyIntrospectAuthenticate(
        string connectionId,
        string path,
        ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> authNonce,
        string authorization,
        ReadOnlySpan<byte> proof,
        out byte[] clientNonce)
        => VerifyIntrospectPhase(connectionId, path, serverNonce, authNonce, authorization, proof, LabelIntrospectAuth, out clientNonce);

    internal bool VerifyIntrospectRevalidate(
        string connectionId,
        string path,
        ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> authNonce,
        string authorization,
        ReadOnlySpan<byte> proof,
        out byte[] clientNonce)
        => VerifyIntrospectPhase(connectionId, path, serverNonce, authNonce, authorization, proof, LabelIntrospectRevalidate, out clientNonce);

    private bool VerifyIntrospectPhase(
        string connectionId,
        string path,
        ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> authNonce,
        string authorization,
        ReadOnlySpan<byte> proof,
        string label,
        out byte[] clientNonce)
    {
        clientNonce = [];
        ChallengeRecord? record;
        lock (_gate)
        {
            Prune();
            _challenges.Remove(connectionId, out record);
        }

        if (record is null
            || record.ExpiresAt <= _timeProvider.GetUtcNow()
            || !FixedTimeEquals(record.ServerNonce, serverNonce))
        {
            return false;
        }

        byte[] expected = Mac(
            _key,
            label,
            PathDigest(path),
            record.ClientNonce,
            record.ServerNonce,
            authNonce.ToArray(),
            SHA256.HashData(Encoding.UTF8.GetBytes(authorization)));
        if (!FixedTimeEquals(expected, proof))
        {
            return false;
        }

        clientNonce = record.ClientNonce.ToArray();
        return true;
    }

    internal byte[] IntrospectResponseProof(
        string path,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> authNonce,
        ReadOnlySpan<byte> body)
    {
        return Mac(
            _key,
            LabelIntrospectResponse,
            PathDigest(path),
            clientNonce.ToArray(),
            serverNonce.ToArray(),
            authNonce.ToArray(),
            SHA256.HashData(body));
    }

    internal byte[] IntrospectRevalidateResponseProof(
        string path,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> authNonce,
        ReadOnlySpan<byte> body)
    {
        return Mac(
            _key,
            LabelIntrospectRevalidateResponse,
            PathDigest(path),
            clientNonce.ToArray(),
            serverNonce.ToArray(),
            authNonce.ToArray(),
            SHA256.HashData(body));
    }

    internal bool TryIssueCapability(string subject, string tokenId, out string capability)
    {
        byte[] raw = RandomNumberGenerator.GetBytes(CapabilitySize);
        string key = CapabilityKey(raw);
        capability = EncodeBase64Url(raw);
        lock (_gate)
        {
            Prune();
            if (_capabilities.Count >= MaxCapabilities)
            {
                capability = string.Empty;
                return false;
            }

            _capabilities[key] = new CapabilityRecord(
                subject,
                tokenId,
                _timeProvider.GetUtcNow() + _capabilityLifetime);
            return true;
        }
    }

    internal bool TryRedeemCapability(ReadOnlySpan<byte> capability, string subject, string tokenId)
    {
        if (capability.Length != CapabilitySize)
        {
            return false;
        }

        byte[] raw = capability.ToArray();
        CapabilityRecord? record;
        lock (_gate)
        {
            Prune();
            _capabilities.Remove(CapabilityKey(raw), out record);
        }

        return record is not null
            && record.ExpiresAt > _timeProvider.GetUtcNow()
            && FixedTimeEquals(Encoding.UTF8.GetBytes(record.Subject), Encoding.UTF8.GetBytes(subject))
            && FixedTimeEquals(Encoding.UTF8.GetBytes(record.TokenId), Encoding.UTF8.GetBytes(tokenId));
    }

    internal bool VerifyFabricHello(ReadOnlySpan<byte> payload, out byte[] clientNonce)
    {
        clientNonce = [];
        if (payload.Length != FabricProtocol.HandshakePayloadSize)
        {
            return false;
        }

        byte[] candidate = payload[..ValueSize].ToArray();
        byte[] proof = payload[ValueSize..].ToArray();
        byte[] expected = Mac(_key, LabelFabricHello, candidate);
        if (!FixedTimeEquals(expected, proof))
        {
            return false;
        }

        clientNonce = candidate;
        return true;
    }

    internal byte[] CreateFabricChallenge(ReadOnlySpan<byte> clientNonce, out byte[] serverNonce)
    {
        serverNonce = RandomNumberGenerator.GetBytes(ValueSize);
        byte[] proof = Mac(_key, LabelFabricChallenge, clientNonce.ToArray(), serverNonce);
        byte[] payload = new byte[FabricProtocol.HandshakePayloadSize];
        serverNonce.CopyTo(payload, 0);
        proof.CopyTo(payload, ValueSize);
        return payload;
    }

    private void Prune()
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        foreach ((string key, ChallengeRecord record) in _challenges.ToArray())
        {
            if (record.ExpiresAt <= now)
            {
                _challenges.Remove(key);
            }
        }

        foreach ((string key, CapabilityRecord record) in _capabilities.ToArray())
        {
            if (record.ExpiresAt <= now)
            {
                _capabilities.Remove(key);
            }
        }
    }

    private static string CapabilityKey(byte[] raw)
    {
        return Convert.ToHexString(SHA256.HashData(raw));
    }

    private static byte[] PathDigest(string path)
    {
        return SHA256.HashData(Encoding.UTF8.GetBytes("POST\n" + path));
    }

    private static byte[] Mac(byte[] key, string label, params byte[][] parts)
    {
        using IncrementalHash mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        mac.AppendData(Encoding.ASCII.GetBytes(label));
        foreach (byte[] part in parts)
        {
            mac.AppendData(part);
        }

        return mac.GetHashAndReset();
    }

    private static bool FixedTimeEquals(byte[] left, ReadOnlySpan<byte> right)
    {
        return CryptographicOperations.FixedTimeEquals(left, right);
    }

    private static bool TryDecode32(ReadOnlySpan<byte> text, out byte[] value)
    {
        value = [];
        if (text.Length != 43)
        {
            return false;
        }

        foreach (byte b in text)
        {
            if (!((b >= (byte)'A' && b <= (byte)'Z')
                || (b >= (byte)'a' && b <= (byte)'z')
                || (b >= (byte)'0' && b <= (byte)'9')
                || b == (byte)'-'
                || b == (byte)'_'))
            {
                return false;
            }
        }

        Span<byte> chars = stackalloc byte[44];
        text.CopyTo(chars);
        chars[43] = (byte)'=';
        foreach (ref byte b in chars)
        {
            if (b == (byte)'-')
            {
                b = (byte)'+';
            }
            else if (b == (byte)'_')
            {
                b = (byte)'/';
            }
        }

        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(Encoding.ASCII.GetString(chars));
        }
        catch (FormatException)
        {
            return false;
        }

        if (decoded.Length != ValueSize)
        {
            return false;
        }

        Span<char> canonical = stackalloc char[64];
        if (!Convert.TryToBase64Chars(decoded, canonical, out int written) || written != 44)
        {
            return false;
        }

        for (int i = 0; i < 43; i++)
        {
            char expected = canonical[i];
            if (expected == '+')
            {
                expected = '-';
            }
            else if (expected == '/')
            {
                expected = '_';
            }

            if (text[i] != expected)
            {
                return false;
            }
        }

        value = decoded;
        return true;
    }

    private sealed record ChallengeRecord(byte[] ClientNonce, byte[] ServerNonce, DateTimeOffset ExpiresAt);

    private sealed record CapabilityRecord(string Subject, string TokenId, DateTimeOffset ExpiresAt);
}
