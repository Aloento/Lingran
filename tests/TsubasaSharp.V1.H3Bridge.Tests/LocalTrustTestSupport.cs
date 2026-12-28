using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace TsubasaSharp.V1.H3Bridge.Tests;

/// <summary>Independent wire-format implementation used only by tests. It shares no proof helper with production.</summary>
internal static class LocalTrustTestCrypto
{
    public const string IntrospectPath = "/introspect";

    public static byte[] Sequence(int start, int count)
    {
        byte[] value = new byte[count];
        for (int i = 0; i < count; i++)
        {
            value[i] = (byte)(start + i);
        }

        return value;
    }

    public static byte[] Hmac(byte[] key, string label, params byte[][] parts)
    {
        using var input = new MemoryStream();
        input.Write(Encoding.ASCII.GetBytes(label));
        foreach (byte[] part in parts)
        {
            input.Write(part);
        }

        return HMACSHA256.HashData(key, input.ToArray());
    }

    public static byte[] Sha256(ReadOnlySpan<byte> value) => SHA256.HashData(value);

    public static byte[] PathDigest(string path) => Sha256(Encoding.UTF8.GetBytes("POST\n" + path));

    public static byte[] IntrospectChallengeRequest(byte[] key, string path, byte[] clientNonce)
        => Hmac(key, "tsubasa-h3/local/introspect/challenge/v1", PathDigest(path), clientNonce);

    public static byte[] IntrospectChallengeReply(byte[] key, string path, byte[] clientNonce, byte[] serverNonce)
        => Hmac(key, "tsubasa-h3/local/introspect/reply/v1", PathDigest(path), clientNonce, serverNonce);

    public static byte[] IntrospectAuthenticateRequest(byte[] key, string path, byte[] clientNonce, byte[] serverNonce, byte[] authNonce, string authorization)
        => Hmac(key, "tsubasa-h3/local/introspect/authenticate/v1", PathDigest(path), clientNonce, serverNonce, authNonce, Sha256(Encoding.UTF8.GetBytes(authorization)));

    public static byte[] IntrospectResponse(byte[] key, string path, byte[] clientNonce, byte[] serverNonce, byte[] authNonce, byte[] body)
        => Hmac(key, "tsubasa-h3/local/introspect/response/v1", PathDigest(path), clientNonce, serverNonce, authNonce, Sha256(body));

    public static byte[] IntrospectRevalidateRequest(byte[] key, string path, byte[] clientNonce, byte[] serverNonce, byte[] authNonce, string authorization)
        => Hmac(key, "tsubasa-h3/local/introspect/revalidate/v1", PathDigest(path), clientNonce, serverNonce, authNonce, Sha256(Encoding.UTF8.GetBytes(authorization)));

    public static byte[] IntrospectRevalidateResponse(byte[] key, string path, byte[] clientNonce, byte[] serverNonce, byte[] authNonce, byte[] body)
        => Hmac(key, "tsubasa-h3/local/introspect/revalidate/response/v1", PathDigest(path), clientNonce, serverNonce, authNonce, Sha256(body));

    public static byte[] FabricHello(byte[] key, byte[] clientNonce)
        => Hmac(key, "tsubasa-h3/local/fabric/hello/v1", clientNonce);

    public static byte[] FabricChallenge(byte[] key, byte[] clientNonce, byte[] serverNonce)
        => Hmac(key, "tsubasa-h3/local/fabric/challenge/v1", clientNonce, serverNonce);

    public static byte[] Payload(byte[] nonce, byte[] proof)
    {
        byte[] payload = new byte[nonce.Length + proof.Length];
        nonce.CopyTo(payload, 0);
        proof.CopyTo(payload, nonce.Length);
        return payload;
    }
}

internal sealed class LocalTrustHttpPeer : IDisposable
{
    private readonly HttpClient _client;
    private readonly bool _ownsClient;

    public LocalTrustHttpPeer(Uri endpoint, byte[] key, HttpClient? client = null)
    {
        Endpoint = endpoint;
        Key = key;
        _client = client ?? IntrospectionTestHttp.CreateClient();
        _ownsClient = client is null;
    }

    public Uri Endpoint { get; }

    public HttpClient Client => _client;

    public byte[] Key { get; }

    public string Path => Endpoint.AbsolutePath;

    public byte[] ClientNonce { get; private set; } = [];

    public byte[] ServerNonce { get; private set; } = [];

    public byte[] AuthNonce { get; private set; } = [];

    public static byte[] NewNonce() => RandomNumberGenerator.GetBytes(H3LocalTrust.ValueSize);

    public async Task<HttpResponseMessage> BeginChallengeAsync(CancellationToken cancellationToken = default)
    {
        ClientNonce = NewNonce();
        using HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(Endpoint, HttpMethod.Post);
        Add(request, H3LocalTrust.PhaseHeader, H3LocalTrust.ChallengePhase);
        Add(request, H3LocalTrust.NonceHeader, H3LocalTrust.EncodeBase64Url(ClientNonce));
        Add(request, H3LocalTrust.ProofHeader, H3LocalTrust.EncodeBase64Url(LocalTrustTestCrypto.IntrospectChallengeRequest(Key, Path, ClientNonce)));
        HttpResponseMessage response = await _client.SendAsync(request, cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            response.Dispose();
            throw new InvalidOperationException("The synthetic endpoint rejected the valid challenge request.");
        }

        byte[] serverNonce = RequireHeaderValue(response, H3LocalTrust.ServerNonceHeader);
        byte[] proof = RequireHeaderValue(response, H3LocalTrust.ProofHeader);
        byte[] expected = LocalTrustTestCrypto.IntrospectChallengeReply(Key, Path, ClientNonce, serverNonce);
        if (!CryptographicOperations.FixedTimeEquals(expected, proof))
        {
            response.Dispose();
            throw new InvalidOperationException("The endpoint challenge proof does not match the shared key.");
        }

        ServerNonce = serverNonce;
        return response;
    }

    public HttpRequestMessage CreateAuthenticateRequest(
        IReadOnlyList<string> authorizationValues,
        byte[]? fixedAuthNonce = null,
        Action<HttpRequestMessage>? mutate = null)
    {
        if (ClientNonce.Length != H3LocalTrust.ValueSize || ServerNonce.Length != H3LocalTrust.ValueSize)
        {
            throw new InvalidOperationException("BeginChallengeAsync must succeed before authentication.");
        }

        AuthNonce = fixedAuthNonce ?? NewNonce();
        string signedAuthorization = authorizationValues.Count == 0 ? string.Empty : authorizationValues[0];
        HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(Endpoint, HttpMethod.Post);
        try
        {
            foreach (string value in authorizationValues)
            {
                Add(request, "Authorization", value);
            }

            Add(request, H3LocalTrust.PhaseHeader, H3LocalTrust.AuthenticatePhase);
            Add(request, H3LocalTrust.NonceHeader, H3LocalTrust.EncodeBase64Url(AuthNonce));
            Add(request, H3LocalTrust.ServerNonceHeader, H3LocalTrust.EncodeBase64Url(ServerNonce));
            Add(request, H3LocalTrust.ProofHeader, H3LocalTrust.EncodeBase64Url(LocalTrustTestCrypto.IntrospectAuthenticateRequest(Key, Path, ClientNonce, ServerNonce, AuthNonce, signedAuthorization)));
            mutate?.Invoke(request);
            return request;
        }
        catch
        {
            request.Dispose();
            throw;
        }
    }

    public async Task<HttpResponseMessage> AuthenticateAsync(params string[] authorizationValues)
    {
        using HttpResponseMessage challenge = await BeginChallengeAsync();
        using HttpRequestMessage request = CreateAuthenticateRequest(authorizationValues);
        return await _client.SendAsync(request);
    }

    public HttpRequestMessage CreateRevalidateRequest(
        IReadOnlyList<string> authorizationValues,
        bool authenticateDomainProof = false,
        Action<HttpRequestMessage>? mutate = null)
    {
        if (ClientNonce.Length != H3LocalTrust.ValueSize || ServerNonce.Length != H3LocalTrust.ValueSize)
        {
            throw new InvalidOperationException("BeginChallengeAsync must succeed before revalidation.");
        }

        AuthNonce = NewNonce();
        string signedAuthorization = authorizationValues.Count == 0 ? string.Empty : authorizationValues[0];
        HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(Endpoint, HttpMethod.Post);
        try
        {
            foreach (string value in authorizationValues)
            {
                Add(request, "Authorization", value);
            }

            Add(request, H3LocalTrust.PhaseHeader, H3LocalTrust.RevalidatePhase);
            Add(request, H3LocalTrust.NonceHeader, H3LocalTrust.EncodeBase64Url(AuthNonce));
            Add(request, H3LocalTrust.ServerNonceHeader, H3LocalTrust.EncodeBase64Url(ServerNonce));
            byte[] proof = authenticateDomainProof
                ? LocalTrustTestCrypto.IntrospectAuthenticateRequest(Key, Path, ClientNonce, ServerNonce, AuthNonce, signedAuthorization)
                : LocalTrustTestCrypto.IntrospectRevalidateRequest(Key, Path, ClientNonce, ServerNonce, AuthNonce, signedAuthorization);
            Add(request, H3LocalTrust.ProofHeader, H3LocalTrust.EncodeBase64Url(proof));
            mutate?.Invoke(request);
            return request;
        }
        catch
        {
            request.Dispose();
            throw;
        }
    }

    public async Task<HttpResponseMessage> RevalidateAsync(string authorization)
    {
        using HttpResponseMessage challenge = await BeginChallengeAsync();
        using HttpRequestMessage request = CreateRevalidateRequest([authorization]);
        return await _client.SendAsync(request);
    }

    public bool VerifyRevalidateResponseProof(HttpResponseMessage response, byte[] body)
    {
        if (!TryRequireHeader(response, H3LocalTrust.ProofHeader, out byte[] proof))
        {
            return false;
        }

        byte[] expected = LocalTrustTestCrypto.IntrospectRevalidateResponse(Key, Path, ClientNonce, ServerNonce, AuthNonce, body);
        return CryptographicOperations.FixedTimeEquals(expected, proof);
    }

    public bool VerifyResponseProof(HttpResponseMessage response, byte[] body)
    {
        if (!TryRequireHeader(response, H3LocalTrust.ProofHeader, out byte[] proof))
        {
            return false;
        }

        byte[] expected = LocalTrustTestCrypto.IntrospectResponse(Key, Path, ClientNonce, ServerNonce, AuthNonce, body);
        return CryptographicOperations.FixedTimeEquals(expected, proof);
    }

    public void Dispose()
    {
        if (_ownsClient)
        {
            _client.Dispose();
        }
    }

    private static void Add(HttpRequestMessage request, string name, string value)
    {
        if (!request.Headers.TryAddWithoutValidation(name, value))
        {
            throw new InvalidOperationException("The synthetic request header could not be added.");
        }
    }

    private static byte[] RequireHeaderValue(HttpResponseMessage response, string name)
    {
        if (!TryRequireHeader(response, name, out byte[] value))
        {
            throw new InvalidOperationException("The synthetic response lacks one valid local trust header.");
        }

        return value;
    }

    private static bool TryRequireHeader(HttpResponseMessage response, string name, out byte[] value)
    {
        value = [];
        if (!response.Headers.TryGetValues(name, out IEnumerable<string>? values))
        {
            return false;
        }

        string[] array = values.ToArray();
        return array.Length == 1 && H3LocalTrust.TryDecodeBase64Url32(array[0], out value);
    }
}

internal static class FabricTestTrustExtensions
{
    public static byte[] IssueFabricCapability(this H3LocalTrust trust, string subject = FabricTestWire.Subject, string tokenId = FabricTestWire.TokenId)
    {
        if (!trust.TryIssueCapability(subject, tokenId, out string capability)
            || !H3LocalTrust.TryDecodeBase64Url32(capability, out byte[] raw))
        {
            throw new InvalidOperationException("The synthetic trust state could not issue a fabric capability.");
        }

        return raw;
    }

    public static async Task<byte[]> CompleteFabricHelloAsync(
        this FabricTestPeer peer,
        H3LocalTrust trust,
        byte[] key,
        string subject = FabricTestWire.Subject,
        string tokenId = FabricTestWire.TokenId,
        CancellationToken cancellationToken = default)
    {
        byte[] capability = trust.IssueFabricCapability(subject, tokenId);
        byte[] clientNonce = LocalTrustHttpPeer.NewNonce();
        await peer.WriteFrameAsync(
            FabricTestWire.Hello,
            LocalTrustTestCrypto.Payload(clientNonce, LocalTrustTestCrypto.FabricHello(key, clientNonce)),
            cancellationToken);

        FabricWireFrame? challenge = await peer.ReadFrameAsync(cancellationToken);
        if (!challenge.HasValue)
        {
            throw new IOException("The listener closed before sending the fabric challenge.");
        }

        FabricWireFrame challengeFrame = challenge.Value;
        if (challengeFrame.Version != FabricProtocol.Version
            || challengeFrame.Type != FabricTestWire.Challenge
            || challengeFrame.Payload.Length != FabricProtocol.HandshakePayloadSize)
        {
            throw new IOException("The listener sent an invalid fabric challenge.");
        }

        byte[] serverNonce = challengeFrame.Payload[..H3LocalTrust.ValueSize];
        byte[] proof = challengeFrame.Payload[H3LocalTrust.ValueSize..];
        byte[] expected = LocalTrustTestCrypto.FabricChallenge(key, clientNonce, serverNonce);
        if (!CryptographicOperations.FixedTimeEquals(expected, proof))
        {
            throw new IOException("The listener fabric challenge proof is invalid.");
        }

        return capability;
    }

    public static async Task<byte[]> WriteAuthenticatedOpenAsync(
        this FabricTestPeer peer,
        H3LocalTrust trust,
        byte[] key,
        byte[] openJson,
        string subject = FabricTestWire.Subject,
        string tokenId = FabricTestWire.TokenId,
        CancellationToken cancellationToken = default)
    {
        byte[] capability = await peer.CompleteFabricHelloAsync(trust, key, subject, tokenId, cancellationToken);
        byte[] openPayload = new byte[capability.Length + openJson.Length];
        capability.CopyTo(openPayload, 0);
        openJson.CopyTo(openPayload, capability.Length);
        await peer.WriteFrameAsync(FabricTestWire.Open, openPayload, cancellationToken);
        return capability;
    }
}
