using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace TsubasaSharp.Acme;

/// <summary>Raised when persisted ACME state is corrupt, incomplete, unsupported or cannot be used safely. The original file is never modified in this case.</summary>
public class AcmeStateException : Exception
{
    public AcmeStateException(string message, Exception? innerException = null) : base(message, innerException)
    {
    }
}

/// <summary>Raised when a state file or directory grants access to someone other than the current user. Nothing is auto-repaired; an operator must fix the permissions explicitly.</summary>
public sealed class AcmeStateSecurityException : AcmeStateException
{
    public AcmeStateSecurityException(string message, Exception? innerException = null) : base(message, innerException)
    {
    }
}

/// <summary>Raised when another process holds the account-key generation lock longer than the configured timeout.</summary>
public sealed class AcmeStateLockTimeoutException : Exception
{
    public AcmeStateLockTimeoutException(string message, Exception? innerException = null) : base(message, innerException)
    {
    }
}

/// <summary>
/// Durable store for the ACME account private key. GetOrCreateAsync must generate exactly one
/// key even when called concurrently from several processes; callers own and dispose returned keys.
/// </summary>
public interface IAccountKeyStore
{
    ValueTask<bool> ExistsAsync(CancellationToken cancellationToken = default);

    /// <summary>Loads and validates the stored account key, or returns null when none is stored. The caller owns the returned key.</summary>
    ValueTask<AcmeAccountKey?> LoadAsync(CancellationToken cancellationToken = default);

    /// <summary>Returns the existing account key, or creates and durably stores one. The caller owns the returned key.</summary>
    ValueTask<AcmeAccountKey> GetOrCreateAsync(Func<AcmeAccountKey> keyFactory, CancellationToken cancellationToken = default);
}

/// <summary>Durable store for the single in-flight ACME order (including its pending certificate private key).</summary>
public interface IOrderStore
{
    ValueTask<AcmePendingOrder?> LoadAsync(CancellationToken cancellationToken = default);

    ValueTask SaveAsync(AcmePendingOrder order, CancellationToken cancellationToken = default);

    ValueTask DeleteAsync(CancellationToken cancellationToken = default);
}

/// <summary>Durable store for the last successfully installed certificate chain and its private key.</summary>
public interface ICertificateStore
{
    ValueTask<AcmeStoredCertificate?> LoadAsync(CancellationToken cancellationToken = default);

    ValueTask SaveAsync(AcmeStoredCertificate certificate, CancellationToken cancellationToken = default);

    ValueTask DeleteAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// A DNS-01 challenge that was shown to a human or operator and is waiting for manual action.
/// It is persisted with the pending order so that a different process can resume validation.
/// </summary>
public sealed class AcmeStoredChallengePlan
{
    public required string AuthorizationUrl { get; init; }

    /// <summary>Normalized identifier without a wildcard prefix.</summary>
    public required string BaseDomain { get; init; }

    public bool IsWildcard { get; init; }

    public required AcmeChallengeType Type { get; init; }

    public required string ChallengeUrl { get; init; }

    public required string Token { get; init; }

    public DateTimeOffset? Expires { get; init; }

    public required string RecordName { get; init; }

    public required string RecordValue { get; init; }

    public override string ToString() => $"AcmeStoredChallengePlan({BaseDomain}{(IsWildcard ? " (wildcard)" : string.Empty)}, {RecordName})";
}

/// <summary>
/// The single pending ACME order. It holds the certificate private key needed to finalize the
/// order, so ToString never prints key material and file stores keep it in a current-user-only file.
/// </summary>
public sealed class AcmePendingOrder
{
    public const int CurrentVersion = 1;

    public int Version { get; init; } = CurrentVersion;

    public required string OrderId { get; init; }

    public required string AccountThumbprint { get; init; }

    public required AcmeChallengeType[] AllowedChallengeTypes { get; init; }

    public required string[] Domains { get; init; }

    public required string OrderUrl { get; init; }

    public required string PrivateKeyPkcs8Base64 { get; init; }

    public string OrderStatus { get; init; } = "pending";

    public string? CertificateUrl { get; init; }

    public AcmeStoredChallengePlan[] Plans { get; init; } = [];

    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset UpdatedAt { get; init; }

    public override string ToString() => $"AcmePendingOrder(OrderId={OrderId}, Status={OrderStatus}, Domains={Domains.Length}, Plans={Plans.Length}, PrivateKey=[redacted])";
}

/// <summary>
/// The last certificate that should be installed. Holds the private key, so ToString redacts it
/// and file stores use current-user-only permissions. A new successful issuance replaces the
/// record atomically; failed renewals never touch it.
/// </summary>
public sealed class AcmeStoredCertificate
{
    public const int CurrentVersion = 1;

    public int Version { get; init; } = CurrentVersion;

    public required string[] Domains { get; init; }

    public required string CertificateChainPem { get; init; }

    public required string PrivateKeyPkcs8Base64 { get; init; }

    public required DateTimeOffset NotBefore { get; init; }

    public required DateTimeOffset NotAfter { get; init; }

    public required DateTimeOffset IssuedAt { get; init; }

    public required string OrderId { get; init; }

    public override string ToString() => $"AcmeStoredCertificate(Domains={string.Join(',', Domains)}, NotBefore={NotBefore:O}, NotAfter={NotAfter:O}, PrivateKey=[redacted])";

    /// <summary>Captures a validated bundle for persistence. The caller's bundle is not modified.</summary>
    public static AcmeStoredCertificate FromBundle(TlsCertificateBundle bundle, string orderId, DateTimeOffset issuedAt)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        ArgumentException.ThrowIfNullOrWhiteSpace(orderId);
        byte[] pkcs8 = bundle.PrivateKey.ExportPkcs8PrivateKey();
        try
        {
            return new AcmeStoredCertificate
            {
                Domains = bundle.Domains.ToArray(),
                CertificateChainPem = bundle.CertificateChainPem,
                PrivateKeyPkcs8Base64 = Convert.ToBase64String(pkcs8),
                NotBefore = bundle.NotBefore,
                NotAfter = bundle.NotAfter,
                IssuedAt = issuedAt,
                OrderId = orderId,
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    /// <summary>Re-imports the private key and validates the stored chain against the stored domains, producing a fresh bundle that owns its key.</summary>
    public TlsCertificateBundle CreateBundle(DateTimeOffset now, X509Certificate2Collection? trustedRoots = null)
    {
        if (Domains is null || Domains.Length == 0)
        {
            throw new AcmeStateException("The stored certificate record has no domains.");
        }

        byte[] pkcs8;
        try
        {
            pkcs8 = Convert.FromBase64String(PrivateKeyPkcs8Base64);
        }
        catch (FormatException ex)
        {
            throw new AcmeStateException("The stored certificate private key is not valid base64.", ex);
        }

        ECDsa key = ECDsa.Create();
        try
        {
            key.ImportPkcs8PrivateKey(pkcs8, out int bytesRead);
            if (bytesRead != pkcs8.Length)
            {
                throw new AcmeStateException("The stored certificate private key is not a valid PKCS#8 EC private key.");
            }

            return CertificateBundleValidator.CreateAndValidate(CertificateChainPem, Domains, key, now, trustedRoots);
        }
        catch (CertificateValidationException ex)
        {
            key.Dispose();
            throw new AcmeStateException($"The stored certificate failed local validation: {ex.Message}", ex);
        }
        catch (CryptographicException ex)
        {
            key.Dispose();
            throw new AcmeStateException("The stored certificate private key could not be imported.", ex);
        }
        catch (ArgumentException ex)
        {
            key.Dispose();
            throw new AcmeStateException($"The stored certificate record is invalid: {ex.Message}", ex);
        }
        catch (Exception)
        {
            key.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }
}

internal sealed class AcmeAccountKeyDocument
{
    public int Version { get; set; }

    public string? Algorithm { get; set; }

    public string? PrivateKeyPkcs8Base64 { get; set; }

    public string? Thumbprint { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
}

internal static class AcmeSecretJson
{
    public static readonly JsonSerializerOptions Options = CreateOptions();

    public static byte[] SerializeToUtf8Bytes<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Options);

    public static T Deserialize<T>(byte[] utf8, string fileName) where T : class
    {
        try
        {
            T? value = JsonSerializer.Deserialize<T>(utf8, Options);
            if (value is null)
            {
                throw Invalid(fileName, "the JSON document is null");
            }

            return value;
        }
        catch (JsonException ex)
        {
            throw Invalid(fileName, "the JSON document is malformed or contains unexpected members", ex);
        }
        catch (NotSupportedException ex)
        {
            throw Invalid(fileName, "the JSON document uses an unsupported shape", ex);
        }
    }

    public static AcmeStateException Invalid(string fileName, string detail, Exception? innerException = null) =>
        new($"The ACME state file {fileName} is invalid: {detail}. The file was left untouched; repair or remove it explicitly before retrying.", innerException);

    private static JsonSerializerOptions CreateOptions()
    {
        JsonSerializerOptions options = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
        };
        options.Converters.Add(new JsonStringEnumConverter());
        options.MakeReadOnly();
        return options;
    }
}

internal static class AcmeSecretStateValidation
{
    public const string AccountKeyFileName = "account-key.json";
    public const string OrderFileName = "pending-order.json";
    public const string CertificateFileName = "certificate.json";

    public static void ValidateAccountKeyDocument(AcmeAccountKeyDocument document)
    {
        if (document.Version != 1)
        {
            throw AcmeSecretJson.Invalid(AccountKeyFileName, $"unsupported version {document.Version}");
        }

        if (!string.Equals(document.Algorithm, "ES256", StringComparison.Ordinal))
        {
            throw AcmeSecretJson.Invalid(AccountKeyFileName, "algorithm is not ES256");
        }

        RequireText(document.Thumbprint, AccountKeyFileName, "thumbprint", 256);
        ValidatePkcs8(document.PrivateKeyPkcs8Base64, AccountKeyFileName, "account private key");
    }

    public static void ValidatePendingOrder(AcmePendingOrder order)
    {
        ArgumentNullException.ThrowIfNull(order);
        const string fileName = OrderFileName;
        if (order.Version != AcmePendingOrder.CurrentVersion)
        {
            throw AcmeSecretJson.Invalid(fileName, $"unsupported version {order.Version}");
        }

        RequireText(order.OrderId, fileName, "order id", 512);
        RequireText(order.AccountThumbprint, fileName, "account thumbprint", 256);
        ValidateDomains(order.Domains, fileName);
        if (order.AllowedChallengeTypes is null || order.AllowedChallengeTypes.Length == 0)
        {
            throw AcmeSecretJson.Invalid(fileName, "the allowed challenge type list is empty");
        }

        HashSet<AcmeChallengeType> seenTypes = new();
        foreach (AcmeChallengeType type in order.AllowedChallengeTypes)
        {
            if (type is not (AcmeChallengeType.Http01 or AcmeChallengeType.Dns01 or AcmeChallengeType.TlsAlpn01) || !seenTypes.Add(type))
            {
                throw AcmeSecretJson.Invalid(fileName, "the allowed challenge type list contains an unknown or duplicate type");
            }
        }

        ValidateHttpsUrl(order.OrderUrl, fileName, "order URL");
        if (order.CertificateUrl is not null)
        {
            ValidateHttpsUrl(order.CertificateUrl, fileName, "certificate URL");
        }

        RequireText(order.OrderStatus, fileName, "order status", 64);
        ValidatePkcs8(order.PrivateKeyPkcs8Base64, fileName, "order private key");
        if (order.Plans is null)
        {
            throw AcmeSecretJson.Invalid(fileName, "challenge plans are missing");
        }

        HashSet<string> authorizationUrls = new(StringComparer.Ordinal);
        foreach (AcmeStoredChallengePlan plan in order.Plans)
        {
            if (plan is null)
            {
                throw AcmeSecretJson.Invalid(fileName, "a challenge plan is null");
            }

            ValidatePlan(plan, fileName);
            if (!authorizationUrls.Add(plan.AuthorizationUrl))
            {
                throw AcmeSecretJson.Invalid(fileName, "duplicate challenge plans exist for one authorization");
            }
        }
    }

    public static void ValidateStoredCertificate(AcmeStoredCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        const string fileName = CertificateFileName;
        if (certificate.Version != AcmeStoredCertificate.CurrentVersion)
        {
            throw AcmeSecretJson.Invalid(fileName, $"unsupported version {certificate.Version}");
        }

        ValidateDomains(certificate.Domains, fileName);
        if (string.IsNullOrWhiteSpace(certificate.CertificateChainPem) || certificate.CertificateChainPem.Length > 512 * 1024
            || !certificate.CertificateChainPem.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal)
            || !certificate.CertificateChainPem.Contains("-----END CERTIFICATE-----", StringComparison.Ordinal))
        {
            throw AcmeSecretJson.Invalid(fileName, "certificateChainPem is missing or not a PEM certificate chain");
        }

        ValidatePkcs8(certificate.PrivateKeyPkcs8Base64, fileName, "certificate private key");
        if (certificate.NotAfter <= certificate.NotBefore)
        {
            throw AcmeSecretJson.Invalid(fileName, "the certificate validity interval is empty or reversed");
        }

        RequireText(certificate.OrderId, fileName, "order id", 512);
    }

    public static byte[] DecodePkcs8(string? base64, string fileName, string label)
    {
        if (string.IsNullOrWhiteSpace(base64) || base64.Length > 32 * 1024)
        {
            throw AcmeSecretJson.Invalid(fileName, $"{label} is missing or too large");
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(base64);
        }
        catch (FormatException ex)
        {
            throw AcmeSecretJson.Invalid(fileName, $"{label} is not valid base64", ex);
        }

        try
        {
            if (bytes.Length < 32 || bytes.Length > 16 * 1024)
            {
                throw AcmeSecretJson.Invalid(fileName, $"{label} has an implausible length");
            }

            using ECDsa key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(bytes, out int bytesRead);
            if (bytesRead != bytes.Length)
            {
                throw AcmeSecretJson.Invalid(fileName, $"{label} is not a valid PKCS#8 EC private key");
            }
        }
        catch (CryptographicException ex)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw AcmeSecretJson.Invalid(fileName, $"{label} is not a valid PKCS#8 EC private key", ex);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw;
        }

        return bytes;
    }

    private static void ValidatePkcs8(string? base64, string fileName, string label)
    {
        byte[] bytes = DecodePkcs8(base64, fileName, label);
        CryptographicOperations.ZeroMemory(bytes);
    }

    private static void ValidatePlan(AcmeStoredChallengePlan plan, string fileName)
    {
        if (plan.Type != AcmeChallengeType.Dns01)
        {
            throw AcmeSecretJson.Invalid(fileName, "only DNS-01 challenges can be deferred as manual plans");
        }

        ValidateHttpsUrl(plan.AuthorizationUrl, fileName, "authorization URL");
        ValidateHttpsUrl(plan.ChallengeUrl, fileName, "challenge URL");
        RequireText(plan.Token, fileName, "challenge token", 512);
        RequireOpaque(plan.Token, fileName, "challenge token");
        RequireText(plan.RecordName, fileName, "TXT record name", 512);
        RequireText(plan.RecordValue, fileName, "TXT record value", 512);
        RequireOpaque(plan.RecordValue, fileName, "TXT record value");

        string baseDomain;
        try
        {
            baseDomain = AcmeDnsNames.Normalize(plan.BaseDomain);
        }
        catch (ArgumentException ex)
        {
            throw AcmeSecretJson.Invalid(fileName, "a challenge plan has an invalid base domain", ex);
        }

        if (!string.Equals(baseDomain, plan.BaseDomain, StringComparison.Ordinal) || baseDomain.StartsWith("*.", StringComparison.Ordinal))
        {
            throw AcmeSecretJson.Invalid(fileName, "a challenge plan base domain is not normalized or still contains a wildcard");
        }

        if (!string.Equals(plan.RecordName, "_acme-challenge." + baseDomain, StringComparison.Ordinal))
        {
            throw AcmeSecretJson.Invalid(fileName, "a challenge plan record name does not match its base domain");
        }
    }

    private static void ValidateDomains(string[]? domains, string fileName)
    {
        if (domains is null || domains.Length == 0)
        {
            throw AcmeSecretJson.Invalid(fileName, "the domain list is empty");
        }

        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (string domain in domains)
        {
            string normalized;
            try
            {
                normalized = AcmeDnsNames.Normalize(domain);
            }
            catch (ArgumentException ex)
            {
                throw AcmeSecretJson.Invalid(fileName, "the domain list contains an invalid name", ex);
            }

            if (!string.Equals(normalized, domain, StringComparison.Ordinal) || !seen.Add(normalized))
            {
                throw AcmeSecretJson.Invalid(fileName, "the domain list contains an unnormalized or duplicate name");
            }
        }
    }

    private static void ValidateHttpsUrl(string? value, string fileName, string label)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 2048
            || !Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw AcmeSecretJson.Invalid(fileName, $"{label} is not an absolute https URL");
        }
    }

    private static void RequireText(string? value, string fileName, string label, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > maxLength)
        {
            throw AcmeSecretJson.Invalid(fileName, $"{label} is missing or too long");
        }
    }

    private static void RequireOpaque(string? value, string fileName, string label)
    {
        foreach (char c in value ?? string.Empty)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c))
            {
                throw AcmeSecretJson.Invalid(fileName, $"{label} contains whitespace or control characters");
            }
        }
    }
}
