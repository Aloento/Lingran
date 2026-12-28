using System.Security;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost;

internal static class CertificateMaterialPolicy
{
    internal static IReadOnlyList<HostDiagnostic> CheckExternalFilesAllowed(CertificateConfig certificate, bool allowed)
    {
        if (allowed) return [];
        var paths = certificate switch
        {
            ManualPemCertificateConfig => new[] { "$.certificate.certificate", "$.certificate.privateKey" },
            ManualPfxCertificateConfig => new[] { "$.certificate.file" },
            _ => Array.Empty<string>(),
        };
        if (paths.Length == 0) return [];
        const string message = "Manual certificate material is disabled. Set ServerHostOptions.AllowExternalCertificateFiles (CLI --allow-external-certificate-files) to explicitly allow it.";
        return paths.Select(path => new HostDiagnostic(HostErrorCodes.ExternalCertificatePathNotAllowed, path, message)).ToArray();
    }
}

/// <summary>
/// Default material provider. It consumes only host-validated configuration, requires the caller's explicit
/// external-file opt-in, resolves paths and passwords through the supplied host dispatcher, and returns
/// certificate sources. It never logs, formats, or embeds secret values in diagnostics.
/// </summary>
public sealed class DefaultCertificateMaterialProvider : ICertificateMaterialProvider
{
    public async ValueTask<CertificateMaterialResult> CreateAsync(CertificateMaterialRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            switch (request.Certificate)
            {
                case AcmeCertificateConfig:
                    return CertificateMaterialResult.Failure(HostErrorCodes.AcmeUnsupported, "$.certificate",
                        "ACME certificate issuance is not implemented by this host. No account, challenge, or certificate request is started.");
                case SelfSignedCertificateConfig selfSigned:
                    if (!selfSigned.AcknowledgeRisk)
                    {
                        return CertificateMaterialResult.Failure(HostErrorCodes.SelfSignedNotAcknowledged,
                            "$.certificate.acknowledgeRisk",
                            "A self-signed certificate requires the explicit acknowledgeRisk=true acknowledgement.");
                    }
                    return CertificateMaterialResult.Success(SelfSignedCertificateSource.Create(request.Domains));
                case ManualPemCertificateConfig pem:
                    return await CreatePemAsync(pem, request, cancellationToken).ConfigureAwait(false);
                case ManualPfxCertificateConfig pfx:
                    return await CreatePfxAsync(pfx, request, cancellationToken).ConfigureAwait(false);
                default:
                    return CertificateMaterialResult.Failure(HostErrorCodes.CertificateProviderFailed, "$.certificate",
                        "The certificate configuration kind is not supported.");
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        { throw; }
        catch (Exception exception)
        {
            return CertificateMaterialResult.Failure(HostErrorCodes.CertificateProviderFailed, "$.certificate",
                "The certificate material provider failed (" + exception.GetType().Name + ").");
        }
    }

    private static async ValueTask<CertificateMaterialResult> CreatePemAsync(
        ManualPemCertificateConfig pem, CertificateMaterialRequest request, CancellationToken cancellationToken)
    {
        var policy = CertificateMaterialPolicy.CheckExternalFilesAllowed(pem, request.AllowExternalCertificateFiles);
        if (policy.Count != 0) return CertificateMaterialResult.Failure(policy);

        var certificate = await ResolveExternalReferenceAsync(
            pem.Certificate, "$.certificate.certificate", request, cancellationToken).ConfigureAwait(false);
        if (certificate.Diagnostic is not null) return CertificateMaterialResult.Failure([certificate.Diagnostic]);
        var privateKey = await ResolveExternalReferenceAsync(
            pem.PrivateKey, "$.certificate.privateKey", request, cancellationToken).ConfigureAwait(false);
        if (privateKey.Diagnostic is not null) return CertificateMaterialResult.Failure([privateKey.Diagnostic]);

        var password = default(SecretValue);
        if (pem.PrivateKeyPassword is not null)
        {
            var resolved = await ResolveSecretAsync(
                pem.PrivateKeyPassword, "$.certificate.privateKeyPassword", request, cancellationToken).ConfigureAwait(false);
            if (resolved.Diagnostic is not null) return CertificateMaterialResult.Failure([resolved.Diagnostic]);
            password = resolved.Value;
        }

        var options = new ManualCertificateOptions
        {
            Name = "manual-pem",
            PemPath = certificate.Path,
            PemKeyPath = privateKey.Path,
            PemKeyPasswordProvider = password.HasValue
                ? CreatePasswordProvider(password)
                : null,
            EnforcePrivateFilePermissions = true,
            WatchForChanges = true,
        };
        return CertificateMaterialResult.Success(ManualCertificateSource.Create(options));
    }

    private static async ValueTask<CertificateMaterialResult> CreatePfxAsync(
        ManualPfxCertificateConfig pfx, CertificateMaterialRequest request, CancellationToken cancellationToken)
    {
        var policy = CertificateMaterialPolicy.CheckExternalFilesAllowed(pfx, request.AllowExternalCertificateFiles);
        if (policy.Count != 0) return CertificateMaterialResult.Failure(policy);

        var file = await ResolveExternalReferenceAsync(
            pfx.File, "$.certificate.file", request, cancellationToken).ConfigureAwait(false);
        if (file.Diagnostic is not null) return CertificateMaterialResult.Failure([file.Diagnostic]);

        var password = default(SecretValue);
        if (pfx.Password is not null)
        {
            var resolved = await ResolveSecretAsync(
                pfx.Password, "$.certificate.password", request, cancellationToken).ConfigureAwait(false);
            if (resolved.Diagnostic is not null) return CertificateMaterialResult.Failure([resolved.Diagnostic]);
            password = resolved.Value;
        }

        var options = new ManualCertificateOptions
        {
            Name = "manual-pfx",
            PfxPath = file.Path,
            PfxPasswordProvider = password.HasValue ? CreatePasswordProvider(password) : null,
            EnforcePrivateFilePermissions = true,
            WatchForChanges = true,
        };
        return CertificateMaterialResult.Success(ManualCertificateSource.Create(options));
    }

    private static Func<CancellationToken, ValueTask<string?>> CreatePasswordProvider(SecretValue secret)
        => token =>
        {
            token.ThrowIfCancellationRequested();
            return ValueTask.FromResult<string?>(secret.Reveal());
        };

    private static async ValueTask<(string? Path, HostDiagnostic? Diagnostic)> ResolveExternalReferenceAsync(
        ExternalReference? reference, string path, CertificateMaterialRequest request, CancellationToken cancellationToken)
    {
        if (reference is null)
            return (null, new HostDiagnostic(HostErrorCodes.CertificatePathInvalid, path, "The certificate external reference is missing."));

        if (reference.Path is not null) return NormalizePath(reference.Path, path);
        if (reference.Secret is null)
            return (null, new HostDiagnostic(HostErrorCodes.CertificatePathInvalid, path, "The certificate external reference has no path or secret."));

        var resolved = await ResolveSecretAsync(reference.Secret, path, request, cancellationToken).ConfigureAwait(false);
        if (resolved.Diagnostic is not null) return (null, resolved.Diagnostic);
        string value;
        try { value = resolved.Value.Reveal(); }
        catch (InvalidOperationException)
        {
            return (null, new HostDiagnostic(HostErrorCodes.ResolverInvalid, path, "The referenced secret is invalid."));
        }
        return NormalizePath(value, path);
    }

    private static (string? Path, HostDiagnostic? Diagnostic) NormalizePath(string value, string path)
    {
        value = value.TrimEnd('\r', '\n');
        if (value.Length is 0 or > ConfigLimits.MaxPathLength || value.Any(char.IsControl))
        {
            return (null, new HostDiagnostic(HostErrorCodes.CertificatePathInvalid, path,
                "The certificate material path is invalid."));
        }
        try
        {
            if (!Path.IsPathFullyQualified(value))
            {
                return (null, new HostDiagnostic(HostErrorCodes.CertificatePathInvalid, path,
                    "The certificate material path must be fully qualified."));
            }
            return (Path.GetFullPath(value), null);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or SecurityException)
        {
            return (null, new HostDiagnostic(HostErrorCodes.CertificatePathInvalid, path,
                "The certificate material path is invalid."));
        }
    }

    private static async ValueTask<(SecretValue Value, HostDiagnostic? Diagnostic)> ResolveSecretAsync(
        SecretReference reference, string path, CertificateMaterialRequest request, CancellationToken cancellationToken)
    {
        SecretResolution resolution;
        try { resolution = await request.ResolveSecretAsync(reference, cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            return (default, new HostDiagnostic(HostErrorCodes.ResolverUnavailable, path, "The referenced secret is unavailable."));
        }
        if (!resolution.IsResolved)
            return (default, SecretFailure(resolution.Failure, path));
        try
        {
            if (!resolution.Value.HasValue)
                return (default, new HostDiagnostic(HostErrorCodes.ResolverInvalid, path, "The referenced secret is invalid."));
            return (resolution.Value, null);
        }
        catch (Exception)
        {
            return (default, new HostDiagnostic(HostErrorCodes.ResolverInvalid, path, "The referenced secret is invalid."));
        }
    }

    private static HostDiagnostic SecretFailure(SecretResolutionFailure failure, string path)
        => failure switch
        {
            SecretResolutionFailure.NotFound => new HostDiagnostic(HostErrorCodes.ResolverNotFound, path, "The referenced secret was not found."),
            SecretResolutionFailure.Invalid => new HostDiagnostic(HostErrorCodes.ResolverInvalid, path, "The referenced secret is invalid."),
            SecretResolutionFailure.UnsupportedKind => new HostDiagnostic(HostErrorCodes.ResolverKindUnsupported, path, "The referenced secret kind is not supported by this host."),
            SecretResolutionFailure.ResolverNotConfigured => new HostDiagnostic(HostErrorCodes.ResolverNotConfigured, path, "No resolver is configured for the referenced secret kind."),
            _ => new HostDiagnostic(HostErrorCodes.ResolverUnavailable, path, "The referenced secret is unavailable."),
        };
}
