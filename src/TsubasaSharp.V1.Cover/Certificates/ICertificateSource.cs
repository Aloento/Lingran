namespace TsubasaSharp.V1.Cover.Certificates;

/// <summary>How a certificate source obtains its certificate material.</summary>
public enum CertificateSourceKind
{
    ManualPem,
    ManualPfx,
    Acme,
    SelfSigned,
    Other,
}

/// <summary>A hint from a source that its certificate should be reloaded. Carries no secret material.</summary>
public sealed record CertificateReloadSignal(string Reason, DateTimeOffset ObservedAt);

/// <summary>
/// Pluggable certificate supply for the cover HTTPS listeners. An ACME operator, a manual file
/// loader, or a test source can implement this interface. Implementations must return an exportable
/// leaf certificate with its private key; the manager validates expiry, domains, chain order,
/// self-signed policy and key usability before a certificate is ever served.
/// </summary>
public interface ICertificateSource : IAsyncDisposable
{
    /// <summary>Non-secret display name of the source.</summary>
    string Name { get; }

    /// <summary>Source kind used for status and risk classification.</summary>
    CertificateSourceKind Kind { get; }

    /// <summary>Loads the current candidate certificate. Returns a failure result instead of throwing for operator-fixable errors.</summary>
    ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken);

    /// <summary>Yields when the source believes a reload should be attempted (for example, watched files changed or ACME renewed a certificate).</summary>
    IAsyncEnumerable<CertificateReloadSignal> WatchAsync(CancellationToken cancellationToken);
}

internal static class CertificateSignalHelpers
{
    public static async IAsyncEnumerable<T> EmptyAsync<T>()
    {
        await Task.CompletedTask.ConfigureAwait(false);
        yield break;
    }
}
