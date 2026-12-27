namespace TsubasaSharp.V1.Cover.Certificates;

/// <summary>Location and reload settings for a manually supplied PEM or PFX certificate.</summary>
public sealed class ManualCertificateOptions
{
    /// <summary>Display name used in status and logs. Defaults to "manual-pem" or "manual-pfx".</summary>
    public string? Name { get; init; }

    /// <summary>PEM file containing the leaf certificate and optionally the chain. Configure exactly one of this or <see cref="PfxPath"/>.</summary>
    public string? PemPath { get; init; }

    /// <summary>Optional separate PKCS#8 private-key PEM file. When omitted the key is read from <see cref="PemPath"/>.</summary>
    public string? PemKeyPath { get; init; }

    /// <summary>PKCS#12 file containing the leaf with its private key and optionally chain certificates.</summary>
    public string? PfxPath { get; init; }

    /// <summary>Supplies the PFX password at load time. Keep it outside configuration files committed to source control.</summary>
    public Func<CancellationToken, ValueTask<string?>>? PfxPasswordProvider { get; init; }

    /// <summary>Supplies the private-key password at load time for encrypted PEM keys.</summary>
    public Func<CancellationToken, ValueTask<string?>>? PemKeyPasswordProvider { get; init; }

    /// <summary>When true (default), certificate and key files accessible to other local users are rejected.</summary>
    public bool EnforcePrivateFilePermissions { get; init; } = true;

    /// <summary>When true (default), changes to the watched files trigger a reload attempt.</summary>
    public bool WatchForChanges { get; init; } = true;

    /// <summary>Polling interval for change detection.</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(1);
}
