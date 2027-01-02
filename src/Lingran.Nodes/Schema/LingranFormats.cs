namespace Lingran.Nodes;

/// <summary>Wire-format identifiers and media type used by Lingran v1. No legacy format is accepted.</summary>
public static class LingranFormats
{
    /// <summary>Identifier for a standalone node manifest.</summary>
    public const string Manifest = "lingran-manifest";

    /// <summary>Identifier for a standalone credential document.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="wire format identifier constant, not a secret"
    public const string Credentials = "lingran-credentials";

    /// <summary>Identifier for a native configuration document (manifest plus optional credentials).</summary>
    public const string Config = "lingran-config";

    /// <summary>Identifier for a persisted local snapshot.</summary>
    public const string Snapshot = "lingran-snapshot";
}
