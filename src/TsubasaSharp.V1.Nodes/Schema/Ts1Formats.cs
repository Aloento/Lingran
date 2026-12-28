namespace TsubasaSharp.V1.Nodes;

/// <summary>Wire-format identifiers and media type used by TS1 v1. No legacy format is accepted.</summary>
public static class Ts1Formats
{
    /// <summary>Identifier for a standalone node manifest.</summary>
    public const string Manifest = "ts1-manifest";

    /// <summary>Identifier for a standalone credential document.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="wire format identifier constant, not a secret"
    public const string Credentials = "ts1-credentials";

    /// <summary>Identifier for a native configuration document (manifest plus optional credentials).</summary>
    public const string Config = "ts1-config";

    /// <summary>Identifier for a persisted local snapshot.</summary>
    public const string Snapshot = "ts1-snapshot";

    /// <summary>Prefix of this project's own share URI format.</summary>
    public const string ShareUriPrefix = "ts1://share/1/";

    /// <summary>The only accepted subscription response media type.</summary>
    public const string SubscriptionMediaType = "application/ts1-manifest+json";
}
