namespace Lingran.Mobile.iOS.Core;

/// <summary>Explicit file locations for the mobile configuration inside the shared App Group container.</summary>
public sealed record IosL3ConfigPaths(string ConfigPath, string SecretFileRoot, string TrustRootPemPath);

/// <summary>App Group and file layout shared by the containing app and the packet-tunnel extension.</summary>
public static class IosL3AppGroup
{
    /// <summary>App Group identifier declared in both Entitlements.plist files and provisioning profiles.</summary>
    public const string Identifier = "group.to.aloen.lingran";
    public const string ConfigFileName = "l3-client.json";
    public const string TrustRootFileName = "trust-roots.pem";
    public const string SecretsDirectoryName = "secrets";

    /// <summary>Maps an App Group container root to the exact configuration paths read by the extension.</summary>
    public static IosL3ConfigPaths CreatePaths(string containerRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(containerRoot);
        return new IosL3ConfigPaths(
            Path.Combine(containerRoot, ConfigFileName),
            Path.Combine(containerRoot, SecretsDirectoryName),
            Path.Combine(containerRoot, TrustRootFileName));
    }
}
