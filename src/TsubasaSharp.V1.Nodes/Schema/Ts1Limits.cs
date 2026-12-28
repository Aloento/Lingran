namespace TsubasaSharp.V1.Nodes;

/// <summary>Hard limits enforced by the TS1 v1 schemas, subscription reader and snapshot store.</summary>
public static class Ts1Limits
{
    /// <summary>The only schema version accepted by this build.</summary>
    public const int CurrentVersion = 1;

    /// <summary>Maximum UTF-8 size of a single TS1 JSON document (manifest, credential document, config or snapshot).</summary>
    public const int MaxDocumentBytes = 256 * 1024;

    /// <summary>Maximum nesting depth accepted by the strict JSON reader.</summary>
    public const int MaxJsonDepth = 16;

    /// <summary>Maximum number of nodes in one manifest.</summary>
    public const int MaxNodes = 512;

    /// <summary>Maximum number of credentials in one credential document.</summary>
    public const int MaxCredentials = 512;

    /// <summary>Maximum length of a node or credential identifier.</summary>
    public const int MaxIdLength = 64;

    /// <summary>Maximum length of a node display name.</summary>
    public const int MaxDisplayNameLength = 80;

    /// <summary>Maximum length of a region label.</summary>
    public const int MaxRegionLength = 32;

    /// <summary>Maximum length of a host name.</summary>
    public const int MaxHostLength = 253;

    /// <summary>Maximum number of carrier candidate names on one node.</summary>
    public const int MaxCarriers = 8;

    /// <summary>Maximum length of one carrier candidate name.</summary>
    public const int MaxCarrierNameLength = 24;

    /// <summary>Maximum length of an optional credential label.</summary>
    public const int MaxCredentialLabelLength = 80;

    /// <summary>Maximum length of a Base64url token string, in characters.</summary>
    public const int MaxTokenCharacters = 128;

    /// <summary>Maximum UTF-8 size of a TS1 share URI; matches the QR encoder's byte-mode capacity (QR v40-M).</summary>
    public const int MaxShareUriBytes = 2331;

    /// <summary>Maximum length of a snapshot note.</summary>
    public const int MaxNoteLength = 160;

    /// <summary>Maximum length of an opaque policy revision identifier.</summary>
    public const int MaxPolicyRevisionLength = 128;

    /// <summary>Maximum UTF-8 length of a subscription URL supplied to the reader.</summary>
    public const int MaxSubscriptionUriBytes = 4096;
}
