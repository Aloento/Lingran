using System.Text;

namespace TsubasaSharp.V1.Config;

/// <summary>
/// Strict JSON entry point for the version 1 configuration documents. Parsing
/// never performs file, network, secret-store or certificate access.
/// Serialization validates first and emits a stable, canonical UTF-8 document.
/// </summary>
public static class ConfigCodec
{
    /// <summary>Parses a server document from JSON text. A leading UTF-8 BOM is accepted.</summary>
    public static ConfigResult<ServerConfig> ParseServer(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        var bytes = Encoding.UTF8.GetBytes(json);
        return ParseServer(bytes);
    }

    /// <summary>Parses a server document from UTF-8 bytes.</summary>
    public static ConfigResult<ServerConfig> ParseServer(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length > ConfigLimits.MaxDocumentBytes)
        {
            return TooLarge<ServerConfig>();
        }

        return ConfigJsonReader.ParseServer(utf8);
    }

    /// <summary>Parses a client document from JSON text. A leading UTF-8 BOM is accepted.</summary>
    public static ConfigResult<ClientConfig> ParseClient(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        var bytes = Encoding.UTF8.GetBytes(json);
        return ParseClient(bytes);
    }

    /// <summary>Parses a client document from UTF-8 bytes.</summary>
    public static ConfigResult<ClientConfig> ParseClient(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length > ConfigLimits.MaxDocumentBytes)
        {
            return TooLarge<ClientConfig>();
        }

        return ConfigJsonReader.ParseClient(utf8);
    }

    /// <summary>
    /// Validates and writes a server document in canonical property order with
    /// two-space indentation, LF line endings and a trailing LF. Secret reference
    /// names are written because the result must round-trip; use
    /// <see cref="SerializeRedacted"/> for logs and display.
    /// </summary>
    public static string Serialize(ServerConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        ThrowIfInvalid(ConfigValidator.Validate(config));
        return ConfigJsonWriter.WriteServer(config, redacted: false);
    }

    /// <inheritdoc cref="Serialize(ServerConfig)"/>
    public static string Serialize(ClientConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        ThrowIfInvalid(ConfigValidator.Validate(config));
        return ConfigJsonWriter.WriteClient(config, redacted: false);
    }

    /// <summary>
    /// Validates and writes a display-safe server document. Secret reference
    /// names are replaced with "***" and the document carries a marker that the
    /// parser rejects; it is not an importable configuration.
    /// </summary>
    public static string SerializeRedacted(ServerConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        ThrowIfInvalid(ConfigValidator.Validate(config));
        return ConfigJsonWriter.WriteServer(config, redacted: true);
    }

    /// <inheritdoc cref="SerializeRedacted(ServerConfig)"/>
    public static string SerializeRedacted(ClientConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        ThrowIfInvalid(ConfigValidator.Validate(config));
        return ConfigJsonWriter.WriteClient(config, redacted: true);
    }

    private static void ThrowIfInvalid(IReadOnlyList<ConfigDiagnostic> diagnostics)
    {
        if (diagnostics.Count != 0)
        {
            throw new ConfigValidationException(diagnostics);
        }
    }

    private static ConfigResult<T> TooLarge<T>() where T : class
    {
        var bag = new DiagnosticBag();
        bag.Add(ConfigErrorCodes.DocumentTooLarge, "$");
        return ConfigResult<T>.Invalid(bag.ToArray());
    }
}
