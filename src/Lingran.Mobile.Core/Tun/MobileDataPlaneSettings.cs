using System.Text;
using System.Text.Json;

namespace Lingran.Mobile.Core.Tun;

/// <summary>Platform-neutral mobile data plane selected by the operator-controlled switch file.</summary>
public enum MobileDataPlaneKind
{
    /// <summary>Existing configured QUIC-L3 path (default and fallback).</summary>
    L3Quic,
    /// <summary>ClientHost global TUN data plane; only usable when a shared dispatch host is supplied.</summary>
    ClientHostTun,
}

/// <summary>Validated non-secret mobile data plane selection.</summary>
public sealed record MobileDataPlaneSettings(MobileDataPlaneKind Kind)
{
    /// <summary>Default selection: keep the existing QUIC-L3 path.</summary>
    public static MobileDataPlaneSettings Default { get; } = new(MobileDataPlaneKind.L3Quic);

    /// <summary>File spelling for diagnostics and documentation.</summary>
    public string WireName => Kind switch
    {
        MobileDataPlaneKind.ClientHostTun => "clienthost-tun",
        _ => "l3-quic",
    };
}

/// <summary>Result of loading the explicit mobile data-plane switch; failures are fail-closed.</summary>
public sealed record MobileDataPlaneLoadResult(bool IsValid, MobileDataPlaneSettings? Settings, string? Code, string? Message)
{
    internal static MobileDataPlaneLoadResult Success(MobileDataPlaneKind kind) =>
        new(true, new MobileDataPlaneSettings(kind), null, null);

    internal static MobileDataPlaneLoadResult Failure(string code, string message) =>
        new(false, null, code, message);
}

/// <summary>
/// Strict loader for the mobile-private <c>data-plane.json</c> switch. The file is deliberately
/// separate from the shared client schema: mobile builds must not change shared configuration to
/// opt in. An absent file selects the existing <c>l3-quic</c> path. Present files must contain
/// exactly <c>{"schema":1,"dataPlane":"l3-quic"|"clienthost-tun"}</c>; oversized, unreadable,
/// malformed or unknown values fail closed and never fall back silently.
/// </summary>
public static class MobileDataPlaneConfigLoader
{
    public const string FileName = "data-plane.json";
    public const int SchemaVersion = 1;
    public const int MaxFileBytes = 4096;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Loads the switch from <paramref name="path"/>; a missing file means the default l3-quic path.</summary>
    public static async ValueTask<MobileDataPlaneLoadResult> LoadAsync(string path, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(path))
            return MobileDataPlaneLoadResult.Failure("mobile.data_plane.config_unreadable", "The mobile data-plane switch path is empty.");
        cancellationToken.ThrowIfCancellationRequested();
        byte[] bytes;
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (stream.Length > MaxFileBytes)
                return MobileDataPlaneLoadResult.Failure("mobile.data_plane.config_too_large", "The mobile data-plane switch exceeds the maximum file size.");
            var buffer = new byte[MaxFileBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                total += read;
            }
            if (total > MaxFileBytes)
                return MobileDataPlaneLoadResult.Failure("mobile.data_plane.config_too_large", "The mobile data-plane switch exceeds the maximum file size.");
            bytes = buffer.AsSpan(0, total).ToArray();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (FileNotFoundException) { return MobileDataPlaneLoadResult.Success(MobileDataPlaneKind.L3Quic); }
        catch (DirectoryNotFoundException) { return MobileDataPlaneLoadResult.Success(MobileDataPlaneKind.L3Quic); }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException
            or ArgumentException or System.Security.SecurityException)
        {
            return MobileDataPlaneLoadResult.Failure("mobile.data_plane.config_unreadable", "The mobile data-plane switch could not be read.");
        }
        return Parse(bytes);
    }

    /// <summary>Parses and strictly validates switch bytes; exposed for deterministic unit tests.</summary>
    public static MobileDataPlaneLoadResult Parse(ReadOnlyMemory<byte> bytes)
    {
        ReadOnlySpan<byte> span = bytes.Span;
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF) span = span[3..];
        if (span.IsEmpty)
            return MobileDataPlaneLoadResult.Failure("mobile.data_plane.config_invalid", "The mobile data-plane switch must be a JSON object.");
        try
        {
            // Validate UTF-8 explicitly so malformed bytes cannot be silently replaced by the JSON reader.
            _ = StrictUtf8.GetString(span);
            using JsonDocument document = JsonDocument.Parse(span.ToArray(), new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4,
            });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return Invalid("The mobile data-plane switch must be a JSON object.");
            bool hasSchema = false, hasDataPlane = false;
            int schema = 0;
            string? dataPlane = null;
            foreach (JsonProperty property in root.EnumerateObject())
            {
                if (property.NameEquals("schema"))
                {
                    if (hasSchema) return Invalid("The mobile data-plane switch contains a duplicate schema property.");
                    hasSchema = true;
                    if (property.Value.ValueKind != JsonValueKind.Number || !property.Value.TryGetInt32(out schema))
                        return Invalid("The mobile data-plane switch schema must be the integer 1.");
                }
                else if (property.NameEquals("dataPlane"))
                {
                    if (hasDataPlane) return Invalid("The mobile data-plane switch contains a duplicate dataPlane property.");
                    hasDataPlane = true;
                    if (property.Value.ValueKind != JsonValueKind.String)
                        return Invalid("The mobile data-plane switch dataPlane must be a string.");
                    dataPlane = property.Value.GetString();
                }
                else
                {
                    return Invalid("The mobile data-plane switch contains an unknown property.");
                }
            }
            if (!hasSchema || !hasDataPlane || schema != SchemaVersion)
                return Invalid("The mobile data-plane switch requires schema 1 and dataPlane.");
            return dataPlane switch
            {
                "l3-quic" => MobileDataPlaneLoadResult.Success(MobileDataPlaneKind.L3Quic),
                "clienthost-tun" => MobileDataPlaneLoadResult.Success(MobileDataPlaneKind.ClientHostTun),
                _ => Invalid("The mobile data-plane switch dataPlane must be l3-quic or clienthost-tun."),
            };
        }
        catch (DecoderFallbackException)
        {
            return Invalid("The mobile data-plane switch must be valid UTF-8.");
        }
        catch (JsonException)
        {
            return Invalid("The mobile data-plane switch is not valid JSON.");
        }
    }

    private static MobileDataPlaneLoadResult Invalid(string message) =>
        MobileDataPlaneLoadResult.Failure("mobile.data_plane.config_invalid", message);
}
