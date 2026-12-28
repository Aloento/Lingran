using System.Text;
using System.Text.Json;
using TsubasaSharp.V1.Nodes;

namespace TsubasaSharp.V1.Desktop.Core.Services;

/// <summary>The two non-secret TS1 document kinds that can be previewed.</summary>
public enum Ts1ImportKind
{
    Manifest,
    Config,
}

/// <summary>One non-secret node field set shown after a TS1 preview. Credential tokens are never copied here.</summary>
public sealed record Ts1ImportNode(
    string Id,
    string DisplayName,
    string? Region,
    string Host,
    int Port,
    string? ServerName,
    IReadOnlyList<string> Carriers,
    string CredentialId);

/// <summary>An immutable, non-secret preview result. Failures contain only a code and a JSON path.</summary>
public sealed record Ts1ImportPreview(
    bool IsSuccess,
    Ts1ImportKind? Kind,
    IReadOnlyList<Ts1ImportNode> Nodes,
    int RegionGroupCount,
    int HiddenCredentialCount,
    string? ErrorCode,
    string? ErrorPath)
{
    /// <summary>The number of nodes in the preview.</summary>
    public int NodeCount => Nodes.Count;

    /// <summary>Creates a successful preview result.</summary>
    public static Ts1ImportPreview Success(
        Ts1ImportKind kind,
        IReadOnlyList<Ts1ImportNode> nodes,
        int regionGroupCount,
        int hiddenCredentialCount) =>
        new(true, kind, nodes, regionGroupCount, hiddenCredentialCount, null, null);

    /// <summary>Creates a rejected preview with no nodes and no untrusted message text.</summary>
    public static Ts1ImportPreview Failure(string errorCode, string? errorPath) =>
        new(false, null, Array.Empty<Ts1ImportNode>(), 0, 0, errorCode, errorPath);
}

/// <summary>Port for strict, read-only TS1 manifest/config preview.</summary>
public interface ITs1ImportPreviewService
{
    /// <summary>Parses and previews a TS1 document; never writes state and never returns credential material.</summary>
    Ts1ImportPreview Preview(string document);
}

/// <summary>Strict TS1 preview backed by the existing manifest and config codecs.</summary>
public sealed class Ts1ImportPreviewService : ITs1ImportPreviewService
{
    /// <inheritdoc />
    public Ts1ImportPreview Preview(string document)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (string.IsNullOrWhiteSpace(document))
        {
            return Ts1ImportPreview.Failure("empty_input", null);
        }

        if (Encoding.UTF8.GetByteCount(document) > Ts1Limits.MaxDocumentBytes)
        {
            return Ts1ImportPreview.Failure("too_large", null);
        }

        try
        {
            if (LooksLikeConfig(document))
            {
                Ts1ConfigDocument? parsed = null;
                try
                {
                    parsed = Ts1ConfigCodec.Parse(document);
                    IReadOnlyList<Ts1ImportNode> nodes = ConvertNodes(parsed.Manifest.Nodes);
                    int regions = CountRegionGroups(parsed.Manifest.Nodes);
                    return Ts1ImportPreview.Success(
                        Ts1ImportKind.Config, nodes, regions, parsed.Credentials.Count);
                }
                finally
                {
                    parsed?.Dispose();
                }
            }

            Ts1NodeManifest manifest = Ts1ManifestCodec.Parse(document);
            return Ts1ImportPreview.Success(
                Ts1ImportKind.Manifest,
                ConvertNodes(manifest.Nodes),
                CountRegionGroups(manifest.Nodes),
                0);
        }
        catch (Ts1FormatException ex)
        {
            return Ts1ImportPreview.Failure(ex.Code, ex.Path);
        }
        catch (Exception)
        {
            return Ts1ImportPreview.Failure("unexpected", null);
        }
    }

    private static bool LooksLikeConfig(string document)
    {
        try
        {
            using JsonDocument json = JsonDocument.Parse(document, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = Ts1Limits.MaxJsonDepth,
            });
            return json.RootElement.ValueKind == JsonValueKind.Object
                && json.RootElement.TryGetProperty("format", out JsonElement format)
                && format.ValueKind == JsonValueKind.String
                && string.Equals(format.GetString(), Ts1Formats.Config, StringComparison.Ordinal);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static IReadOnlyList<Ts1ImportNode> ConvertNodes(IReadOnlyList<Ts1Node> nodes)
    {
        Ts1ImportNode[] result = new Ts1ImportNode[nodes.Count];
        for (int index = 0; index < nodes.Count; index++)
        {
            Ts1Node node = nodes[index];
            result[index] = new Ts1ImportNode(
                node.Id,
                node.DisplayName,
                node.Region,
                node.Endpoint.Host,
                node.Endpoint.Port,
                node.Endpoint.ServerName,
                node.Carriers.ToArray(),
                node.CredentialId);
        }

        return result;
    }

    private static int CountRegionGroups(IReadOnlyList<Ts1Node> nodes)
    {
        HashSet<string> regions = new(StringComparer.Ordinal);
        foreach (Ts1Node node in nodes)
        {
            regions.Add(string.IsNullOrEmpty(node.Region) ? string.Empty : node.Region);
        }

        return regions.Count;
    }
}

