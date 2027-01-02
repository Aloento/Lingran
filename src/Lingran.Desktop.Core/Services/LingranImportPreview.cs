using System.Text;
using System.Text.Json;
using Lingran.Nodes;

namespace Lingran.Desktop.Core.Services;

/// <summary>The two non-secret Lingran document kinds that can be previewed.</summary>
public enum LingranImportKind
{
    Manifest,
    Config,
}

/// <summary>One non-secret node field set shown after a Lingran preview. Credential tokens are never copied here.</summary>
public sealed record LingranImportNode(
    string Id,
    string DisplayName,
    string? Region,
    string Host,
    int Port,
    string? ServerName,
    IReadOnlyList<string> Carriers,
    string CredentialId);

/// <summary>An immutable, non-secret preview result. Failures contain only a code and a JSON path.</summary>
public sealed record LingranImportPreview(
    bool IsSuccess,
    LingranImportKind? Kind,
    IReadOnlyList<LingranImportNode> Nodes,
    int RegionGroupCount,
    int HiddenCredentialCount,
    string? ErrorCode,
    string? ErrorPath)
{
    /// <summary>The number of nodes in the preview.</summary>
    public int NodeCount => Nodes.Count;

    /// <summary>Creates a successful preview result.</summary>
    public static LingranImportPreview Success(
        LingranImportKind kind,
        IReadOnlyList<LingranImportNode> nodes,
        int regionGroupCount,
        int hiddenCredentialCount) =>
        new(true, kind, nodes, regionGroupCount, hiddenCredentialCount, null, null);

    /// <summary>Creates a rejected preview with no nodes and no untrusted message text.</summary>
    public static LingranImportPreview Failure(string errorCode, string? errorPath) =>
        new(false, null, Array.Empty<LingranImportNode>(), 0, 0, errorCode, errorPath);
}

/// <summary>Port for strict, read-only Lingran manifest/config preview.</summary>
public interface ILingranImportPreviewService
{
    /// <summary>Parses and previews a Lingran document; never writes state and never returns credential material.</summary>
    LingranImportPreview Preview(string document);
}

/// <summary>Strict Lingran preview backed by the existing manifest and config codecs.</summary>
public sealed class LingranImportPreviewService : ILingranImportPreviewService
{
    /// <inheritdoc />
    public LingranImportPreview Preview(string document)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (string.IsNullOrWhiteSpace(document))
        {
            return LingranImportPreview.Failure("empty_input", null);
        }

        if (Encoding.UTF8.GetByteCount(document) > LingranLimits.MaxDocumentBytes)
        {
            return LingranImportPreview.Failure("too_large", null);
        }

        try
        {
            if (LooksLikeConfig(document))
            {
                LingranConfigDocument? parsed = null;
                try
                {
                    parsed = LingranConfigCodec.Parse(document);
                    IReadOnlyList<LingranImportNode> nodes = ConvertNodes(parsed.Manifest.Nodes);
                    int regions = CountRegionGroups(parsed.Manifest.Nodes);
                    return LingranImportPreview.Success(
                        LingranImportKind.Config, nodes, regions, parsed.Credentials.Count);
                }
                finally
                {
                    parsed?.Dispose();
                }
            }

            LingranNodeManifest manifest = LingranManifestCodec.Parse(document);
            return LingranImportPreview.Success(
                LingranImportKind.Manifest,
                ConvertNodes(manifest.Nodes),
                CountRegionGroups(manifest.Nodes),
                0);
        }
        catch (LingranFormatException ex)
        {
            return LingranImportPreview.Failure(ex.Code, ex.Path);
        }
        catch (Exception)
        {
            return LingranImportPreview.Failure("unexpected", null);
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
                MaxDepth = LingranLimits.MaxJsonDepth,
            });
            return json.RootElement.ValueKind == JsonValueKind.Object
                && json.RootElement.TryGetProperty("format", out JsonElement format)
                && format.ValueKind == JsonValueKind.String
                && string.Equals(format.GetString(), LingranFormats.Config, StringComparison.Ordinal);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static IReadOnlyList<LingranImportNode> ConvertNodes(IReadOnlyList<LingranNode> nodes)
    {
        LingranImportNode[] result = new LingranImportNode[nodes.Count];
        for (int index = 0; index < nodes.Count; index++)
        {
            LingranNode node = nodes[index];
            result[index] = new LingranImportNode(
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

    private static int CountRegionGroups(IReadOnlyList<LingranNode> nodes)
    {
        HashSet<string> regions = new(StringComparer.Ordinal);
        foreach (LingranNode node in nodes)
        {
            regions.Add(string.IsNullOrEmpty(node.Region) ? string.Empty : node.Region);
        }

        return regions.Count;
    }
}
