using System.Security;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.ServerHost;

/// <summary>Outcome of an explicit configuration-file load. Diagnostics never contain the file path.</summary>
public sealed class ServerConfigurationLoadResult
{
    public ServerConfig? Configuration { get; init; }
    public IReadOnlyList<HostDiagnostic> Diagnostics { get; init; } = [];
    public bool IsValid => Configuration is not null && Diagnostics.Count == 0;

    internal static ServerConfigurationLoadResult Failure(HostDiagnostic diagnostic)
        => new() { Diagnostics = [diagnostic] };

    internal static ServerConfigurationLoadResult Failure(IReadOnlyList<HostDiagnostic> diagnostics)
        => new() { Diagnostics = diagnostics };
}

/// <summary>
/// Strict explicit-path loader for ServerConfig JSON. It reads at most ConfigLimits.MaxDocumentBytes,
/// parses through ConfigCodec and re-runs ConfigValidator. It never searches a default path and never
/// includes the path or underlying OS exception text in diagnostics.
/// </summary>
public static class ServerHostConfigurationLoader
{
    public static async Task<ServerConfigurationLoadResult> LoadAsync(
        string? configurationPath, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(configurationPath))
        {
            return ServerConfigurationLoadResult.Failure(new HostDiagnostic(
                HostErrorCodes.ConfigFilePathRequired, "$", "An explicit configuration file path is required."));
        }

        cancellationToken.ThrowIfCancellationRequested();
        var buffer = new byte[ConfigLimits.MaxDocumentBytes + 1];
        var total = 0;
        try
        {
            await using var stream = new FileStream(configurationPath, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.Read,
                BufferSize = 4096,
                Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
            });
            while (total < buffer.Length)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                total += read;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        { throw; }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return ServerConfigurationLoadResult.Failure(new HostDiagnostic(
                HostErrorCodes.ConfigFileNotFound, "$", "The configuration file was not found."));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException
            or ArgumentException or NotSupportedException)
        {
            return ServerConfigurationLoadResult.Failure(new HostDiagnostic(
                HostErrorCodes.ConfigFileUnreadable, "$", "The configuration file could not be read."));
        }

        if (total > ConfigLimits.MaxDocumentBytes)
        {
            return ServerConfigurationLoadResult.Failure(new HostDiagnostic(
                HostErrorCodes.ConfigFileTooLarge, "$", "The configuration file exceeds the maximum document size."));
        }

        var parsed = ConfigCodec.ParseServer(buffer.AsSpan(0, total));
        var diagnostics = parsed.Diagnostics.Select(ServerHostPlanBuilder.MapConfigDiagnostic).ToList();
        if (parsed.Document is null)
        {
            if (diagnostics.Count == 0)
            {
                diagnostics.Add(new HostDiagnostic("config.invalid", "$", "The configuration document is invalid."));
            }
            return ServerConfigurationLoadResult.Failure(diagnostics);
        }

        foreach (var diagnostic in ConfigValidator.Validate(parsed.Document))
        {
            var mapped = ServerHostPlanBuilder.MapConfigDiagnostic(diagnostic);
            if (!diagnostics.Any(existing => existing.Code == mapped.Code && existing.Path == mapped.Path))
                diagnostics.Add(mapped);
        }

        if (diagnostics.Count != 0) return ServerConfigurationLoadResult.Failure(diagnostics);
        return new ServerConfigurationLoadResult { Configuration = parsed.Document };
    }
}

