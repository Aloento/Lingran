using Lingran.Nodes;

namespace Lingran.Desktop.Core.Services;

/// <summary>The outcome of a read-only snapshot-store scan.</summary>
public sealed record SnapshotLoadResult(IReadOnlyList<LingranSnapshot> Snapshots, string? ErrorCode)
{
    /// <summary>Whether the scan succeeded; an empty list is a valid success.</summary>
    public bool IsSuccess => ErrorCode is null;

    /// <summary>Creates a successful scan result.</summary>
    public static SnapshotLoadResult Success(IReadOnlyList<LingranSnapshot> snapshots) => new(snapshots, null);

    /// <summary>Creates a failed scan result with a fixed code and no snapshots.</summary>
    public static SnapshotLoadResult Failure(string code) => new(Array.Empty<LingranSnapshot>(), code);
}

/// <summary>Port for reading local Lingran snapshots without creating, confirming or applying any.</summary>
public interface IClientSnapshotSource
{
    /// <summary>The local snapshot directory shown in the UI.</summary>
    string DirectoryPath { get; }

    /// <summary>Reads the existing local snapshots in ascending sequence order.</summary>
    Task<SnapshotLoadResult> ReadAsync(CancellationToken cancellationToken = default);
}

/// <summary>Reads the local snapshot directory without creating it or calling any write operation.</summary>
public sealed class LocalSnapshotDirectorySource : IClientSnapshotSource
{
    /// <summary>Creates a read-only source over a snapshot directory. Construction does not touch the file system.</summary>
    public LocalSnapshotDirectorySource(string directoryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directoryPath);
        DirectoryPath = Path.GetFullPath(directoryPath);
    }

    /// <inheritdoc />
    public string DirectoryPath { get; }

    /// <inheritdoc />
    public async Task<SnapshotLoadResult> ReadAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (File.Exists(DirectoryPath))
        {
            return SnapshotLoadResult.Failure("io_error");
        }

        if (!Directory.Exists(DirectoryPath))
        {
            return SnapshotLoadResult.Success(Array.Empty<LingranSnapshot>());
        }

        try
        {
            LingranSnapshotStore store = new(DirectoryPath);
            IReadOnlyList<LingranSnapshot> snapshots = await store.ListAsync(cancellationToken).ConfigureAwait(false);
            return SnapshotLoadResult.Success(snapshots);
        }
        catch (LingranSnapshotException ex)
        {
            return SnapshotLoadResult.Failure(ex.Code);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            return SnapshotLoadResult.Failure("io_error");
        }
        catch (Exception)
        {
            return SnapshotLoadResult.Failure("unexpected");
        }
    }
}
