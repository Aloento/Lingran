using System.Net;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Lingran.SystemDns.Host;

/// <summary>An exact snapshot of a resolver file path: absent, regular content, or symbolic link.</summary>
public sealed record SystemDnsFileSnapshot(bool Exists, bool IsSymbolicLink, string? LinkTarget, byte[]? Content);

/// <summary>File operations used by the Linux resolver backend; tests inject an in-memory implementation.</summary>
public interface ISystemDnsFileSystem
{
    /// <summary>Reads the path without following a final symbolic link.</summary>
    ValueTask<SystemDnsFileSnapshot> ReadAsync(string path, CancellationToken cancellationToken = default);

    /// <summary>Atomically replaces the path with a regular file containing the supplied bytes.</summary>
    ValueTask WriteFileAtomicAsync(string path, ReadOnlyMemory<byte> content, CancellationToken cancellationToken = default);

    /// <summary>Atomically replaces the path with a symbolic link pointing at the supplied target.</summary>
    ValueTask WriteSymbolicLinkAtomicAsync(string path, string target, CancellationToken cancellationToken = default);

    /// <summary>Deletes the path (used when the captured original did not exist).</summary>
    ValueTask DeleteAsync(string path, CancellationToken cancellationToken = default);
}

/// <summary>Physical file system implementation that writes a same-directory temporary file and renames it over the target.</summary>
public sealed class PhysicalSystemDnsFileSystem : ISystemDnsFileSystem
{
    /// <inheritdoc />
    public async ValueTask<SystemDnsFileSnapshot> ReadAsync(string path, CancellationToken cancellationToken = default)
    {
        var info = new FileInfo(path);
        string? linkTarget = info.LinkTarget;
        if (linkTarget is not null)
            return new SystemDnsFileSnapshot(true, true, linkTarget, null);
        if (!info.Exists)
            return new SystemDnsFileSnapshot(false, false, null, null);
        byte[] content = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        return new SystemDnsFileSnapshot(true, false, null, content);
    }

    /// <inheritdoc />
    public async ValueTask WriteFileAtomicAsync(string path, ReadOnlyMemory<byte> content, CancellationToken cancellationToken = default)
    {
        string fullPath = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(fullPath) ?? throw new IOException("The resolver file path has no directory.");
        string temporaryPath = Path.Combine(directory, "." + Path.GetFileName(fullPath) + ".lingran-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.WriteThrough,
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
            using (var stream = new FileStream(temporaryPath, options))
            {
                await stream.WriteAsync(content, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporaryPath, fullPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temporaryPath))
                    File.Delete(temporaryPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    /// <inheritdoc />
    public ValueTask WriteSymbolicLinkAtomicAsync(string path, string target, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string fullPath = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(fullPath) ?? throw new IOException("The resolver file path has no directory.");
        string temporaryPath = Path.Combine(directory, "." + Path.GetFileName(fullPath) + ".lingran-" + Guid.NewGuid().ToString("N") + ".lnk");
        try
        {
            File.CreateSymbolicLink(temporaryPath, target);
            File.Move(temporaryPath, fullPath, overwrite: true);
            return ValueTask.CompletedTask;
        }
        finally
        {
            try
            {
                File.Delete(temporaryPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    /// <inheritdoc />
    public ValueTask DeleteAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        File.Delete(path);
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Linux /etc/resolv.conf backend. It snapshots the exact file (regular content or symbolic-link
/// target), atomically replaces it with loopback nameserver entries, and restores the original
/// representation. A symbolic link such as systemd-resolved's managed resolv.conf is restored
/// as a symbolic link rather than being flattened.
/// </summary>
public sealed class LinuxSystemDnsBackend : ISystemDnsBackend
{
    private static readonly JsonSerializerOptions s_payloadOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
    };

    private readonly ISystemDnsFileSystem _fileSystem;
    private readonly string _path;
    private readonly byte[] _desiredContent;

    /// <summary>Creates a Linux backend for one resolver file path using the supplied file operations.</summary>
    public LinuxSystemDnsBackend(ISystemDnsFileSystem fileSystem, string path = "/etc/resolv.conf", string ipv4 = "127.0.0.1", string ipv6 = "::1")
    {
        ArgumentNullException.ThrowIfNull(fileSystem);
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _fileSystem = fileSystem;
        _path = Path.GetFullPath(path);
        _desiredContent = Encoding.UTF8.GetBytes(
            "# Managed by Lingran system DNS takeover.\nnameserver " + ipv4 + "\nnameserver " + ipv6 + "\n");
    }

    /// <inheritdoc />
    public SystemDnsPlatform Platform => SystemDnsPlatform.Linux;

    /// <inheritdoc />
    public string BackendId => "linux.resolv-conf:" + _path;

    /// <inheritdoc />
    public string TargetDescription => _path;

    /// <inheritdoc />
    public async ValueTask<SystemDnsCapturedState> CaptureAsync(CancellationToken cancellationToken = default)
    {
        SystemDnsFileSnapshot current = await ReadGuardedAsync(cancellationToken).ConfigureAwait(false);
        var payload = new LinuxResolvConfPayload(_path, current.Exists, current.IsSymbolicLink, current.LinkTarget,
            current.Content is null ? null : Convert.ToBase64String(current.Content));
        bool alreadyDesired = IsDesired(current);
        return new SystemDnsCapturedState(BackendId, Platform, JsonSerializer.Serialize(payload, s_payloadOptions), alreadyDesired);
    }

    /// <inheritdoc />
    public async ValueTask ApplyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        _ = Decode(original);
        await WriteGuardedAsync(() => _fileSystem.WriteFileAtomicAsync(_path, _desiredContent, cancellationToken), cancellationToken).ConfigureAwait(false);
        SystemDnsFileSnapshot current = await ReadGuardedAsync(cancellationToken).ConfigureAwait(false);
        if (!IsDesired(current))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The resolver file did not contain the requested loopback nameservers after apply.");
    }

    /// <inheritdoc />
    public async ValueTask RestoreAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        LinuxResolvConfPayload payload = Decode(original);
        SystemDnsFileSnapshot expected = ToSnapshot(payload);
        await WriteGuardedAsync(async () =>
        {
            if (!expected.Exists)
            {
                await _fileSystem.DeleteAsync(_path, cancellationToken).ConfigureAwait(false);
            }
            else if (expected.IsSymbolicLink)
            {
                await _fileSystem.WriteSymbolicLinkAtomicAsync(_path, expected.LinkTarget!, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await _fileSystem.WriteFileAtomicAsync(_path, expected.Content!, cancellationToken).ConfigureAwait(false);
            }
        }, cancellationToken).ConfigureAwait(false);
        SystemDnsFileSnapshot current = await ReadGuardedAsync(cancellationToken).ConfigureAwait(false);
        if (!Matches(current, expected))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The resolver file did not match its captured original after restore.");
    }

    /// <inheritdoc />
    public async ValueTask<SystemDnsStateMatch> ClassifyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        LinuxResolvConfPayload payload = Decode(original);
        SystemDnsFileSnapshot current = await ReadGuardedAsync(cancellationToken).ConfigureAwait(false);
        if (Matches(current, ToSnapshot(payload)))
            return SystemDnsStateMatch.Original;
        if (IsDesired(current))
            return SystemDnsStateMatch.Desired;
        return SystemDnsStateMatch.Foreign;
    }

    private bool IsDesired(SystemDnsFileSnapshot snapshot) =>
        snapshot.Exists && !snapshot.IsSymbolicLink && snapshot.Content is not null
        && snapshot.Content.AsSpan().SequenceEqual(_desiredContent);

    private async ValueTask<SystemDnsFileSnapshot> ReadGuardedAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await _fileSystem.ReadAsync(_path, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or SecurityException)
        {
            throw Translate(ex, "read");
        }
    }

    private static async ValueTask WriteGuardedAsync(Func<ValueTask> operation, CancellationToken cancellationToken)
    {
        try
        {
            await operation().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or SecurityException)
        {
            throw Translate(ex, "write");
        }
    }

    private static SystemDnsBackendException Translate(Exception ex, string operation)
    {
        if (ex is UnauthorizedAccessException)
            return new SystemDnsBackendException(SystemDnsBackendError.PermissionDenied,
                "The resolver file could not be " + operation + "n: administrator/root privileges are required to change system DNS settings.", ex);
        return new SystemDnsBackendException(SystemDnsBackendError.Io,
            "The resolver file could not be " + operation + "n because of a file-system error.", ex);
    }

    private LinuxResolvConfPayload Decode(SystemDnsCapturedState state)
    {
        if (state is null || state.Platform != SystemDnsPlatform.Linux || !string.Equals(state.BackendId, BackendId, StringComparison.Ordinal))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured state does not belong to this Linux resolver backend.");
        LinuxResolvConfPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<LinuxResolvConfPayload>(state.Payload, s_payloadOptions);
        }
        catch (JsonException ex)
        {
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Linux resolver state is not valid.", ex);
        }
        if (payload is null || !string.Equals(payload.Path, _path, StringComparison.Ordinal))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Linux resolver state is missing or names a different file.");
        if (!payload.Exists)
        {
            if (payload.IsSymbolicLink || payload.LinkTarget is not null || payload.ContentBase64 is not null)
                throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Linux resolver absent-file state is invalid.");
            return payload;
        }
        if (payload.IsSymbolicLink)
        {
            if (string.IsNullOrEmpty(payload.LinkTarget) || payload.LinkTarget.Length > 4096 || payload.ContentBase64 is not null)
                throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Linux resolver symbolic-link state is invalid.");
        }
        else if (payload.LinkTarget is not null || payload.ContentBase64 is null || payload.ContentBase64.Length > 2 * 1024 * 1024)
        {
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Linux resolver file state is invalid.");
        }
        return payload;
    }

    private static SystemDnsFileSnapshot ToSnapshot(LinuxResolvConfPayload payload)
    {
        if (!payload.Exists)
            return new SystemDnsFileSnapshot(false, false, null, null);
        if (payload.IsSymbolicLink)
            return new SystemDnsFileSnapshot(true, true, payload.LinkTarget, null);
        byte[] content;
        try
        {
            content = Convert.FromBase64String(payload.ContentBase64!);
        }
        catch (FormatException ex)
        {
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Linux resolver content is not valid base64.", ex);
        }
        return new SystemDnsFileSnapshot(true, false, null, content);
    }

    private static bool Matches(SystemDnsFileSnapshot left, SystemDnsFileSnapshot right)
    {
        if (left.Exists != right.Exists)
            return false;
        if (!left.Exists)
            return true;
        if (left.IsSymbolicLink != right.IsSymbolicLink)
            return false;
        if (left.IsSymbolicLink)
            return string.Equals(left.LinkTarget, right.LinkTarget, StringComparison.Ordinal);
        return left.Content is not null && right.Content is not null && left.Content.AsSpan().SequenceEqual(right.Content);
    }

    private sealed record LinuxResolvConfPayload(string Path, bool Exists, bool IsSymbolicLink, string? LinkTarget, string? ContentBase64);
}
