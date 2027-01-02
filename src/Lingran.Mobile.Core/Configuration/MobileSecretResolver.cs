using System.Security.Cryptography;
using System.Text;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Nodes;

namespace Lingran.Mobile.Core.Configuration;

/// <summary>
/// Resolves environment and file credential references for the mobile client. File references
/// name a single regular UTF-8 file inside the private secret directory and are limited to 4096
/// bytes. Only the resolved value is returned; diagnostics never include names or contents.
/// </summary>
internal sealed class MobileSecretResolver : IClientSecretResolver, IDisposable
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly string? _root;
    private readonly string? _rootPrefix;
    private readonly bool _rootUsable;
    private readonly IReadOnlyDictionary<string, string?>? _environment;
    private readonly bool _requireOwnerOnly;
    private int _disposed;

    public MobileSecretResolver(string? secretRoot, IReadOnlyDictionary<string, string?>? environment, bool requireOwnerOnly)
    {
        _environment = environment;
        _requireOwnerOnly = requireOwnerOnly;
        if (secretRoot is null)
        {
            return;
        }

        try
        {
            string full = Path.GetFullPath(secretRoot);
            _root = full;
            _rootPrefix = full.EndsWith(Path.DirectorySeparatorChar) ? full : full + Path.DirectorySeparatorChar;
            _rootUsable = Directory.Exists(full);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
        }
    }

    public async ValueTask<Secret?> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        string name;
        try
        {
            name = reference.Name.HasValue ? reference.Name.Reveal() : string.Empty;
        }
        catch (InvalidOperationException)
        {
            return null;
        }

        if (name.Length == 0)
        {
            return null;
        }

        if (reference.Kind == SecretReferenceKind.Environment)
        {
            string? value;
            try
            {
                if (_environment is not null)
                {
                    _environment.TryGetValue(name, out value);
                }
                else
                {
                    value = Environment.GetEnvironmentVariable(name);
                }
            }
            catch (Exception exception) when (exception is System.Security.SecurityException or InvalidOperationException or ArgumentException)
            {
                return null;
            }

            if (string.IsNullOrEmpty(value))
            {
                return null;
            }

            return Secret.FromUtf8(StrictUtf8.GetBytes(value));
        }

        if (reference.Kind == SecretReferenceKind.File)
        {
            byte[]? bytes = await ReadSecretFileAsync(name, cancellationToken).ConfigureAwait(false);
            if (bytes is null)
            {
                return null;
            }

            try
            {
                string text = StrictUtf8.GetString(bytes);
                return Secret.FromUtf8(StrictUtf8.GetBytes(text.TrimEnd('\r', '\n')));
            }
            catch (DecoderFallbackException)
            {
                return null;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        return null;
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref _disposed, 1);
    }

    private async ValueTask<byte[]?> ReadSecretFileAsync(string name, CancellationToken cancellationToken)
    {
        if (_root is null || _rootPrefix is null || !_rootUsable || !IsSingleFileName(name))
        {
            return null;
        }

        string path;
        try
        {
            path = Path.GetFullPath(Path.Combine(_root, name));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return null;
        }

        if (!path.StartsWith(_rootPrefix, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
        {
            return null;
        }

        byte[]? buffer = null;
        try
        {
            if (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            if (_requireOwnerOnly && !OperatingSystem.IsWindows() && !HasOwnerOnlyUnixPermissions(path))
            {
                return null;
            }

            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (stream.Length > MobileClientFiles.MaxSecretBytes)
            {
                return null;
            }

            buffer = new byte[MobileClientFiles.MaxSecretBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            if (total > MobileClientFiles.MaxSecretBytes)
            {
                return null;
            }

            return buffer.AsSpan(0, total).ToArray();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException or NotSupportedException or PlatformNotSupportedException)
        {
            return null;
        }
        finally
        {
            if (buffer is not null)
            {
                CryptographicOperations.ZeroMemory(buffer);
            }
        }
    }

    private static bool HasOwnerOnlyUnixPermissions(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            UnixFileMode mode = File.GetUnixFileMode(path);
            const UnixFileMode unsafeBits = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
            return (mode & unsafeBits) == 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or PlatformNotSupportedException or NotSupportedException)
        {
            return false;
        }
    }

    private static bool IsSingleFileName(string name)
    {
        if (name.Length is 0 or > 256 || name is "." or "..")
        {
            return false;
        }

        if (name.IndexOfAny(['/', '\\', '\0']) >= 0)
        {
            return false;
        }

        if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
        {
            return false;
        }

        foreach (char character in name)
        {
            if (char.IsControl(character))
            {
                return false;
            }
        }

        return string.Equals(Path.GetFileName(name), name, StringComparison.Ordinal);
    }
}