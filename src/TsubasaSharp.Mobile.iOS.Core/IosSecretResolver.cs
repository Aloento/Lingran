using System.Security;
using System.Text;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.Nodes;

namespace TsubasaSharp.Mobile.iOS.Core;

/// <summary>
/// Resolves only operator-supplied environment and file credential references for the iOS tunnel.
/// Values live in memory until disposed and are never included in diagnostics or exception messages.
/// File references are single regular UTF-8 files under an explicit secret root and must be owner-only
/// on Unix (the iOS device path); symlinks and reparse points are rejected.
/// </summary>
public sealed class IosSecretResolver : IClientSecretResolver, IDisposable
{
    public const int MaxSecretFileBytes = 4096;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly Dictionary<SecretReference, byte[]> _values = new();
    private readonly string? _fileRoot;
    private readonly string? _fileRootPrefix;
    private readonly bool _fileRootRequested;
    private readonly bool _fileRootUsable;
    private int _disposed;

    private IosSecretResolver(string? fileRoot)
    {
        _fileRootRequested = fileRoot is not null;
        if (fileRoot is null) return;
        try
        {
            string full = Path.GetFullPath(fileRoot);
            _fileRoot = full;
            _fileRootPrefix = full.EndsWith(Path.DirectorySeparatorChar) ? full : full + Path.DirectorySeparatorChar;
            _fileRootUsable = Directory.Exists(full);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or SecurityException)
        {
            // An invalid root is reported only if a file reference needs it.
        }
    }

    /// <summary>Prepares all node credential references in the plan, reporting only safe diagnostics.</summary>
    public static async ValueTask<IosSecretResolver> PrepareAsync(ClientHostPlan plan, string? fileRoot, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var resolver = new IosSecretResolver(fileRoot);
        try
        {
            for (int index = 0; index < plan.Nodes.Count; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                await resolver.PrepareNodeAsync(index, plan.Nodes[index], cancellationToken).ConfigureAwait(false);
            }
            return resolver;
        }
        catch
        {
            resolver.Dispose();
            throw;
        }
    }

    private readonly List<string> _diagnostics = [];

    /// <summary>Safe diagnostics collected while preparing references; never contain reference names or values.</summary>
    public IReadOnlyList<string> Diagnostics => _diagnostics;

    /// <summary>True when every credential reference resolved safely.</summary>
    public bool IsValid => _diagnostics.Count == 0;

    /// <inheritdoc />
    public ValueTask<Secret?> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_values.TryGetValue(reference, out byte[]? value))
            return ValueTask.FromResult<Secret?>(Secret.FromUtf8(value));
        return ValueTask.FromResult<Secret?>(null);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (byte[] value in _values.Values) value.AsSpan().Clear();
        _values.Clear();
    }

    private async Task PrepareNodeAsync(int index, ClientHostNode node, CancellationToken cancellationToken)
    {
        string path = $"$.nodes[{index}].credential";
        SecretReference? reference = node.Credential;
        if (reference is null)
        {
            _diagnostics.Add($"{path}: every configured node requires a credential reference.");
            return;
        }
        if (!reference.Name.HasValue)
        {
            _diagnostics.Add($"{path}: the credential reference has no name.");
            return;
        }
        string name;
        try { name = reference.Name.Reveal(); }
        catch (InvalidOperationException)
        {
            _diagnostics.Add($"{path}: the credential reference has no name.");
            return;
        }
        if (name.Length == 0)
        {
            _diagnostics.Add($"{path}: the credential reference has no name.");
            return;
        }

        if (reference.Kind == SecretReferenceKind.Environment)
        {
            string? value;
            try { value = Environment.GetEnvironmentVariable(name); }
            catch (Exception exception) when (exception is SecurityException or InvalidOperationException or ArgumentException)
            {
                _diagnostics.Add($"{path}: the environment credential reference could not be read.");
                return;
            }
            if (string.IsNullOrEmpty(value))
            {
                _diagnostics.Add($"{path}: the environment credential reference is not set.");
                return;
            }
            _values[reference] = StrictUtf8.GetBytes(value);
            return;
        }

        if (reference.Kind == SecretReferenceKind.File)
        {
            if (!_fileRootRequested)
            {
                _diagnostics.Add($"{path}: a file credential reference requires an explicit secret file root.");
                return;
            }
            if (_fileRoot is null || _fileRootPrefix is null || !_fileRootUsable)
            {
                _diagnostics.Add($"{path}: the secret file root directory does not exist or is not accessible.");
                return;
            }
            byte[]? value = await ReadSecretFileAsync(_fileRootPrefix, _fileRoot, name, cancellationToken).ConfigureAwait(false);
            if (value is null)
            {
                _diagnostics.Add($"{path}: the file credential could not be resolved as a regular owner-only file under the secret file root containing a UTF-8 bearer token.");
                return;
            }
            _values[reference] = value;
            return;
        }

        _diagnostics.Add($"{path}: only environment and file credential references are supported on iOS.");
    }

    private static async Task<byte[]?> ReadSecretFileAsync(string rootPrefix, string root, string name, CancellationToken cancellationToken)
    {
        if (!IsSingleFileName(name)) return null;
        string path;
        try { path = Path.GetFullPath(Path.Combine(root, name)); }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or SecurityException)
        {
            return null;
        }
        if (!path.StartsWith(rootPrefix, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)) return null;

        byte[]? buffer = null;
        try
        {
            if (!File.Exists(path)) return null;
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return null;
            if (!HasSafePermissions(path)) return null;
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (stream.Length > MaxSecretFileBytes) return null;
            buffer = new byte[MaxSecretFileBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                total += read;
            }
            if (total > MaxSecretFileBytes) return null;
            string text;
            try { text = StrictUtf8.GetString(buffer, 0, total); }
            catch (DecoderFallbackException) { return null; }
            return StrictUtf8.GetBytes(text.TrimEnd('\r', '\n'));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException or NotSupportedException or PlatformNotSupportedException)
        {
            return null;
        }
        finally
        {
            buffer?.AsSpan().Clear();
        }
    }

    private static bool IsSingleFileName(string name)
    {
        if (name.Length is 0 or > 256 || name is "." or "..") return false;
        if (name.IndexOfAny(['/', '\\', '\0']) >= 0) return false;
        if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return false;
        foreach (char character in name) if (char.IsControl(character)) return false;
        return string.Equals(Path.GetFileName(name), name, StringComparison.Ordinal);
    }

    private static bool HasSafePermissions(string path)
    {
        if (OperatingSystem.IsWindows()) return true;
        UnixFileMode mode = File.GetUnixFileMode(path);
        const UnixFileMode groupOrOther = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        return (mode & groupOrOther) == 0;
    }
}