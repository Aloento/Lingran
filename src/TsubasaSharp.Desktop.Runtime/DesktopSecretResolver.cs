using System.Runtime.Versioning;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.Nodes;

namespace TsubasaSharp.Desktop.Runtime;

/// <summary>
/// Resolves only operator-supplied environment and file credential references. Values live in
/// memory until the resolver is disposed, are copied into Secret instances at the loader seam,
/// and are never emitted in diagnostics or included in exception messages.
/// </summary>
internal sealed class DesktopSecretResolver : IClientSecretResolver, IDisposable
{
    internal const int MaxSecretFileBytes = 4096;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly Dictionary<SecretReference, byte[]> _values = new();
    private readonly List<DesktopRuntimeDiagnostic> _diagnostics = [];
    private readonly string? _fileRoot;
    private readonly string? _fileRootPrefix;
    private readonly bool _fileRootRequested;
    private readonly bool _fileRootUsable;
    private readonly IReadOnlyDictionary<string, string?>? _environment;
    private int _disposed;

    private DesktopSecretResolver(string? fileRoot, IReadOnlyDictionary<string, string?>? environment)
    {
        _environment = environment;
        _fileRootRequested = fileRoot is not null;
        if (fileRoot is null)
            return;
        try
        {
            string full = Path.GetFullPath(fileRoot);
            _fileRoot = full;
            _fileRootPrefix = full.EndsWith(Path.DirectorySeparatorChar) ? full : full + Path.DirectorySeparatorChar;
            _fileRootUsable = Directory.Exists(full);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or SecurityException)
        {
            // An invalid root is reported only if a file reference actually needs it.
        }
    }

    internal IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics => _diagnostics;
    internal bool IsValid => _diagnostics.Count == 0;

    internal static async ValueTask<DesktopSecretResolver> PrepareAsync(ClientHostPlan plan, string? fileRoot, IReadOnlyDictionary<string, string?>? environment = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var resolver = new DesktopSecretResolver(fileRoot, environment);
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

    public ValueTask<Secret?> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_values.TryGetValue(reference, out byte[]? value))
        {
            Secret secret = Secret.FromUtf8(value);
            return ValueTask.FromResult<Secret?>(secret);
        }
        return ValueTask.FromResult<Secret?>(null);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        foreach (byte[] value in _values.Values)
            value.AsSpan().Clear();
        _values.Clear();
    }

    private async Task PrepareNodeAsync(int index, ClientHostNode node, CancellationToken cancellationToken)
    {
        string path = $"$.nodes[{index}].credential";
        SecretReference? reference = node.Credential;
        if (reference is null)
        {
            Add("client_host.credential_reference_missing", path, "Every configured node requires a credential reference for the client host.");
            return;
        }
        if (!reference.Name.HasValue)
        {
            Add("desktop_runtime.secret_reference_invalid", path, "The credential reference has no name.");
            return;
        }
        string name;
        try
        {
            name = reference.Name.Reveal();
        }
        catch (InvalidOperationException)
        {
            Add("desktop_runtime.secret_reference_invalid", path, "The credential reference has no name.");
            return;
        }
        if (name.Length == 0)
        {
            Add("desktop_runtime.secret_reference_invalid", path, "The credential reference has no name.");
            return;
        }

        if (reference.Kind == SecretReferenceKind.Environment)
        {
            string? value;
            try
            {
                if (_environment is null)
                    value = Environment.GetEnvironmentVariable(name);
                else if (!_environment.TryGetValue(name, out value))
                    value = null;
            }
            catch (Exception exception) when (exception is SecurityException or InvalidOperationException or ArgumentException)
            {
                Add("desktop_runtime.secret_environment_unavailable", path, "The environment credential reference could not be read.");
                return;
            }
            if (string.IsNullOrEmpty(value))
            {
                Add("desktop_runtime.secret_environment_missing", path, "The environment credential reference is not set.");
                return;
            }
            _values[reference] = StrictUtf8.GetBytes(value);
            return;
        }

        if (reference.Kind == SecretReferenceKind.File)
        {
            if (!_fileRootRequested)
            {
                Add("desktop_runtime.secret_file_root_required", path, "A file credential reference requires an explicit secret file root.");
                return;
            }
            if (_fileRoot is null || _fileRootPrefix is null || !_fileRootUsable)
            {
                Add("desktop_runtime.secret_file_root_invalid", path, "The configured secret file root directory does not exist or is not accessible.");
                return;
            }
            byte[]? value = await ReadSecretFileAsync(_fileRootPrefix, _fileRoot, name, cancellationToken).ConfigureAwait(false);
            if (value is null)
            {
                Add("desktop_runtime.secret_file_invalid", path, "The file credential reference could not be resolved as a regular owner-only file under the configured secret file root containing a UTF-8 TS1 token.");
                return;
            }
            _values[reference] = value;
            return;
        }

        Add("desktop_runtime.unsupported_capability", path, "Only environment and file credential references are supported by the v1 client CLI.");
    }

    private static async Task<byte[]?> ReadSecretFileAsync(string rootPrefix, string root, string name, CancellationToken cancellationToken)
    {
        if (!IsSingleFileName(name))
            return null;
        string path;
        try
        {
            path = Path.GetFullPath(Path.Combine(root, name));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or SecurityException)
        {
            return null;
        }
        if (!path.StartsWith(rootPrefix, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            return null;

        byte[]? buffer = null;
        try
        {
            if (!File.Exists(path))
                return null;
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                return null;
            if (!HasSafePermissions(path))
                return null;
            await using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                if (stream.Length > MaxSecretFileBytes)
                    return null;
                buffer = new byte[MaxSecretFileBytes + 1];
                int total = 0;
                while (total < buffer.Length)
                {
                    int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                        break;
                    total += read;
                }
                if (total > MaxSecretFileBytes)
                    return null;
                string text;
                try
                {
                    text = StrictUtf8.GetString(buffer, 0, total);
                }
                catch (DecoderFallbackException)
                {
                    return null;
                }
                return StrictUtf8.GetBytes(text.TrimEnd('\r', '\n'));
            }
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
        if (name.Length is 0 or > 256 || name is "." or "..")
            return false;
        if (name.IndexOfAny(['/', '\\', '\0']) >= 0)
            return false;
        if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            return false;
        foreach (char character in name)
        {
            if (char.IsControl(character))
                return false;
        }
        return string.Equals(Path.GetFileName(name), name, StringComparison.Ordinal);
    }

    private static bool HasSafePermissions(string path)
    {
        if (OperatingSystem.IsWindows())
            return HasSafeWindowsAcl(path);
        UnixFileMode mode = File.GetUnixFileMode(path);
        const UnixFileMode unsafeBits = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        return (mode & unsafeBits) == 0;
    }

    [SupportedOSPlatform("windows")]
    private static bool HasSafeWindowsAcl(string path)
    {
        var fileInfo = new FileInfo(path);
        FileSecurity security = fileInfo.GetAccessControl(AccessControlSections.Access);
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        SecurityIdentifier? currentUser = WindowsIdentity.GetCurrent().User;
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var ownerRights = new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null);
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow)
                continue;
            if (rule.IdentityReference is not SecurityIdentifier sid)
                continue;
            if (currentUser is not null && sid.Equals(currentUser))
                continue;
            if (sid.Equals(system) || sid.Equals(administrators) || sid.Equals(ownerRights))
                continue;
            return false;
        }
        return true;
    }

    private void Add(string code, string path, string message) => _diagnostics.Add(new DesktopRuntimeDiagnostic(code, path, message));
}
