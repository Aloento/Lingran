using System.Runtime.Versioning;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.ServerHost;

/// <summary>Outcome category of a host-owned secret lookup. Details are never attached.</summary>
public enum SecretResolutionFailure
{
    None,
    NotFound,
    Invalid,
    Unavailable,
    UnsupportedKind,
    ResolverNotConfigured,
}

/// <summary>A resolved secret reference and/or a value-free failure category.</summary>
public readonly struct SecretResolution
{
    private readonly SecretValue _value;

    private SecretResolution(SecretValue value, SecretResolutionFailure failure)
    {
        _value = value;
        Failure = failure;
    }

    public SecretResolutionFailure Failure { get; }

    public bool IsResolved => Failure == SecretResolutionFailure.None && _value.HasValue;

    /// <summary>The secret; callers reveal it only at the point of use and never log or format it.</summary>
    public SecretValue Value => IsResolved ? _value : throw new InvalidOperationException("The secret was not resolved.");

    public static SecretResolution Success(string value) => new(new SecretValue(value), SecretResolutionFailure.None);

    public static SecretResolution Fail(SecretResolutionFailure failure) =>
        failure == SecretResolutionFailure.None
            ? throw new ArgumentOutOfRangeException(nameof(failure), "A failure category is required.")
            : new SecretResolution(default, failure);

    public override string ToString() => IsResolved
        ? "SecretResolution { Resolved = true, Value = *** }"
        : $"SecretResolution {{ Resolved = false, Failure = {Failure} }}";
}

/// <summary>Resolves SecretReference kind=environment. The variable name comes from the reference.</summary>
public interface IEnvironmentSecretResolver
{
    ValueTask<SecretResolution> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default);
}

/// <summary>Resolves SecretReference kind=file. Hosts may supply any implementation, for example a vault seam.</summary>
public interface IFileSecretResolver
{
    ValueTask<SecretResolution> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default);
}

/// <summary>Reads a referenced environment variable. Variable names and values are never logged or formatted.</summary>
public sealed class EnvironmentSecretResolver : IEnvironmentSecretResolver
{
    public ValueTask<SecretResolution> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        cancellationToken.ThrowIfCancellationRequested();
        if (reference.Kind != SecretReferenceKind.Environment)
            return ValueTask.FromResult(SecretResolution.Fail(SecretResolutionFailure.UnsupportedKind));
        if (!reference.Name.HasValue) return ValueTask.FromResult(SecretResolution.Fail(SecretResolutionFailure.Invalid));
        try
        {
            var value = Environment.GetEnvironmentVariable(reference.Name.Reveal());
            return ValueTask.FromResult(value is null
                ? SecretResolution.Fail(SecretResolutionFailure.NotFound)
                : SecretResolution.Success(value));
        }
        catch (Exception exception) when (exception is SecurityException or InvalidOperationException or ArgumentException)
        {
            return ValueTask.FromResult(SecretResolution.Fail(SecretResolutionFailure.Unavailable));
        }
    }
}

/// <summary>Deterministic in-memory resolver for tests and embedders. It never exposes entries through formatting.</summary>
public sealed class InMemorySecretResolver : IEnvironmentSecretResolver, IFileSecretResolver
{
    private readonly Dictionary<SecretReference, string> _values = new();
    private readonly object _gate = new();

    /// <summary>Adds or replaces one reference. Names and values are deliberately absent from exceptions.</summary>
    public InMemorySecretResolver Add(SecretReferenceKind kind, string name, string value)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(value);
        if (kind is not (SecretReferenceKind.Environment or SecretReferenceKind.File))
            throw new ArgumentOutOfRangeException(nameof(kind), "Only environment and file references can be resolved in memory.");
        var reference = new SecretReference(kind, new SecretValue(name));
        lock (_gate) _values[reference] = value;
        return this;
    }

    public InMemorySecretResolver AddEnvironment(string name, string value) => Add(SecretReferenceKind.Environment, name, value);

    public InMemorySecretResolver AddFile(string name, string value) => Add(SecretReferenceKind.File, name, value);

    public ValueTask<SecretResolution> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
        => ResolveCore(reference, SecretReferenceKind.Environment, cancellationToken);

    ValueTask<SecretResolution> IFileSecretResolver.ResolveAsync(SecretReference reference, CancellationToken cancellationToken)
        => ResolveCore(reference, SecretReferenceKind.File, cancellationToken);

    private ValueTask<SecretResolution> ResolveCore(SecretReference reference, SecretReferenceKind expectedKind, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(reference);
        cancellationToken.ThrowIfCancellationRequested();
        if (reference.Kind != expectedKind) return ValueTask.FromResult(SecretResolution.Fail(SecretResolutionFailure.UnsupportedKind));
        if (!reference.Name.HasValue) return ValueTask.FromResult(SecretResolution.Fail(SecretResolutionFailure.Invalid));
        lock (_gate)
        {
            return ValueTask.FromResult(_values.TryGetValue(reference, out var value)
                ? SecretResolution.Success(value)
                : SecretResolution.Fail(SecretResolutionFailure.NotFound));
        }
    }
}

/// <summary>
/// Minimal file-backed resolver. The secret name must be a single filename under the configured root.
/// The file must not be a reparse point, must be readable only by its owner (and on Windows by the
/// allowed system accounts), is limited to <see cref="MaxSecretFileBytes"/> bytes, and is decoded as
/// strict UTF-8. Trailing CR/LF line endings are removed. File names and contents are never logged.
/// </summary>
public sealed class FileSecretResolver : IFileSecretResolver
{
    public const int MaxSecretFileBytes = 4096;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly string _root;
    private readonly string _rootPrefix;

    public FileSecretResolver(string rootDirectory)
    {
        if (string.IsNullOrWhiteSpace(rootDirectory)) throw new ArgumentException("A secret-file root directory is required.", nameof(rootDirectory));
        _root = Path.GetFullPath(rootDirectory);
        _rootPrefix = _root.EndsWith(Path.DirectorySeparatorChar) ? _root : _root + Path.DirectorySeparatorChar;
    }

    public async ValueTask<SecretResolution> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        cancellationToken.ThrowIfCancellationRequested();
        if (reference.Kind != SecretReferenceKind.File) return SecretResolution.Fail(SecretResolutionFailure.UnsupportedKind);
        if (!reference.Name.HasValue) return SecretResolution.Fail(SecretResolutionFailure.Invalid);
        string name;
        try { name = reference.Name.Reveal(); }
        catch (InvalidOperationException) { return SecretResolution.Fail(SecretResolutionFailure.Invalid); }
        if (!IsSingleFileName(name)) return SecretResolution.Fail(SecretResolutionFailure.Invalid);
        string path;
        try { path = Path.GetFullPath(Path.Combine(_root, name)); }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or SecurityException)
        { return SecretResolution.Fail(SecretResolutionFailure.Invalid); }
        if (!path.StartsWith(_rootPrefix, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            return SecretResolution.Fail(SecretResolutionFailure.Invalid);
        try
        {
            if (!File.Exists(path)) return SecretResolution.Fail(SecretResolutionFailure.NotFound);
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return SecretResolution.Fail(SecretResolutionFailure.Invalid);
            if (!HasSafePermissions(path)) return SecretResolution.Fail(SecretResolutionFailure.Invalid);
            string text;
            await using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                if (stream.Length > MaxSecretFileBytes) return SecretResolution.Fail(SecretResolutionFailure.Invalid);
                var buffer = new byte[MaxSecretFileBytes + 1];
                var total = 0;
                while (total < buffer.Length)
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                    if (read == 0) break;
                    total += read;
                }
                if (total > MaxSecretFileBytes) return SecretResolution.Fail(SecretResolutionFailure.Invalid);
                try { text = StrictUtf8.GetString(buffer, 0, total); }
                catch (DecoderFallbackException) { return SecretResolution.Fail(SecretResolutionFailure.Invalid); }
            }
            return SecretResolution.Success(text.TrimEnd('\r', '\n'));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        { throw; }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException or NotSupportedException or PlatformNotSupportedException)
        { return SecretResolution.Fail(SecretResolutionFailure.Unavailable); }
    }

    private static bool IsSingleFileName(string name)
    {
        if (name.Length is 0 or > 256 || name is "." or "..") return false;
        if (name.IndexOfAny(['/', '\\', '\0']) >= 0) return false;
        if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return false;
        foreach (var character in name) if (char.IsControl(character)) return false;
        return string.Equals(Path.GetFileName(name), name, StringComparison.Ordinal);
    }

    private static bool HasSafePermissions(string path)
    {
        if (OperatingSystem.IsWindows()) return HasSafeWindowsAcl(path);
        var mode = File.GetUnixFileMode(path);
        var unsafeBits = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        return (mode & unsafeBits) == 0;
    }

    [SupportedOSPlatform("windows")]
    private static bool HasSafeWindowsAcl(string path)
    {
        var fileInfo = new FileInfo(path);
        var security = fileInfo.GetAccessControl(AccessControlSections.Access);
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        var currentUser = WindowsIdentity.GetCurrent().User;
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var ownerRights = new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null);
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue;
            if (rule.IdentityReference is not SecurityIdentifier sid) continue;
            if (currentUser is not null && sid.Equals(currentUser)) continue;
            if (sid.Equals(system) || sid.Equals(administrators) || sid.Equals(ownerRights)) continue;
            return false;
        }
        return true;
    }
}

