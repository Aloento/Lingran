using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace TsubasaSharp.Mesh;

/// <summary>
/// Owner-only file store for mesh key material. A state directory holds:
/// <list type="bullet">
/// <item><c>owner.token</c> - the network owner key as a <see cref="MeshOwnerToken"/> text token (secret).</item>
/// <item><c>owner.pub</c> - the 32-byte network owner public key as lowercase hex (not secret; present on joined nodes that do not hold the owner token).</item>
/// <item><c>node.seed</c> - the 32-byte node seed (secret; both Ed25519 and X25519 derive from it).</item>
/// </list>
/// TODO(v1): the legacy <c>map.bin</c>/<c>shares.bin</c> containers and their serializers were removed
/// with the old wire codecs in Phase 0. Map and share persistence must be redesigned for TS1.
/// On Unix the directory is mode 0700 and files are created mode 0600. On Windows new
/// files are created with a protected DACL granting FullControl only to the current
/// user SID and the directory gets the same protected DACL. Writes go to a fresh
/// owner-only temporary file in that directory, flush to disk and then replace the
/// destination with File.Move(overwrite: true); a failed write removes the temporary.
/// Secret byte buffers are zeroed after use. Text tokens live as immutable strings and
/// cannot be zeroed; callers that treat heap inspection as in scope should use the
/// binary node seed and dispose key objects.
/// </summary>
public static class MeshFileStore
{
    public const string OwnerTokenFileName = "owner.token";
    public const string OwnerPublicKeyFileName = "owner.pub";
    public const string NodeSeedFileName = "node.seed";

    public const int MaxOwnerTokenFileBytes = 4096;

    private const UnixFileMode PrivateDirectoryMode =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    /// <summary>
    /// Creates the directory when missing and restricts it to the current user:
    /// mode 0700 on Unix, a protected current-user-only DACL on Windows. An existing
    /// directory is tightened too.
    /// </summary>
    public static void EnsurePrivateDirectory(string directory)
    {
        string path = RequireDirectory(directory);
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
            RestrictDirectoryWindows(path);
        }
        else
        {
            Directory.CreateDirectory(path, PrivateDirectoryMode);
            File.SetUnixFileMode(path, PrivateDirectoryMode);
        }
    }

    public static void SaveOwner(string directory, MeshOwnerKeyPair owner)
    {
        ArgumentNullException.ThrowIfNull(owner);
        EnsurePrivateDirectory(directory);
        string token = MeshOwnerToken.Encode(owner);
        byte[] bytes = Encoding.ASCII.GetBytes(token + "\n");
        try
        {
            WriteOwnerOnlyAtomic(directory, OwnerTokenFileName, bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Loads the owner key from <c>owner.token</c>. Throws <see cref="InvalidDataException"/> for malformed content.</summary>
    public static MeshOwnerKeyPair LoadOwner(string directory)
    {
        string path = Path.Combine(RequireDirectory(directory), OwnerTokenFileName);
        byte[] bytes = ReadFileBounded(path, MaxOwnerTokenFileBytes);
        try
        {
            int length = bytes.Length;
            while (length > 0 && (bytes[length - 1] == (byte)'\n' || bytes[length - 1] == (byte)'\r')) length--;
            for (int i = length; i < bytes.Length; i++) bytes[i] = 0;
            string token = Encoding.ASCII.GetString(bytes, 0, length);
            try
            {
                return MeshOwnerToken.Parse(token);
            }
            catch (FormatException ex)
            {
                throw new InvalidDataException("owner token file does not contain a valid owner token", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static void SaveNode(string directory, MeshNodeIdentity node)
    {
        ArgumentNullException.ThrowIfNull(node);
        EnsurePrivateDirectory(directory);
        byte[] seed = node.SeedSpan.ToArray();
        try
        {
            WriteOwnerOnlyAtomic(directory, NodeSeedFileName, seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Saves the network owner public key as lowercase hex in <c>owner.pub</c> (not secret).</summary>
    public static void SaveOwnerPublicKey(string directory, ReadOnlySpan<byte> ownerPublicKey)
    {
        if (ownerPublicKey.Length != MeshFormat.KeySize)
            throw new ArgumentException("an owner public key is 32 bytes", nameof(ownerPublicKey));
        EnsurePrivateDirectory(directory);
        byte[] bytes = Encoding.ASCII.GetBytes(Convert.ToHexString(ownerPublicKey).ToLowerInvariant() + "\n");
        WriteOwnerOnlyAtomic(directory, OwnerPublicKeyFileName, bytes);
    }

    /// <summary>Loads the 32-byte network owner public key from <c>owner.pub</c>.</summary>
    public static byte[] LoadOwnerPublicKey(string directory)
    {
        string path = Path.Combine(RequireDirectory(directory), OwnerPublicKeyFileName);
        byte[] bytes = ReadFileBounded(path, 256);
        try
        {
            int length = bytes.Length;
            while (length > 0 && (bytes[length - 1] == (byte)'\n' || bytes[length - 1] == (byte)'\r')) length--;
            if (length != MeshFormat.KeySize * 2)
                throw new InvalidDataException("owner public key file must contain 64 hex characters");
            string hex = Encoding.ASCII.GetString(bytes, 0, length);
            try
            {
                return Convert.FromHexString(hex);
            }
            catch (FormatException ex)
            {
                throw new InvalidDataException("owner public key file is not valid hex", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Loads the node identity from the exact 32-byte <c>node.seed</c> file.</summary>
    public static MeshNodeIdentity LoadNode(string directory)
    {
        string path = Path.Combine(RequireDirectory(directory), NodeSeedFileName);
        byte[] bytes = ReadFileBounded(path, MeshFormat.KeySize);
        try
        {
            if (bytes.Length != MeshFormat.KeySize)
                throw new InvalidDataException("node seed file must contain exactly 32 bytes");
            try
            {
                return MeshNodeIdentity.FromSeed(bytes);
            }
            catch (ArgumentException ex)
            {
                throw new InvalidDataException("node seed file is not a valid Ed25519/X25519 seed", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// True when the file exists and is restricted to the current user: on Unix no
    /// group/other permission bits are set; on Windows its DACL is protected and only
    /// grants access to the current user SID. Used by tests and diagnostics.
    /// </summary>
    public static bool IsOwnerOnlyFile(string path)
    {
        string fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath)) return false;
        if (OperatingSystem.IsWindows()) return IsOwnerOnlyFileWindows(fullPath);
        UnixFileMode mode = File.GetUnixFileMode(fullPath);
        const UnixFileMode groupOrOther =
            UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        return (mode & groupOrOther) == 0;
    }

    /// <summary>The file's Unix permission bits, or null on Windows.</summary>
    public static UnixFileMode? GetUnixMode(string path)
    {
        string fullPath = Path.GetFullPath(path);
        return OperatingSystem.IsWindows() ? null : File.GetUnixFileMode(fullPath);
    }

    private static string RequireDirectory(string directory)
    {
        if (string.IsNullOrWhiteSpace(directory)) throw new ArgumentException("a state directory is required", nameof(directory));
        return Path.GetFullPath(directory);
    }

    /// <summary>
    /// Atomically writes an owner-only file at an explicit path. The parent directory must
    /// already exist and must already be private; its permissions are not changed here.
    /// On Unix the temporary and final files are mode 0600; on Windows they carry a
    /// protected current-user-only DACL.
    /// </summary>
    public static void WriteOwnerOnlyFile(string path, ReadOnlySpan<byte> content)
    {
        if (string.IsNullOrWhiteSpace(path)) throw new ArgumentException("a destination path is required", nameof(path));
        string fullPath = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory))
            throw new DirectoryNotFoundException("the destination directory does not exist");
        string fileName = Path.GetFileName(fullPath);
        string temp = Path.Combine(directory, "." + fileName + "." + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant() + ".tmp");
        try
        {
            using (FileStream stream = CreateOwnerOnlyNewFile(temp))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, PrivateFileMode);
            File.Move(temp, fullPath, overwrite: true);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(fullPath, PrivateFileMode);
        }
        catch
        {
            try { File.Delete(temp); } catch { /* best effort cleanup; the directory is private */ }
            throw;
        }
    }

    private static void WriteOwnerOnlyAtomic(string directory, string fileName, ReadOnlySpan<byte> content) =>
        WriteOwnerOnlyFile(Path.Combine(directory, fileName), content);

    private static FileStream CreateOwnerOnlyNewFile(string path)
    {
        if (OperatingSystem.IsWindows()) return CreateOwnerOnlyNewFileWindows(path);
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.SequentialScan,
            UnixCreateMode = PrivateFileMode,
        };
        return new FileStream(path, options);
    }

    [SupportedOSPlatform("windows")]
    private static FileStream CreateOwnerOnlyNewFileWindows(string path)
    {
        SecurityIdentifier user = CurrentUserSid();
        try
        {
            return CreateOwnerOnlyNewFileWindowsCore(path, user, setOwner: true);
        }
        catch (UnauthorizedAccessException)
        {
            // Some redirected/virtual filesystems allow a protected DACL but deny embedding an explicit owner.
            // The creator is already the owner; retry with the same protected current-user-only DACL.
            try { File.Delete(path); } catch { /* the temporary has a unique name and may not exist yet */ }
            return CreateOwnerOnlyNewFileWindowsCore(path, user, setOwner: false);
        }
    }

    [SupportedOSPlatform("windows")]
    private static FileStream CreateOwnerOnlyNewFileWindowsCore(string path, SecurityIdentifier user, bool setOwner)
    {
        var security = new FileSecurity();
        if (setOwner) security.SetOwner(user);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
        return FileSystemAclExtensions.Create(
            new FileInfo(path),
            FileMode.CreateNew,
            FileSystemRights.FullControl,
            FileShare.None,
            4096,
            FileOptions.SequentialScan,
            security);
    }

    [SupportedOSPlatform("windows")]
    private static void RestrictDirectoryWindows(string path)
    {
        SecurityIdentifier user = CurrentUserSid();
        try
        {
            FileSystemAclExtensions.SetAccessControl(new DirectoryInfo(path), BuildDirectorySecurity(user, setOwner: true));
        }
        catch (UnauthorizedAccessException)
        {
            // On redirected/virtual filesystems SetSecurityInfo may refuse owner changes while still accepting a DACL.
            // Never weaken the DACL: retry only with the same protected current-user-only rule, without the owner field.
            FileSystemAclExtensions.SetAccessControl(new DirectoryInfo(path), BuildDirectorySecurity(user, setOwner: false));
        }
    }

    [SupportedOSPlatform("windows")]
    private static DirectorySecurity BuildDirectorySecurity(SecurityIdentifier user, bool setOwner)
    {
        var security = new DirectorySecurity();
        if (setOwner) security.SetOwner(user);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            user,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        return security;
    }

    [SupportedOSPlatform("windows")]
    private static bool IsOwnerOnlyFileWindows(string path)
    {
        FileSecurity security = FileSystemAclExtensions.GetAccessControl(new FileInfo(path), AccessControlSections.Access);
        if (!security.AreAccessRulesProtected) return false;
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier? user = identity.User;
        if (user is null) return false;
        AuthorizationRuleCollection rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        bool hasAllow = false;
        foreach (AuthorizationRule rule in rules)
        {
            if (rule is not FileSystemAccessRule fileRule) return false;
            if (!user.Equals(fileRule.IdentityReference)) return false;
            if (fileRule.AccessControlType == AccessControlType.Allow) hasAllow = true;
        }
        return hasAllow;
    }

    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier CurrentUserSid()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw new InvalidOperationException("The current Windows identity does not have a user SID.");
    }

    internal static byte[] ReadFileBounded(string path, int maxBytes)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("mesh state file was not found", path);
        if (info.LinkTarget is not null) throw new InvalidDataException("refusing to read a symbolic link as mesh state");
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("refusing to read a reparse point as mesh state");
        using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            Options = FileOptions.SequentialScan,
        });
        long length = stream.Length;
        if (length < 0 || length > maxBytes) throw new InvalidDataException("mesh state file exceeds the size limit");
        byte[] buffer = new byte[(int)length];
        int total = 0;
        while (total < buffer.Length)
        {
            int read = stream.Read(buffer, total, buffer.Length - total);
            if (read == 0)
            {
                CryptographicOperations.ZeroMemory(buffer);
                throw new InvalidDataException("mesh state file ended early");
            }
            total += read;
        }
        if (stream.ReadByte() != -1)
        {
            CryptographicOperations.ZeroMemory(buffer);
            throw new InvalidDataException("mesh state file grew while it was read");
        }
        return buffer;
    }

}
