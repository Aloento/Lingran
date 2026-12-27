namespace TsubasaSharp.SelfUpdate;

/// <summary>
/// Describes where the installed binary, its <c>.before</c> backup, versioned release directories and durable
/// self-update state live. The default layout keeps state inside the install directory so a portable install
/// carries its own trial record.
/// </summary>
public sealed class SelfUpdateLayout
{
    public const string DefaultStateDirectoryName = ".self-update";
    public const string ReleasesDirectoryName = "releases";
    public const string StateFileName = "state.json";
    public const string JournalFileName = "transaction.json";
    public const string LockFileName = "lock";
    public const string BackupSuffix = ".before";
    public const string BackupsDirectoryName = "backups";

    public SelfUpdateLayout(string installDirectory, string binaryFileName, string? stateDirectory = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(binaryFileName);
        if (!IsSafePlainFileName(binaryFileName))
            throw new ArgumentException("binaryFileName must be a plain file name without directory components.", nameof(binaryFileName));

        InstallDirectory = Path.GetFullPath(installDirectory);
        BinaryFileName = binaryFileName;
        StateDirectory = stateDirectory is null
            ? Path.Combine(InstallDirectory, DefaultStateDirectoryName)
            : Path.GetFullPath(stateDirectory);
    }

    public string InstallDirectory { get; }
    public string BinaryFileName { get; }
    public string StateDirectory { get; }
    public string BinaryPath => Path.Combine(InstallDirectory, BinaryFileName);
    public string BackupPath => BinaryPath + BackupSuffix;
    public string ReleaseDirectory => Path.Combine(InstallDirectory, ReleasesDirectoryName);
    public string StatePath => Path.Combine(StateDirectory, StateFileName);
    public string JournalPath => Path.Combine(StateDirectory, JournalFileName);
    public string LockPath => Path.Combine(StateDirectory, LockFileName);
    public string StagingDirectory => Path.Combine(StateDirectory, "staging");
    public string DownloadsDirectory => Path.Combine(StateDirectory, "downloads");
    public string BackupsDirectory => Path.Combine(StateDirectory, BackupsDirectoryName);

    /// <summary>Returns the directory for a previously staged release id created by <see cref="CreateReleaseId"/>.</summary>
    public string GetReleaseDirectory(string releaseId)
    {
        if (!IsSafePlainFileName(releaseId))
            throw new ArgumentException("The release id is not a safe directory name.", nameof(releaseId));
        return Path.Combine(ReleaseDirectory, releaseId);
    }

    /// <summary>Content-addressed backup of the <c>.before</c> file that existed before a new activation.</summary>
    public string GetPreservedBackupPath(string sha256)
    {
        if (!IsLowerHexSha256(sha256))
            throw new ArgumentException("A SHA-256 digest is 64 lowercase hexadecimal characters.", nameof(sha256));
        return Path.Combine(BackupsDirectory, sha256 + ".bin");
    }

    /// <summary>Version plus the first 12 hex characters of the artifact SHA-256; unique per signed asset.</summary>
    public static string CreateReleaseId(string version, string artifactSha256)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        if (!IsLowerHexSha256(artifactSha256))
            throw new ArgumentException("A SHA-256 digest is 64 lowercase hexadecimal characters.", nameof(artifactSha256));
        string releaseId = version + "-" + artifactSha256[..12];
        if (!IsSafePlainFileName(releaseId))
            throw new ArgumentException("The version cannot be used in a release directory name.", nameof(version));
        return releaseId;
    }

    public static bool IsLowerHexSha256(string? value)
    {
        if (value is null || value.Length != 64) return false;
        foreach (char c in value)
        {
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f'))) return false;
        }
        return true;
    }

    /// <summary>A single path segment without separators, drive syntax or dot segments.</summary>
    public static bool IsSafePlainFileName(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 200) return false;
        if (value is "." or "..") return false;
        if (value.IndexOfAny(['/', '\\', ':', '\0']) >= 0) return false;
        if (value.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return false;
        return value.Trim().Length == value.Length && !value.EndsWith('.', StringComparison.Ordinal);
    }

    /// <summary>Forward-slash relative path using plain segments only; never rooted, never contains dot segments.</summary>
    public static bool IsSafeRelativePath(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 256) return false;
        if (value[0] == '/' || value[^1] == '/') return false;
        if (value.Contains('\\', StringComparison.Ordinal) || value.Contains(':', StringComparison.Ordinal) || value.Contains('\0', StringComparison.Ordinal)) return false;
        foreach (string segment in value.Split('/'))
        {
            if (segment.Length == 0 || segment is "." or "..") return false;
            if (!IsSafePlainFileName(segment)) return false;
        }
        return !Path.IsPathRooted(value);
    }
}
