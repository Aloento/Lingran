namespace TsubasaSharp.V1.SystemTuning;

/// <summary>Stable machine-readable result and inspection codes.</summary>
public static class TcpAutotuneCodes
{
    public const string Ready = "ready";
    public const string AlreadyAtTarget = "already_at_target";
    public const string Applied = "applied";
    public const string AlreadyApplied = "already_applied";
    public const string AppliedInactive = "applied_inactive";
    public const string Restored = "restored";
    public const string NothingToRestore = "nothing_to_restore";
    public const string ApplyInterrupted = "apply_interrupted";
    public const string RestoreInterrupted = "restore_interrupted";
    public const string Cancelled = "cancelled";
    public const string ConsentRequired = "consent_required";
    public const string UnsupportedPlatform = "unsupported_platform";
    public const string AdministratorRequired = "administrator_required";
    public const string InvalidPath = "invalid_path";
    public const string InvalidCurrentValue = "invalid_current_value";
    public const string AccessDenied = "access_denied";
    public const string ReadOnlyFileSystem = "read_only_filesystem";
    public const string TooLarge = "file_too_large";
    public const string IoFailure = "io_failure";
    public const string JournalCorrupt = "journal_corrupt";
    public const string JournalConflict = "journal_conflict";
    public const string JournalReadbackMismatch = "journal_readback_mismatch";
    public const string DropInConflict = "dropin_conflict";
    public const string DropInTampered = "dropin_tampered";
    public const string ReadbackMismatch = "readback_mismatch";
    public const string RollbackFailed = "rollback_failed";
}

public enum TcpAutotuneIoStatus
{
    Success,
    Missing,
    AccessDenied,
    ReadOnly,
    TooLarge,
    IoFailure,
}

public readonly record struct TcpAutotuneFileRead(TcpAutotuneIoStatus Status, byte[]? Content);

/// <summary>
/// Injected operating-system seam for /proc/sys/net/ipv4, the sysctl.d drop-in and the ownership journal.
/// Implementations must not invoke a shell. WriteAtomic replaces a regular file atomically; WriteInPlace
/// writes a procfs sysctl entry in place without rename (procfs cannot be renamed).
/// </summary>
public interface ITcpAutotuneFileSystem
{
    TcpAutotuneFileRead Read(string path, int maximumBytes);
    TcpAutotuneIoStatus WriteAtomic(string path, ReadOnlySpan<byte> content);
    TcpAutotuneIoStatus WriteInPlace(string path, ReadOnlySpan<byte> content);
    TcpAutotuneIoStatus Delete(string path);
    TcpAutotuneIoStatus CreateDirectory(string path);
}

public sealed record TcpAutotunePaths
{
    public string Ipv4ProcDirectory { get; init; } = "/proc/sys/net/ipv4";
    public string DropInFile { get; init; } = "/etc/sysctl.d/90-tsubasa-tcp-autotune.conf";
    public string StateDirectory { get; init; } = "/var/lib/tsubasa-sharp/tcp-autotune";

    public string WmemFile => Join(Ipv4ProcDirectory, "tcp_wmem");
    public string RmemFile => Join(Ipv4ProcDirectory, "tcp_rmem");
    public string JournalFile => Join(StateDirectory, "journal.json");

    public static TcpAutotunePaths Linux { get; } = new();

    private static string Join(string directory, string name) => directory.TrimEnd('/') + "/" + name;

    internal bool IsValid(out string? error)
    {
        error = null;
        (string Name, string? Value)[] values =
        [
            ("ipv4-proc-directory", Ipv4ProcDirectory),
            ("drop-in", DropInFile),
            ("state-directory", StateDirectory),
        ];
        foreach ((string name, string? value) in values)
        {
            if (!IsValidUnixPath(value))
            {
                error = name;
                return false;
            }
        }
        if (WmemFile == RmemFile || JournalFile == DropInFile || JournalFile == WmemFile || JournalFile == RmemFile ||
            DropInFile == WmemFile || DropInFile == RmemFile)
        {
            error = "overlapping-paths";
            return false;
        }
        return true;
    }

    private static bool IsValidUnixPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 512 || path[0] != '/' || path.Contains('\0'))
            return false;
        foreach (string segment in path.Split('/'))
        {
            if (segment is ".." or ".")
                return false;
        }
        return true;
    }
}

public sealed record TcpAutotuneEnvironment
{
    public required bool IsLinux { get; init; }
    public required bool IsAdministrator { get; init; }
    public required ITcpAutotuneFileSystem FileSystem { get; init; }
    public TcpAutotunePaths Paths { get; init; } = TcpAutotunePaths.Linux;
    public TimeProvider Time { get; init; } = TimeProvider.System;
}

/// <summary>Production environment probe: Linux and effective-root (Environment.IsPrivilegedProcess).</summary>
public static class TcpAutotunePlatform
{
    public static TcpAutotuneEnvironment CreateCurrent()
    {
        bool linux = OperatingSystem.IsLinux();
        return new TcpAutotuneEnvironment
        {
            IsLinux = linux,
            IsAdministrator = linux && Environment.IsPrivilegedProcess,
            FileSystem = PhysicalTcpAutotuneFileSystem.Instance,
            Paths = TcpAutotunePaths.Linux,
            Time = TimeProvider.System,
        };
    }
}

public sealed record TcpAutotuneInspection(
    bool IsError,
    string Code,
    string Message,
    TcpAutotuneVector? CurrentWmem = null,
    TcpAutotuneVector? CurrentRmem = null,
    TcpAutotuneVector? TargetWmem = null,
    TcpAutotuneVector? TargetRmem = null,
    bool ChangeRequired = false,
    bool Managed = false,
    bool DropInPresent = false,
    bool DropInOwned = false,
    TcpAutotuneJournal? Journal = null);

public sealed record TcpAutotuneOperationResult(
    bool Succeeded,
    bool Changed,
    bool RolledBack,
    string Code,
    string Message,
    bool Persisted,
    TcpAutotuneVector? CurrentWmem = null,
    TcpAutotuneVector? CurrentRmem = null);