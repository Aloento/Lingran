namespace Lingran.SystemDns.Host;

/// <summary>The operating-system DNS configuration family managed by a backend.</summary>
public enum SystemDnsPlatform
{
    Windows,
    Linux,
    MacOs,
}

/// <summary>Coarse result of one system DNS operation.</summary>
public enum SystemDnsOutcome
{
    Applied,
    AlreadyApplied,
    Restored,
    AlreadyRestored,
    Recovered,
    RecoveryNotNeeded,
    Rejected,
    Conflict,
    Unsupported,
    PermissionDenied,
    Failed,
}

/// <summary>Outcome of a manager or session operation with a fixed, non-sensitive explanation.</summary>
public sealed record SystemDnsOperationResult(bool Succeeded, SystemDnsOutcome Outcome, string Message)
{
    /// <summary>Formats the outcome and message for CLI output without exposing captured DNS values.</summary>
    public override string ToString() => "outcome=" + Outcome + " " + Message;
}

/// <summary>Coarse failure classes reported by a platform backend.</summary>
public enum SystemDnsBackendError
{
    Unsupported,
    InvalidState,
    MalformedOutput,
    CommandFailed,
    PermissionDenied,
    ProcessFailed,
    Io,
}

/// <summary>An expected backend failure whose message is safe to show to the operator.</summary>
public sealed class SystemDnsBackendException : Exception
{
    /// <summary>Creates a backend failure.</summary>
    public SystemDnsBackendException(SystemDnsBackendError error, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Error = error;
    }

    /// <summary>The coarse failure class.</summary>
    public SystemDnsBackendError Error { get; }
}

/// <summary>How the current DNS configuration relates to the captured original and the managed desired values.</summary>
public enum SystemDnsStateMatch
{
    Original,
    Desired,
    Mixed,
    Foreign,
}

/// <summary>An opaque, backend-owned snapshot captured before any change was made.</summary>
public sealed record SystemDnsCapturedState(string BackendId, SystemDnsPlatform Platform, string Payload, bool AlreadyDesired);

/// <summary>
/// A platform-specific transactional DNS backend. Implementations read and write only the
/// configured platform setting and use injected process/file abstractions for unit tests.
/// </summary>
public interface ISystemDnsBackend
{
    /// <summary>The platform family this backend edits.</summary>
    SystemDnsPlatform Platform { get; }

    /// <summary>A stable identity for the backend, target interface/service and transport.</summary>
    string BackendId { get; }

    /// <summary>A human-readable description of the edited target; never includes DNS server values.</summary>
    string TargetDescription { get; }

    /// <summary>Reads the current configuration and returns an opaque snapshot without changing anything.</summary>
    ValueTask<SystemDnsCapturedState> CaptureAsync(CancellationToken cancellationToken = default);

    /// <summary>Applies the configured loopback DNS servers and verifies the written state.</summary>
    ValueTask ApplyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default);

    /// <summary>Restores the exact captured original configuration and verifies the result.</summary>
    ValueTask RestoreAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default);

    /// <summary>Classifies the current configuration against the captured original and desired values.</summary>
    ValueTask<SystemDnsStateMatch> ClassifyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default);
}

/// <summary>Outcome of a backend selection request.</summary>
public sealed record SystemDnsBackendSelection(ISystemDnsBackend? Backend, string? Error)
{
    /// <summary>True when a backend was selected.</summary>
    public bool Succeeded => Backend is not null;
}

/// <summary>Result of starting a local DNS listener and system DNS takeover session.</summary>
public sealed record SystemDnsStartResult(SystemDnsSession? Session, SystemDnsOperationResult? Apply, string? Error)
{
    /// <summary>True when listeners are running and the OS DNS change was applied or already in place.</summary>
    public bool Succeeded => Session is not null;
}

/// <summary>A validation issue for a requested system DNS takeover.</summary>
public sealed record SystemDnsPolicyIssue(string Code, string Path, string Message);
