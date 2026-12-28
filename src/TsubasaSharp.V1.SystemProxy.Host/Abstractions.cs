using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

/// <summary>The data representation used for a captured or planned setting value.</summary>
public enum SystemProxyValueKind
{
    /// <summary>A string value.</summary>
    String,

    /// <summary>A 32-bit signed integer value, used by Windows registry DWORD settings.</summary>
    DWord,
}

/// <summary>
/// An immutable snapshot value for one system-proxy field. A string and a DWORD with the same
/// textual form are never equal. Contains only the planned field value, never broader system state.
/// </summary>
public sealed class SystemProxySettingValue : IEquatable<SystemProxySettingValue>
{
    private SystemProxySettingValue(SystemProxyValueKind kind, string? stringValue, int? dWordValue)
    {
        Kind = kind;
        StringValue = stringValue;
        DWordValue = dWordValue;
    }

    /// <summary>Creates a string value.</summary>
    public static SystemProxySettingValue FromString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new SystemProxySettingValue(SystemProxyValueKind.String, value, null);
    }

    /// <summary>Creates a DWORD value.</summary>
    public static SystemProxySettingValue FromDWord(int value) =>
        new(SystemProxyValueKind.DWord, null, value);

    /// <summary>Which side of the union is populated.</summary>
    public SystemProxyValueKind Kind { get; }

    /// <summary>The string data when <see cref="Kind"/> is <see cref="SystemProxyValueKind.String"/>.</summary>
    public string? StringValue { get; }

    /// <summary>The integer data when <see cref="Kind"/> is <see cref="SystemProxyValueKind.DWord"/>.</summary>
    public int? DWordValue { get; }

    /// <inheritdoc />
    public bool Equals(SystemProxySettingValue? other) =>
        other is not null && Kind == other.Kind && StringValue == other.StringValue && DWordValue == other.DWordValue;

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is SystemProxySettingValue other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => HashCode.Combine(Kind, StringValue, DWordValue);

    /// <summary>Returns the kind only, without echoing the value.</summary>
    public override string ToString() => Kind == SystemProxyValueKind.String ? "String" : "DWord";
}

/// <summary>Identifies one field in the backend's own field namespace.</summary>
public readonly record struct SystemProxyFieldKey
{
    /// <summary>Creates a field key.</summary>
    public SystemProxyFieldKey(string area, string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(area);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Area = area;
        Name = name;
    }

    /// <summary>The backend-specific grouping (for example a registry subkey or gsettings schema).</summary>
    public string Area { get; }

    /// <summary>The field name inside <see cref="Area"/>.</summary>
    public string Name { get; }

    /// <inheritdoc />
    public override string ToString() => Area + "/" + Name;
}

/// <summary>One field to write, in the backend field namespace, with its desired exact value.</summary>
public sealed record SystemProxyFieldMutation(SystemProxyFieldKey Key, SystemProxySettingValue DesiredValue);

/// <summary>
/// The validated set of field writes derived from a plan. It is data only: no I/O has happened
/// yet and no system setting has changed. Notes are copied verbatim from the source plan.
/// </summary>
public sealed class SystemProxyChangeSet
{
    /// <summary>Creates an immutable change set.</summary>
    public SystemProxyChangeSet(
        SystemProxyPlatform platform,
        string backendId,
        SystemProxyPlanIntent intent,
        SystemProxyEndpoint endpoint,
        IReadOnlyList<string> notes,
        IReadOnlyList<SystemProxyFieldMutation> mutations)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(backendId);
        ArgumentNullException.ThrowIfNull(notes);
        ArgumentNullException.ThrowIfNull(mutations);
        if (!Enum.IsDefined(platform)) throw new ArgumentOutOfRangeException(nameof(platform));
        if (!Enum.IsDefined(intent)) throw new ArgumentOutOfRangeException(nameof(intent));

        SystemProxyFieldMutation[] copy = mutations.ToArray();
        if (copy.Length == 0) throw new ArgumentException("A change set needs at least one mutation.", nameof(mutations));
        if (copy.Any(m => m is null || m.DesiredValue is null))
            throw new ArgumentException("Every mutation needs a non-null desired value.", nameof(mutations));
        if (copy.Select(m => m.Key).Distinct().Count() != copy.Length)
            throw new ArgumentException("A field may occur only once in a change set.", nameof(mutations));

        Platform = platform;
        BackendId = backendId;
        Intent = intent;
        Endpoint = endpoint;
        Notes = Array.AsReadOnly(notes.ToArray());
        Mutations = Array.AsReadOnly(copy);
    }

    /// <summary>The platform family.</summary>
    public SystemProxyPlatform Platform { get; }

    /// <summary>The identity of the backend that produced this change set.</summary>
    public string BackendId { get; }

    /// <summary>Whether this is an enabling plan or a child-only environment plan.</summary>
    public SystemProxyPlanIntent Intent { get; }

    /// <summary>The validated numeric loopback endpoint.</summary>
    public SystemProxyEndpoint Endpoint { get; }

    /// <summary>The source plan's notes, in the same order and unchanged.</summary>
    public IReadOnlyList<string> Notes { get; }

    /// <summary>The fields to change, in backend write order.</summary>
    public IReadOnlyList<SystemProxyFieldMutation> Mutations { get; }
}

/// <summary>What a validated plan is allowed to do.</summary>
public enum SystemProxyPlanIntent
{
    /// <summary>Enable the system proxy using the loopback endpoint.</summary>
    Enable,

    /// <summary>Produce an environment overlay for a child process only; never applied to the host.</summary>
    EnvironmentOnly,
}

/// <summary>Error classes surfaced by backend read/write operations.</summary>
public enum SystemProxyBackendError
{
    /// <summary>The platform/path cannot be applied transactionally and the request is refused.</summary>
    Unsupported,

    /// <summary>The current state is not something this backend can safely edit or restore.</summary>
    InvalidState,

    /// <summary>Output from a platform tool did not have the expected shape.</summary>
    MalformedOutput,

    /// <summary>A platform command returned a non-zero exit code.</summary>
    CommandFailed,

    /// <summary>A platform process could not be started or produced unusable output.</summary>
    ProcessFailed,
}

/// <summary>An expected, typed backend failure. Messages never include captured setting values.</summary>
public sealed class SystemProxyBackendException : Exception
{
    /// <summary>Creates a backend failure.</summary>
    public SystemProxyBackendException(SystemProxyBackendError error, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Error = error;
    }

    /// <summary>The coarse failure class.</summary>
    public SystemProxyBackendError Error { get; }
}

/// <summary>Thrown by <see cref="ISystemProxyBackend.CreateChangeSet"/> when a plan is not safe to apply.</summary>
public sealed class SystemProxyPlanRejectedException : Exception
{
    /// <summary>Creates a rejection carrying the complete validation report.</summary>
    public SystemProxyPlanRejectedException(SystemProxyPlanValidation validation)
        : base("The system-proxy plan was rejected by validation.")
    {
        ArgumentNullException.ThrowIfNull(validation);
        Validation = validation;
    }

    /// <summary>Why the plan was rejected.</summary>
    public SystemProxyPlanValidation Validation { get; }
}

/// <summary>
/// A platform-specific transactional backend. Tests inject fake stores/executors; a live backend
/// is always constructed explicitly by the caller and never by this library.
/// </summary>
public interface ISystemProxyBackend
{
    /// <summary>The platform family this backend edits.</summary>
    SystemProxyPlatform Platform { get; }

    /// <summary>A stable identity for the setting namespace and transport; stored in the journal.</summary>
    string BackendId { get; }

    /// <summary>Validates a plan as data and returns its field writes without performing I/O.</summary>
    SystemProxyChangeSet CreateChangeSet(SystemProxyPlan plan);

    /// <summary>Reads the exact current value of a field, or null when it is absent.</summary>
    ValueTask<SystemProxySettingValue?> ReadAsync(SystemProxyFieldKey key, CancellationToken cancellationToken = default);

    /// <summary>Writes an exact value; null restores absence where the platform supports absence.</summary>
    ValueTask WriteAsync(SystemProxyFieldKey key, SystemProxySettingValue? value, CancellationToken cancellationToken = default);
}

/// <summary>Result of an explicitly constructed host-side process or command runner.</summary>
public sealed class SystemProxyProcessResult
{
    /// <summary>Creates a result from an exit code and captured standard streams.</summary>
    public SystemProxyProcessResult(int exitCode, string standardOutput, string standardError)
    {
        ArgumentNullException.ThrowIfNull(standardOutput);
        ArgumentNullException.ThrowIfNull(standardError);
        ExitCode = exitCode;
        StandardOutput = standardOutput;
        StandardError = standardError;
    }

    /// <summary>The process exit code.</summary>
    public int ExitCode { get; }

    /// <summary>Captured standard output, bounded by the executor.</summary>
    public string StandardOutput { get; }

    /// <summary>Captured standard error, bounded by the executor; never written to logs by this library.</summary>
    public string StandardError { get; }
}

/// <summary>
/// Executes a constructed command without a shell. Backends only pass validated argument tokens
/// to this interface; tests inject an in-memory implementation and never touch the real tools.
/// </summary>
public interface ISystemProxyProcessExecutor
{
    /// <summary>Runs the command vector and returns its exit code and captured output.</summary>
    ValueTask<SystemProxyProcessResult> ExecuteAsync(SystemProxyCommand command, CancellationToken cancellationToken = default);
}

/// <summary>Coarse outcome of one explicit manager operation.</summary>
public enum SystemProxyOutcome
{
    /// <summary>All planned values were written and verified; a journal remains for Restore.</summary>
    Applied,

    /// <summary>The planned values already matched current state; nothing was written.</summary>
    AlreadyApplied,

    /// <summary>The previous exact values were restored; no journal remains.</summary>
    Restored,

    /// <summary>No transaction was recorded; nothing needed restoring.</summary>
    AlreadyRestored,

    /// <summary>A journal was recovered by restoring its original values.</summary>
    RecoveryCompleted,

    /// <summary>No transaction was recorded; nothing needed recovery.</summary>
    RecoveryNotNeeded,

    /// <summary>The plan failed validation; no setting was read or written.</summary>
    Rejected,

    /// <summary>The backend honestly cannot perform this operation (for example environment plans).</summary>
    Unsupported,

    /// <summary>A pending or foreign state prevents a safe change; inspect <see cref="SystemProxyOperationResult.Message"/>.</summary>
    Conflict,

    /// <summary>The journal is corrupt or failed its checksum; nothing was changed.</summary>
    CorruptJournal,

    /// <summary>Another operation holds the single-writer journal lock; nothing was changed.</summary>
    Busy,

    /// <summary>The operation failed; <see cref="SystemProxyOperationResult.ResultingState"/> reports what was verified.</summary>
    Failed,
}

/// <summary>The verified state of the fields covered by a journal after an operation.</summary>
public enum SystemProxySettingsState
{
    /// <summary>Every covered field equals its captured original value.</summary>
    Original,

    /// <summary>Every covered field equals the desired applied value.</summary>
    Applied,

    /// <summary>Some covered fields equal original and some equal desired.</summary>
    Mixed,

    /// <summary>At least one field is foreign, unreadable, or could not be verified.</summary>
    Unknown,
}

/// <summary>Outcome plus an honest state report for an Apply, Restore or Recover call.</summary>
public sealed class SystemProxyOperationResult
{
    internal SystemProxyOperationResult(
        SystemProxyOutcome outcome,
        string message,
        SystemProxySettingsState? resultingState = null,
        SystemProxyPlanValidation? validation = null)
    {
        Outcome = outcome;
        Message = message;
        ResultingState = resultingState;
        Validation = validation;
    }

    /// <summary>The machine-readable outcome.</summary>
    public SystemProxyOutcome Outcome { get; }

    /// <summary>A human-readable explanation that never includes unrelated settings or captured values.</summary>
    public string Message { get; }

    /// <summary>For failed or conflicted operations, the verified state of the covered fields.</summary>
    public SystemProxySettingsState? ResultingState { get; }

    /// <summary>The validation report for <see cref="SystemProxyOutcome.Rejected"/> results.</summary>
    public SystemProxyPlanValidation? Validation { get; }

    /// <summary>True when the call reached the state it was asked to reach (including already-there).</summary>
    public bool Succeeded => Outcome is SystemProxyOutcome.Applied
        or SystemProxyOutcome.AlreadyApplied
        or SystemProxyOutcome.Restored
        or SystemProxyOutcome.AlreadyRestored
        or SystemProxyOutcome.RecoveryCompleted
        or SystemProxyOutcome.RecoveryNotNeeded;
}
