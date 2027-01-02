namespace Lingran.Desktop.Runtime;

/// <summary>Stable runtime-owned codes and the single diagnostic-to-typed-error classifier.</summary>
internal static class DesktopRuntimeErrors
{
    internal const string CancelledCode = "desktop_runtime.cancelled";
    internal const string InvalidStateCode = "desktop_runtime.invalid_state";
    internal const string DisposedCode = "desktop_runtime.disposed";
    internal const string NoConfigurationCode = "desktop_runtime.no_configuration";
    internal const string UnexpectedCode = "desktop_runtime.unexpected";
    internal const string InvalidArgumentCode = "desktop_runtime.invalid_argument";
    internal const string StartFailedCode = "desktop_runtime.start_failed";
    internal const string CleanupFailedCode = "desktop_runtime.cleanup_failed";
    internal const string HostCompositionFailedCode = "desktop_runtime.host_composition_failed";

    internal static DesktopRuntimeError FromDiagnostic(DesktopRuntimeDiagnostic diagnostic) =>
        new()
        {
            Kind = Classify(diagnostic.Code),
            Code = diagnostic.Code,
            Message = diagnostic.Message,
            Path = diagnostic.Path,
        };

    internal static DesktopRuntimeErrorKind Classify(string code)
    {
        if (code.Contains("cancelled", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Cancelled;
        if (code.Contains("disposed", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Disposed;
        if (code.Contains("invalid_state", StringComparison.OrdinalIgnoreCase)
            || code.Contains("no_configuration", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.InvalidState;
        if (code.Contains("unsupported", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.UnsupportedCapability;
        if (code.Equals(DesktopTunRuntime.SystemDnsConflictCode, StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Validation;
        if (code.StartsWith("tun.", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Startup;
        if (code.Contains("secret", StringComparison.OrdinalIgnoreCase)
            || code.Contains("credential", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Credential;
        if (code.Contains("trust_root", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.TrustRoot;
        if (code.Contains("dns", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Dns;
        if (code.Contains("rule_set", StringComparison.OrdinalIgnoreCase)
            || code.Contains("ruleset", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.RuleSet;
        if (code.Contains("policy", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Policy;
        if (code.Contains("cleanup", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Cleanup;
        if (code.Contains("unexpected", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Unexpected;
        if (code.Contains("start", StringComparison.OrdinalIgnoreCase)
            || code.Contains("no_eligible_carrier", StringComparison.OrdinalIgnoreCase)
            || code.Contains("authentication_or_security_fault", StringComparison.OrdinalIgnoreCase)
            || code.Contains("entry_start_failed", StringComparison.OrdinalIgnoreCase)
            || code.Contains("tun_relay", StringComparison.OrdinalIgnoreCase))
            return DesktopRuntimeErrorKind.Startup;
        return DesktopRuntimeErrorKind.Validation;
    }

    internal static DesktopRuntimeDiagnostic CancelledDiagnostic(string message) =>
        new(CancelledCode, null, message);

    internal static DesktopRuntimeDiagnostic DisposedDiagnostic() =>
        new(DisposedCode, null, "The desktop runtime has been disposed.");

    internal static DesktopRuntimeDiagnostic InvalidStateDiagnostic(string message) =>
        new(InvalidStateCode, null, message);

    internal static DesktopRuntimeDiagnostic NoConfigurationDiagnostic() =>
        new(NoConfigurationCode, null, "No validated configuration is loaded.");

    internal static DesktopRuntimeDiagnostic UnexpectedDiagnostic(string message) =>
        new(UnexpectedCode, null, message);

    internal static DesktopRuntimeDiagnostic CleanupDiagnostic() =>
        new(CleanupFailedCode, null, "The desktop runtime resources could not be released cleanly.");

    internal static DesktopRuntimeError Cancelled(string message) =>
        FromDiagnostic(CancelledDiagnostic(message));

    internal static DesktopRuntimeError Disposed() => FromDiagnostic(DisposedDiagnostic());
}
