using System.Globalization;
using TsubasaSharp.V1.ClientHost;

namespace TsubasaSharp.V1.Cli;

/// <summary>
/// Validates HTTP/3-only operator inputs before any trust-root, credential, socket or helper
/// process activity. It mirrors the helper-path and server-name preconditions of the H3 carrier
/// without opening the helper or calling the carrier.
/// </summary>
internal static class CliH3Preflight
{
    internal const string HelperPathInvalidCode = "cli.h3_helper_path_invalid";
    internal const string HelperNotFoundCode = "cli.h3_helper_not_found";
    internal const string HelperNotFileCode = "cli.h3_helper_not_file";
    internal const string HelperUnreadableCode = "cli.h3_helper_unreadable";
    internal const string HelperNotExecutableCode = "cli.h3_helper_not_executable";
    internal const string ServerNameInvalidCode = "cli.h3_server_name_invalid";

    private const string HelperMessage = "The HTTP/3 helper must be an absolute path to an existing executable regular file.";

    internal static IReadOnlyList<CliDiagnostic> Validate(ClientHostPlan plan, CliOptions options)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(options);
        if (options.Carrier != CliCarrier.H3)
            return [];
        var diagnostics = new List<CliDiagnostic>();
        CliDiagnostic? helper = ValidateHelperPath(options.H3HelperPath);
        if (helper is not null)
            diagnostics.Add(helper);
        CliDiagnostic? serverName = ValidateServerName(plan, options.H3ServerName);
        if (serverName is not null)
            diagnostics.Add(serverName);
        return diagnostics;
    }

    internal static CliDiagnostic? ValidateHelperPath(string? helperPath)
    {
        if (string.IsNullOrWhiteSpace(helperPath) || !IsFullyQualified(helperPath))
            return new(HelperPathInvalidCode, "$", HelperMessage);

        FileAttributes attributes;
        try
        {
            attributes = File.GetAttributes(helperPath);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return new(HelperNotFoundCode, "$", "The HTTP/3 helper file does not exist.");
        }
        catch (Exception exception) when (exception is PathTooLongException or ArgumentException or NotSupportedException)
        {
            return new(HelperPathInvalidCode, "$", HelperMessage);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return new(HelperUnreadableCode, "$", "The HTTP/3 helper file could not be inspected.");
        }
        if ((attributes & FileAttributes.Directory) != 0)
            return new(HelperNotFileCode, "$", "The HTTP/3 helper path is not a regular file.");

        try
        {
            if (OperatingSystem.IsWindows())
            {
                if (!string.Equals(Path.GetExtension(helperPath), ".exe", StringComparison.OrdinalIgnoreCase))
                    return new(HelperNotExecutableCode, "$", "The HTTP/3 helper file is not a Windows executable.");
            }
            else
            {
                UnixFileMode mode = File.GetUnixFileMode(helperPath);
                if ((mode & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) == 0)
                    return new(HelperNotExecutableCode, "$", "The HTTP/3 helper file is not executable.");
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return new(HelperUnreadableCode, "$", "The HTTP/3 helper file could not be inspected.");
        }
        return null;
    }

    internal static CliDiagnostic? ValidateServerName(ClientHostPlan plan, string? overrideName)
    {
        if (overrideName is not null && !IsValidServerName(overrideName))
            return new(ServerNameInvalidCode, "$", "The HTTP/3 server name override is not a valid DNS hostname or IPv4 literal.");
        for (int index = 0; index < plan.Nodes.Count; index++)
        {
            ClientHostNode node = plan.Nodes[index];
            string? candidate = overrideName ?? node.ServerName ?? node.Endpoint.IdnHost;
            if (!IsValidServerName(candidate))
                return new(ServerNameInvalidCode, "$.nodes[" + index.ToString(CultureInfo.InvariantCulture) + "]", "The effective HTTP/3 server name is not a valid DNS hostname or IPv4 literal.");
        }
        return null;
    }

    internal static bool IsValidServerName(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate) || candidate.Length > 253 ||
            candidate.Any(static c => c <= 0x20 || c >= 0x7f || c is '/' or '\\' or ':' or '[' or ']'))
            return false;
        try
        {
            return new IdnMapping().GetAscii(candidate).TrimEnd('.').Length != 0;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool IsFullyQualified(string path)
    {
        try
        {
            return Path.IsPathFullyQualified(path);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
