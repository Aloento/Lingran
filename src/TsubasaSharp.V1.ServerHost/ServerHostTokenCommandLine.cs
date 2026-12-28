using System.Globalization;
using System.Runtime.Versioning;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using TsubasaSharp.V1.Auth;

namespace TsubasaSharp.V1.ServerHost;

/// <summary>
/// Local operator credential management for the configured server. It uses only the existing Auth library's
/// opaque bearer token service and digest-only JSON file store. A plaintext token is emitted exactly once,
/// either to the operator's console or to a new, protected output file; it is never an argument or a log entry.
/// </summary>
internal static class ServerHostTokenCommandLine
{
    internal const string Usage =
        "Usage:\n" +
        "  TsubasaSharp.V1.ServerHost token issue  --store <directory> --label <label> [--lifetime-days <1-90>] [--output <file>]\n" +
        "  TsubasaSharp.V1.ServerHost token list   --store <directory>\n" +
        "  TsubasaSharp.V1.ServerHost token revoke --store <directory> --id <token-id>\n" +
        "  TsubasaSharp.V1.ServerHost token rotate --store <directory> --id <token-id> [--lifetime-days <1-90>] [--output <file>]\n" +
        "\n" +
        "Token options:\n" +
        "  --store <directory>      Existing explicit absolute bearer token store directory (required)\n" +
        "  --label <label>          Human-readable label for a new token (issue only)\n" +
        "  --lifetime-days <days>   Lifetime in days (1-90; the Auth library default maximum is 90)\n" +
        "  --id <guid>              Token identifier to revoke or rotate\n" +
        "  --output <file>          New absolute file that receives the plaintext token (not overwritten)\n" +
        "  --help, -h               Show this help\n" +
        "\n" +
        "A plaintext token is shown once on stdout (or written once to --output) and is never stored by this CLI.\n" +
        "The token store persists only SHA-256 token digests. Losing a plaintext token requires issuing or rotating a new one.\n";

    public static async Task<int> RunAsync(
        string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken = default)
    {
        if (args.Length < 2 || args[1] is "--help" or "-h" || args.Skip(1).Any(static arg => arg is "--help" or "-h"))
        {
            if (args.Length >= 2) { output.Write(Usage); output.Flush(); return 0; }
            error.WriteLine("error: a token command is required.");
            WriteUsage(error);
            return 2;
        }

        var operation = args[1];
        if (operation is not ("issue" or "list" or "revoke" or "rotate"))
        {
            error.WriteLine("error: unknown token command.");
            WriteUsage(error);
            return 2;
        }

        var parsed = new ParsedTokenCommandLine();
        if (!TryParseOptions(args.AsSpan(2), parsed, out var parseError))
        {
            error.WriteLine("error: " + parseError);
            return 2;
        }

        if (!ValidateForOperation(operation, parsed, out var usageError))
        {
            error.WriteLine("error: " + usageError);
            return 2;
        }

        try
        {
            return await RunCoreAsync(operation, parsed, output, error, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            error.WriteLine("error: token operation was cancelled.");
            return 1;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException or SecurityException or InvalidOperationException
            or BearerTokenStoreCorruptException)
        {
            error.WriteLine("error: token operation failed (" + exception.GetType().Name + ").");
            return 1;
        }
    }

    private static async Task<int> RunCoreAsync(
        string operation, ParsedTokenCommandLine parsed, TextWriter output, TextWriter error,
        CancellationToken cancellationToken)
    {
        var storePath = parsed.StorePath!;
        if (!Path.IsPathFullyQualified(storePath))
        {
            error.WriteLine("error: --store must be an absolute directory path.");
            return 2;
        }

        if (operation is not "issue" && !Directory.Exists(storePath))
        {
            error.WriteLine("error: the token store directory does not exist.");
            return 1;
        }

        if (parsed.OutputPath is not null && (File.Exists(parsed.OutputPath) || Directory.Exists(parsed.OutputPath)))
        {
            error.WriteLine("error: the token output file could not be created (IOException). The output path must name a new file.");
            return 1;
        }

        var store = new JsonFileBearerTokenStore(storePath);
        var service = new BearerTokenService(store);

        switch (operation)
        {
            case "issue":
            {
                using var issued = await service.IssueAsync(parsed.Label!, parsed.LifetimeDays is { } days ? TimeSpan.FromDays(days) : null,
                    cancellationToken).ConfigureAwait(false);
                WriteDescriptor(output, issued.TokenId, issued.DeviceId, issued.Label, issued.IssuedAt, issued.ExpiresAt, null, null);
                var exitCode = await EmitIssuedAsync(issued, parsed.OutputPath, output, error).ConfigureAwait(false);
                if (exitCode != 0) await RevokeUndeliveredAsync(service, issued.TokenId, error).ConfigureAwait(false);
                return exitCode;
            }
            case "list":
            {
                var descriptors = await service.ListAsync(cancellationToken).ConfigureAwait(false);
                output.WriteLine("credentials: count=" + descriptors.Count.ToString(CultureInfo.InvariantCulture));
                foreach (var descriptor in descriptors.OrderBy(static item => item.IssuedAt).ThenBy(static item => item.TokenId))
                {
                    WriteDescriptor(output, descriptor.TokenId, descriptor.DeviceId, descriptor.Label, descriptor.IssuedAt,
                        descriptor.ExpiresAt, descriptor.RevokedAt, descriptor.ReplacedByTokenId);
                }
                Flush(output, error);
                return 0;
            }
            case "revoke":
            {
                var revoked = await service.RevokeAsync(parsed.Id!.Value, cancellationToken).ConfigureAwait(false);
                if (!revoked)
                {
                    error.WriteLine("error: the token was not revoked (unknown or already revoked).");
                    return 1;
                }
                output.WriteLine("credential: id=" + parsed.Id.Value.ToString("D") + " revoked=true");
                Flush(output, error);
                return 0;
            }
            case "rotate":
            {
                var result = await service.RotateAsync(parsed.Id!.Value,
                    parsed.LifetimeDays is { } days ? TimeSpan.FromDays(days) : null, cancellationToken).ConfigureAwait(false);
                if (!result.Succeeded || result.Issued is null)
                {
                    error.WriteLine("error: token rotation was refused (" + result.FailureReason + ").");
                    return 1;
                }
                using var issued = result.Issued;
                WriteDescriptor(output, issued.TokenId, issued.DeviceId, issued.Label, issued.IssuedAt, issued.ExpiresAt, null, null);
                var exitCode = await EmitIssuedAsync(issued, parsed.OutputPath, output, error).ConfigureAwait(false);
                if (exitCode != 0) await RevokeUndeliveredAsync(service, issued.TokenId, error).ConfigureAwait(false);
                return exitCode;
            }
            default:
                return 2;
        }
    }

    private static async Task<int> EmitIssuedAsync(
        IssuedBearerToken issued, string? outputPath, TextWriter output, TextWriter error)
    {
        if (outputPath is not null)
        {
            if (!Path.IsPathFullyQualified(outputPath))
            {
                error.WriteLine("error: --output must be an absolute file path.");
                return 2;
            }
            try
            {
                WriteProtectedNewFile(outputPath, issued.RevealSecret());
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
                or ArgumentException or NotSupportedException or SecurityException)
            {
                error.WriteLine("error: the token output file could not be created (" + exception.GetType().Name + ").");
                return 1;
            }
            output.WriteLine("token-output: written once to the requested protected file; plaintext was not printed.");
        }
        else
        {
            output.WriteLine("token: " + issued.RevealSecret());
            output.WriteLine("token-note: this plaintext is displayed once and cannot be recovered from the store.");
        }
        Flush(output, error);
        return 0;
    }

    private static async Task RevokeUndeliveredAsync(BearerTokenService service, Guid tokenId, TextWriter error)
    {
        try
        {
            if (!await service.RevokeAsync(tokenId, CancellationToken.None).ConfigureAwait(false))
                error.WriteLine("error: the undelivered credential was not revoked; inspect token list and revoke it.");
        }
        catch (Exception exception)
        {
            error.WriteLine("error: the undelivered credential could not be revoked (" + exception.GetType().Name +
                "). Use token list and token revoke.");
        }
        error.Flush();
    }

    private static void WriteDescriptor(TextWriter output, Guid tokenId, Guid deviceId, string label,
        DateTimeOffset issuedAt, DateTimeOffset expiresAt, DateTimeOffset? revokedAt, Guid? replacedBy)
    {
        output.WriteLine("credential: id=" + tokenId.ToString("D") +
            " device=" + deviceId.ToString("D") +
            " label=" + SingleLine(label) +
            " issuedAt=" + issuedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture) +
            " expiresAt=" + expiresAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture) +
            " revokedAt=" + (revokedAt is { } value ? value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture) : "none") +
            " replacedBy=" + (replacedBy is { } successor ? successor.ToString("D") : "none"));
    }

    private static void WriteProtectedNewFile(string path, string secret)
    {
        var fullPath = Path.GetFullPath(path);
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = 4096,
            Options = FileOptions.WriteThrough,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using var stream = new FileStream(fullPath, options);
        try
        {
            if (OperatingSystem.IsWindows())
            {
                RestrictWindowsFile(fullPath);
            }
            else
            {
                File.SetUnixFileMode(fullPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                var actual = File.GetUnixFileMode(fullPath);
                const UnixFileMode forbidden = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                    | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
                if ((actual & forbidden) != 0)
                    throw new IOException("The output file permissions could not be restricted to the current user.");
            }

            stream.Write(Encoding.UTF8.GetBytes(secret));
            stream.WriteByte((byte)'\n');
            stream.Flush(flushToDisk: true);
        }
        catch
        {
            stream.Dispose();
            try { File.Delete(fullPath); } catch { }
            throw;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RestrictWindowsFile(string path)
    {
        var security = new FileSecurity();
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("The current Windows user has no security identifier.");
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(currentUser);
        security.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl,
            InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), security);
    }

    private static bool ValidateForOperation(string operation, ParsedTokenCommandLine parsed, out string error)
    {
        error = string.Empty;
        if (parsed.StorePath is null)
        {
            error = "--store <directory> is required.";
            return false;
        }
        if (parsed.OutputPath is not null && !Path.IsPathFullyQualified(parsed.OutputPath))
        {
            error = "--output must be an absolute file path.";
            return false;
        }
        switch (operation)
        {
            case "issue":
                if (parsed.Label is null) { error = "--label <label> is required for issue."; return false; }
                if (parsed.Id is not null) { error = "--id is not valid for issue."; return false; }
                break;
            case "rotate":
                if (parsed.Id is null) { error = "--id <guid> is required for rotate."; return false; }
                if (parsed.Label is not null) { error = "--label is not valid for rotate."; return false; }
                break;
            case "revoke":
                if (parsed.Id is null) { error = "--id <guid> is required for revoke."; return false; }
                if (parsed.Label is not null) { error = "--label is not valid for revoke."; return false; }
                if (parsed.LifetimeDays is not null) { error = "--lifetime-days is not valid for revoke."; return false; }
                if (parsed.OutputPath is not null) { error = "--output is not valid for revoke."; return false; }
                break;
            case "list":
                if (parsed.Label is not null) { error = "--label is not valid for list."; return false; }
                if (parsed.Id is not null) { error = "--id is not valid for list."; return false; }
                if (parsed.LifetimeDays is not null) { error = "--lifetime-days is not valid for list."; return false; }
                if (parsed.OutputPath is not null) { error = "--output is not valid for list."; return false; }
                break;
        }
        return true;
    }

    private static bool TryParseOptions(ReadOnlySpan<string> args, ParsedTokenCommandLine parsed, out string error)
    {
        error = string.Empty;
        for (var index = 0; index < args.Length; index++)
        {
            var argument = args[index];
            switch (argument)
            {
                case "--store":
                    if (!TryTakeValue(args, ref index, out var storePath) || parsed.StorePath is not null)
                    { error = "--store requires one non-empty directory path."; return false; }
                    parsed.StorePath = storePath;
                    break;
                case "--label":
                    if (!TryTakeValue(args, ref index, out var label) || parsed.Label is not null)
                    { error = "--label requires one non-empty value."; return false; }
                    parsed.Label = label;
                    break;
                case "--id":
                    if (!TryTakeValue(args, ref index, out var idText) || parsed.Id is not null
                        || !Guid.TryParse(idText, out var id) || id == Guid.Empty)
                    { error = "--id requires one non-empty GUID."; return false; }
                    parsed.Id = id;
                    break;
                case "--lifetime-days":
                    if (!TryTakeValue(args, ref index, out var daysText) || parsed.LifetimeDays is not null
                        || !int.TryParse(daysText, NumberStyles.None, CultureInfo.InvariantCulture, out var days)
                        || days is < 1 or > 90)
                    { error = "--lifetime-days requires an integer from 1 to 90."; return false; }
                    parsed.LifetimeDays = days;
                    break;
                case "--output":
                    if (!TryTakeValue(args, ref index, out var outputPath) || parsed.OutputPath is not null)
                    { error = "--output requires one non-empty file path."; return false; }
                    parsed.OutputPath = outputPath;
                    break;
                default:
                    error = "unknown option.";
                    return false;
            }
        }
        return true;
    }

    private static bool TryTakeValue(ReadOnlySpan<string> args, ref int index, out string value)
    {
        value = string.Empty;
        if (index + 1 >= args.Length) return false;
        var candidate = args[index + 1];
        if (string.IsNullOrWhiteSpace(candidate)) return false;
        value = candidate;
        index++;
        return true;
    }

    private static string SingleLine(string? value)
        => (value ?? string.Empty).Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);

    private static void WriteUsage(TextWriter error)
    {
        error.Write(Usage);
        error.Flush();
    }

    private static void Flush(TextWriter output, TextWriter error)
    {
        output.Flush();
        error.Flush();
    }

    private sealed class ParsedTokenCommandLine
    {
        public string? StorePath { get; set; }
        public string? Label { get; set; }
        public Guid? Id { get; set; }
        public int? LifetimeDays { get; set; }
        public string? OutputPath { get; set; }
    }
}
