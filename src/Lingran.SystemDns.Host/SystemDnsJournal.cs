using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Lingran.SystemDns.Host;

internal enum SystemDnsJournalPhase
{
    Applying = 1,
    Applied = 2,
    Restoring = 3,
}

internal sealed class SystemDnsJournal
{
    public int FormatVersion { get; set; }
    public string BackendId { get; set; } = "";
    public SystemDnsPlatform Platform { get; set; }
    public string TargetDescription { get; set; } = "";
    public SystemDnsJournalPhase Phase { get; set; }
    public string TransactionId { get; set; } = "";
    public DateTimeOffset CreatedAtUtc { get; set; }
    public string OriginalPayload { get; set; } = "";
}

internal sealed class SystemDnsJournalEnvelope
{
    public int Format { get; set; }
    public string Payload { get; set; } = "";
    public string Sha256 { get; set; } = "";
}

/// <summary>
/// On-disk journal envelope. The payload is serialized separately and protected by a SHA-256
/// checksum; writes use a same-directory temporary file, restrictive permissions and an atomic
/// replace. The checksum detects accidental corruption or simple tampering, not an authenticated
/// boundary, because the journal lives in the user profile.
/// </summary>
internal static class SystemDnsJournalFile
{
    internal const int MaximumPayloadLength = 1500000;
    private const int MaximumTextLength = 1024;

    private static readonly JsonSerializerOptions s_jsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
    };

    internal static void Write(string path, SystemDnsJournal journal)
    {
        string payload = JsonSerializer.Serialize(journal, s_jsonOptions);
        var envelope = new SystemDnsJournalEnvelope
        {
            Format = 1,
            Payload = payload,
            Sha256 = Sha256Hex(payload),
        };
        string text = JsonSerializer.Serialize(envelope, s_jsonOptions);
        string directory = Path.GetDirectoryName(path)
            ?? throw new IOException("The journal path has no directory.");
        Directory.CreateDirectory(directory);
        string temporaryPath = Path.Combine(directory, "journal." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.WriteThrough,
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var stream = new FileStream(temporaryPath, options))
            {
                if (OperatingSystem.IsWindows()) HardenWindowsFileAcl(temporaryPath);
                byte[] bytes = Encoding.UTF8.GetBytes(text);
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporaryPath, path, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temporaryPath)) File.Delete(temporaryPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    internal static bool TryDeserialize(string text, out SystemDnsJournal? journal, out string? reason)
    {
        journal = null;
        reason = null;
        try
        {
            SystemDnsJournalEnvelope? envelope = JsonSerializer.Deserialize<SystemDnsJournalEnvelope>(text, s_jsonOptions);
            if (envelope is null || envelope.Format != 1 || envelope.Payload is null || envelope.Sha256 is null
                || envelope.Payload.Length == 0 || envelope.Sha256.Length != 64
                || !string.Equals(envelope.Sha256, Sha256Hex(envelope.Payload), StringComparison.OrdinalIgnoreCase))
            {
                reason = "The journal envelope format or checksum is invalid.";
                return false;
            }
            SystemDnsJournal? parsed = JsonSerializer.Deserialize<SystemDnsJournal>(envelope.Payload, s_jsonOptions);
            if (!IsValid(parsed, out string? validationReason))
            {
                reason = validationReason;
                return false;
            }
            journal = parsed;
            return true;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or FormatException or ArgumentException)
        {
            reason = "The journal is not valid JSON of the expected shape.";
            return false;
        }
    }

    private static bool IsValid(SystemDnsJournal? journal, out string? reason)
    {
        reason = null;
        if (journal is null || journal.FormatVersion != 1
            || !IsSafeText(journal.BackendId, MaximumTextLength)
            || !IsSafeText(journal.TargetDescription, MaximumTextLength)
            || !Enum.IsDefined(journal.Platform)
            || !Enum.IsDefined(journal.Phase)
            || journal.TransactionId is null || !Guid.TryParseExact(journal.TransactionId, "N", out _)
            || journal.CreatedAtUtc == default
            || journal.OriginalPayload is null || journal.OriginalPayload.Length == 0
            || journal.OriginalPayload.Length > MaximumPayloadLength
            || !IsPrintable(journal.OriginalPayload))
        {
            reason = "The journal header, phase, or original payload is invalid.";
            return false;
        }
        return true;
    }

    private static bool IsSafeText(string? text, int maximumLength)
    {
        if (string.IsNullOrEmpty(text) || text.Length > maximumLength) return false;
        if (char.IsWhiteSpace(text[0]) || char.IsWhiteSpace(text[^1])) return false;
        return IsPrintable(text);
    }

    private static bool IsPrintable(string text)
    {
        foreach (char c in text)
        {
            if (char.IsControl(c)) return false;
        }
        return true;
    }

    private static string Sha256Hex(string payload) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();

    [SupportedOSPlatform("windows")]
    private static void HardenWindowsFileAcl(string path)
    {
        var identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier? user = identity.User;
        if (user is null) throw new IOException("The current Windows user has no security identifier.");
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
        security.SetOwner(user);
        new FileInfo(path).SetAccessControl(security);
    }
}
