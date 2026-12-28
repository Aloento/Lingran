using System.Net;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

internal enum SystemProxyJournalPhase
{
    Applying = 1,
    Applied = 2,
    Restoring = 3,
}

internal sealed class SystemProxyJournalValue
{
    public SystemProxyValueKind Kind { get; set; }
    public string? StringValue { get; set; }
    public int? DWordValue { get; set; }
}

internal sealed class SystemProxyJournalEntry
{
    public string Area { get; set; } = "";
    public string Name { get; set; } = "";
    public SystemProxyJournalValue? Original { get; set; }
    public SystemProxyJournalValue Desired { get; set; } = new();
}

internal sealed class SystemProxyJournal
{
    public int FormatVersion { get; set; }
    public string BackendId { get; set; } = "";
    public SystemProxyPlatform Platform { get; set; }
    public string EndpointHost { get; set; } = "";
    public int EndpointPort { get; set; }
    public SystemProxyJournalPhase Phase { get; set; }
    public string TransactionId { get; set; } = "";
    public DateTimeOffset CreatedAtUtc { get; set; }
    public List<SystemProxyJournalEntry> Entries { get; set; } = [];
}

internal sealed class SystemProxyJournalEnvelope
{
    public int Format { get; set; }
    public string Payload { get; set; } = "";
    public string Sha256 { get; set; } = "";
}

/// <summary>
/// The on-disk journal envelope: the payload is serialized separately and protected by a
/// SHA-256 checksum. Writes use a same-directory temporary file, restrictive permissions and a
/// final replace. The checksum detects accidental or simple tampering; it is not an
/// authenticated capability boundary, because the journal lives in the user's own app data.
/// </summary>
internal static class SystemProxyJournalFile
{
    private const int MaximumJournalEntries = 256;
    private const int MaximumStringLength = 1048576;

    private static readonly JsonSerializerOptions s_jsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal static void Write(string path, SystemProxyJournal journal)
    {
        string payload = JsonSerializer.Serialize(journal, s_jsonOptions);
        var envelope = new SystemProxyJournalEnvelope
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

    internal static bool TryDeserialize(string text, out SystemProxyJournal? journal, out string? reason)
    {
        journal = null;
        reason = null;
        try
        {
            SystemProxyJournalEnvelope? envelope = JsonSerializer.Deserialize<SystemProxyJournalEnvelope>(text, s_jsonOptions);
            if (envelope is null || envelope.Format != 1 || envelope.Payload is null || envelope.Sha256 is null
                || envelope.Payload.Length == 0 || envelope.Sha256.Length != 64
                || !string.Equals(envelope.Sha256, Sha256Hex(envelope.Payload), StringComparison.Ordinal))
            {
                reason = "The journal envelope format or checksum is invalid.";
                return false;
            }
            SystemProxyJournal? parsed = JsonSerializer.Deserialize<SystemProxyJournal>(envelope.Payload, s_jsonOptions);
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

    private static bool IsValid(SystemProxyJournal? journal, out string? reason)
    {
        reason = null;
        if (journal is null || journal.FormatVersion != 1
            || string.IsNullOrEmpty(journal.BackendId) || !SystemProxyPlanValidator.IsSafeText(journal.BackendId, false, 1024)
            || !Enum.IsDefined(journal.Platform)
            || !IsLoopbackHost(journal.EndpointHost) || journal.EndpointPort is < 1 or > 65535
            || !Enum.IsDefined(journal.Phase)
            || string.IsNullOrEmpty(journal.TransactionId) || !SystemProxyPlanValidator.IsSafeText(journal.TransactionId, false, 128)
            || journal.Entries is null || journal.Entries.Count == 0 || journal.Entries.Count > MaximumJournalEntries)
        {
            reason = "The journal header or entry count is invalid.";
            return false;
        }

        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (SystemProxyJournalEntry? entry in journal.Entries)
        {
            if (entry is null || string.IsNullOrEmpty(entry.Area) || string.IsNullOrEmpty(entry.Name)
                || !SystemProxyPlanValidator.IsSafeText(entry.Area, false, 4096)
                || !SystemProxyPlanValidator.IsSafeText(entry.Name, false, 4096)
                || !keys.Add(entry.Area + "\u0000" + entry.Name)
                || !IsValidValue(entry.Desired, allowNull: false)
                || (entry.Original is not null && !IsValidValue(entry.Original, allowNull: false))
                || ValuesEqual(entry.Original, entry.Desired))
            {
                reason = "The journal contains an invalid, duplicate, or no-op entry.";
                return false;
            }
        }
        return true;
    }

    private static bool IsLoopbackHost(string? host)
    {
        if (!SystemProxyPlanValidator.IsSafeText(host, false, 255) || host is null) return false;
        if (!IPAddress.TryParse(host, out IPAddress? address)) return false;
        if (address.IsIPv4MappedToIPv6 || !IPAddress.IsLoopback(address)) return false;
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && address.ScopeId != 0) return false;
        return string.Equals(host, address.ToString(), StringComparison.Ordinal);
    }

    private static bool IsValidValue(SystemProxyJournalValue? value, bool allowNull)
    {
        if (value is null) return allowNull;
        return value.Kind switch
        {
            SystemProxyValueKind.String => value.StringValue is not null && value.StringValue.Length <= MaximumStringLength && value.DWordValue is null,
            SystemProxyValueKind.DWord => value.DWordValue is not null && value.StringValue is null,
            _ => false,
        };
    }

    private static bool ValuesEqual(SystemProxyJournalValue? left, SystemProxyJournalValue? right)
    {
        if (left is null || right is null) return left is null && right is null;
        return left.Kind == right.Kind && left.StringValue == right.StringValue && left.DWordValue == right.DWordValue;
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
