using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.SystemTuning;

public enum TcpAutotunePhase
{
    Applying,
    Applied,
    Restoring,
}

/// <summary>The exact ownership and rollback baseline recorded before any host change.</summary>
public sealed record TcpAutotuneJournal
{
    public required TcpAutotunePhase Phase { get; init; }
    public required string OwnerId { get; init; }
    public required TcpAutotuneVector PreviousWmem { get; init; }
    public required TcpAutotuneVector PreviousRmem { get; init; }
    public required TcpAutotuneVector DesiredWmem { get; init; }
    public required TcpAutotuneVector DesiredRmem { get; init; }
    public required bool Persisted { get; init; }
    public required string DropInFile { get; init; }
    public required DateTimeOffset CreatedAtUtc { get; init; }
}

internal static class TcpAutotuneJournalCodec
{
    internal const int MaximumJournalBytes = 8192;
    private const string Kind = "tsubasa-tcp-autotune-journal";
    private const int Version = 1;

    private static readonly JsonSerializerOptions Options = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
        WriteIndented = false,
    };

    private sealed class JournalDocument
    {
        public int Version { get; set; }
        public string Kind { get; set; } = string.Empty;
        public string Phase { get; set; } = string.Empty;
        public string OwnerId { get; set; } = string.Empty;
        public string PreviousWmem { get; set; } = string.Empty;
        public string PreviousRmem { get; set; } = string.Empty;
        public string DesiredWmem { get; set; } = string.Empty;
        public string DesiredRmem { get; set; } = string.Empty;
        public bool Persisted { get; set; }
        public string DropInFile { get; set; } = string.Empty;
        public string CreatedAtUtc { get; set; } = string.Empty;
        public string Sha256 { get; set; } = string.Empty;
    }

    internal static string DropInText(string ownerId, TcpAutotuneVector wmem, TcpAutotuneVector rmem) =>
        string.Join("\n",
        [
            "# TsubasaSharp tcp-autotune drop-in (managed; do not edit)",
            "# owner-id: " + ownerId,
            "# Revert with: tsubasa network-tuning restore --consent",
            "net.ipv4.tcp_wmem = " + wmem.ToCanonicalString(),
            "net.ipv4.tcp_rmem = " + rmem.ToCanonicalString(),
            string.Empty,
        ]);

    internal static byte[] Encode(TcpAutotuneJournal journal)
    {
        var document = new JournalDocument
        {
            Version = Version,
            Kind = Kind,
            Phase = PhaseName(journal.Phase),
            OwnerId = journal.OwnerId,
            PreviousWmem = journal.PreviousWmem.ToCanonicalString(),
            PreviousRmem = journal.PreviousRmem.ToCanonicalString(),
            DesiredWmem = journal.DesiredWmem.ToCanonicalString(),
            DesiredRmem = journal.DesiredRmem.ToCanonicalString(),
            Persisted = journal.Persisted,
            DropInFile = journal.DropInFile,
            CreatedAtUtc = journal.CreatedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
        };
        document.Sha256 = Hash(document);
        return JsonSerializer.SerializeToUtf8Bytes(document, Options);
    }

    internal static bool TryDecode(ReadOnlySpan<byte> bytes, out TcpAutotuneJournal? journal)
    {
        journal = null;
        if (bytes.Length == 0 || bytes.Length > MaximumJournalBytes)
            return false;
        try
        {
            JournalDocument? document = JsonSerializer.Deserialize<JournalDocument>(bytes, Options);
            if (document is null || document.Version != Version || !string.Equals(document.Kind, Kind, StringComparison.Ordinal))
                return false;
            if (document.OwnerId.Length != 32 || !Guid.TryParseExact(document.OwnerId, "N", out _) ||
                !string.Equals(document.OwnerId, document.OwnerId.ToLowerInvariant(), StringComparison.Ordinal))
                return false;
            if (!TryParsePhase(document.Phase, out TcpAutotunePhase phase))
                return false;
            if (!TcpAutotuneVector.TryParse(document.PreviousWmem, out TcpAutotuneVector previousWmem) ||
                !TcpAutotuneVector.TryParse(document.PreviousRmem, out TcpAutotuneVector previousRmem) ||
                !TcpAutotuneVector.TryParse(document.DesiredWmem, out TcpAutotuneVector desiredWmem) ||
                !TcpAutotuneVector.TryParse(document.DesiredRmem, out TcpAutotuneVector desiredRmem))
                return false;
            if (desiredWmem != TcpAutotunePolicy.RaiseMaximum(previousWmem) ||
                desiredRmem != TcpAutotunePolicy.RaiseMaximum(previousRmem))
                return false;
            if (string.IsNullOrEmpty(document.DropInFile) || document.DropInFile.Length > 512 ||
                !DateTimeOffset.TryParse(document.CreatedAtUtc, CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind, out DateTimeOffset createdAt))
                return false;
            if (document.Sha256.Length != 64 || !string.Equals(document.Sha256, Hash(document), StringComparison.OrdinalIgnoreCase))
                return false;
            journal = new TcpAutotuneJournal
            {
                Phase = phase,
                OwnerId = document.OwnerId,
                PreviousWmem = previousWmem,
                PreviousRmem = previousRmem,
                DesiredWmem = desiredWmem,
                DesiredRmem = desiredRmem,
                Persisted = document.Persisted,
                DropInFile = document.DropInFile,
                CreatedAtUtc = createdAt.ToUniversalTime(),
            };
            return true;
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException or ArgumentException or FormatException or OverflowException)
        {
            return false;
        }
    }

    private static string Hash(JournalDocument document)
    {
        string canonical = string.Join("\n",
        [
            "tsubasa-tcp-autotune-journal-v1",
            document.Version.ToString(CultureInfo.InvariantCulture),
            document.Kind,
            document.Phase,
            document.OwnerId,
            document.PreviousWmem,
            document.PreviousRmem,
            document.DesiredWmem,
            document.DesiredRmem,
            document.Persisted ? "1" : "0",
            document.DropInFile,
            document.CreatedAtUtc,
        ]);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    private static string PhaseName(TcpAutotunePhase phase) => phase switch
    {
        TcpAutotunePhase.Applying => "applying",
        TcpAutotunePhase.Applied => "applied",
        TcpAutotunePhase.Restoring => "restoring",
        _ => throw new ArgumentOutOfRangeException(nameof(phase)),
    };

    private static bool TryParsePhase(string text, out TcpAutotunePhase phase)
    {
        switch (text)
        {
            case "applying":
                phase = TcpAutotunePhase.Applying;
                return true;
            case "applied":
                phase = TcpAutotunePhase.Applied;
                return true;
            case "restoring":
                phase = TcpAutotunePhase.Restoring;
                return true;
            default:
                phase = default;
                return false;
        }
    }
}