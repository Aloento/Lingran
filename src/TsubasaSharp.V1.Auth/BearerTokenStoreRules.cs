namespace TsubasaSharp.V1.Auth;

internal static class BearerTokenStoreRules
{
    internal const int MaxLabelLength = 128;

    internal static bool IsValidLabel(string? label)
    {
        if (string.IsNullOrWhiteSpace(label) || label.Length > MaxLabelLength)
        {
            return false;
        }

        foreach (char value in label)
        {
            if (char.IsControl(value))
            {
                return false;
            }
        }

        return true;
    }

    internal static void EnsureValidLabel(string? label, string parameterName)
    {
        if (!IsValidLabel(label))
        {
            throw new ArgumentException($"A device label must contain 1-{MaxLabelLength} non-control characters and must not be blank.", parameterName);
        }
    }

    internal static bool IsValidRecord(BearerTokenRecord? record)
    {
        return record is not null
            && record.TokenId != Guid.Empty
            && record.DeviceId != Guid.Empty
            && IsValidLabel(record.Label)
            && !record.Digest.IsEmpty
            && record.IssuedAt != default
            && record.ExpiresAt > record.IssuedAt
            && (record.ReplacedByTokenId is null || record.RevokedAt is not null)
            && record.ReplacedByTokenId != record.TokenId;
    }

    internal static void EnsureValidRecord(BearerTokenRecord? record)
    {
        if (record is null)
        {
            throw new ArgumentNullException(nameof(record));
        }

        if (!IsValidRecord(record))
        {
            throw new ArgumentException("The bearer token record is invalid.", nameof(record));
        }
    }
}
