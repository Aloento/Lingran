using System.Security.Cryptography;

namespace TsubasaSharp.HttpLane;

/// <summary>
/// Optional, authenticated-lane group presentation carried as opaque request headers. It is not a credential and
/// grants no authority by itself: the server must already have authenticated the bearer token and must bind every
/// member to the same principal before grouping. Values are validated lowercase hexadecimal.
/// </summary>
public sealed class HttpLaneGroupAdmission
{
    /// <summary>Request header carrying the opaque group identifier.</summary>
    public const string GroupIdHeader = "X-Tsubasa-Group-Id";
    /// <summary>Request header carrying the opaque group capability.</summary>
    public const string CapabilityHeader = "X-Tsubasa-Group-Capability";
    /// <summary>Request header carrying the zero-based lane index.</summary>
    public const string LaneIndexHeader = "X-Tsubasa-Lane-Index";
    /// <summary>Request header carrying the total lane count.</summary>
    public const string LaneCountHeader = "X-Tsubasa-Lane-Count";

    private HttpLaneGroupAdmission(string groupId, string capability, byte[] capabilityBytes, int laneIndex, int laneCount)
    {
        GroupId = groupId;
        Capability = capability;
        _capabilityBytes = capabilityBytes;
        LaneIndex = laneIndex;
        LaneCount = laneCount;
    }

    /// <summary>Opaque random group identifier (32 lowercase hex characters).</summary>
    public string GroupId { get; }

    /// <summary>Opaque random group capability (64 lowercase hex characters). Never log this value.</summary>
    public string Capability { get; }

    /// <summary>Returns only non-secret lane coordinates so accidental logging of a presentation cannot reveal the capability or group identifier.</summary>
    public override string ToString() => $"HttpLaneGroupAdmission {{ LaneIndex = {LaneIndex}, LaneCount = {LaneCount} }}";

    /// <summary>Zero-based lane index within the group.</summary>
    public int LaneIndex { get; }

    /// <summary>Number of lanes in this group; currently 2, 4 or 8.</summary>
    public int LaneCount { get; }

    private readonly byte[] _capabilityBytes;

    /// <summary>Compares the opaque capability bytes in constant time.</summary>
    public bool MatchesCapability(HttpLaneGroupAdmission other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return CryptographicOperations.FixedTimeEquals(_capabilityBytes, other._capabilityBytes);
    }

    /// <summary>Generates a fresh 128-bit group identifier.</summary>
    public static string NewGroupId() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    /// <summary>Generates a fresh 256-bit group capability.</summary>
    public static string NewCapability() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    /// <summary>Creates and validates a group presentation.</summary>
    public static HttpLaneGroupAdmission Create(string groupId, string capability, int laneIndex, int laneCount)
    {
        if (!IsLaneCount(laneCount))
        {
            throw new ArgumentOutOfRangeException(nameof(laneCount), "LaneCount must be 2, 4 or 8.");
        }
        if (laneIndex < 0 || laneIndex >= laneCount)
        {
            throw new ArgumentOutOfRangeException(nameof(laneIndex), "LaneIndex must be within [0, LaneCount).");
        }
        if (!TryParseHex(groupId, 16, out string? canonicalGroup) ||
            !TryParseHex(capability, 32, out string? canonicalCapability))
        {
            throw new ArgumentException("GroupId must be 32 hex characters and Capability must be 64 hex characters.");
        }
        return new HttpLaneGroupAdmission(canonicalGroup!, canonicalCapability!, Convert.FromHexString(canonicalCapability!), laneIndex, laneCount);
    }

    internal static bool TryParse(string? groupId, string? capability, string? laneIndex, string? laneCount, out HttpLaneGroupAdmission? admission)
    {
        admission = null;
        if (!int.TryParse(laneIndex, out int index) || !int.TryParse(laneCount, out int count) || !IsLaneCount(count) || index < 0 || index >= count)
        {
            return false;
        }
        if (!TryParseHex(groupId, 16, out string? canonicalGroup) || !TryParseHex(capability, 32, out string? canonicalCapability))
        {
            return false;
        }
        admission = new HttpLaneGroupAdmission(canonicalGroup!, canonicalCapability!, Convert.FromHexString(canonicalCapability!), index, count);
        return true;
    }

    private static bool IsLaneCount(int laneCount) => laneCount is 2 or 4 or 8;

    private static bool TryParseHex(string? value, int byteLength, out string? canonical)
    {
        canonical = null;
        if (value is null || value.Length != byteLength * 2)
        {
            return false;
        }
        foreach (char c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }
        canonical = value.ToLowerInvariant();
        return true;
    }
}
