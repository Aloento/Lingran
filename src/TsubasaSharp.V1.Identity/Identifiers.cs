namespace TsubasaSharp.V1.Identity;
/// <summary>Stable identifier of one membership namespace. It is random and independent of any node identifier.</summary>
public readonly record struct MembershipId
{
    /// <summary>The number of raw bytes represented by a MembershipId.</summary>
    public const int ByteLength = 32;

    /// <summary>The number of lowercase hexadecimal characters in a MembershipId.</summary>
    public const int HexLength = ByteLength * 2;

    private readonly string? _value;

    private MembershipId(string value) => _value = value;

    /// <summary>True for the default value, which contains no identifier and must not be used.</summary>
    public bool IsEmpty => _value is null;

    /// <summary>The canonical lowercase hexadecimal identifier, or the empty string for the default value.</summary>
    public string Value => _value ?? string.Empty;

    internal byte[] CopyBytes() => _value is null ? [] : Convert.FromHexString(_value);

    /// <summary>Creates a new random 256-bit MembershipId.</summary>
    public static MembershipId New() => new(HexText.New(ByteLength));

    /// <summary>Creates a MembershipId from exactly 32 bytes.</summary>
    public static MembershipId FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException("A MembershipId must be exactly 32 bytes.", nameof(bytes));
        }

        return new MembershipId(HexText.FromBytes(bytes));
    }

    /// <summary>Parses exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static MembershipId Parse(string value)
    {
        return TryParse(value, out MembershipId parsed)
            ? parsed
            : throw new FormatException("A MembershipId must be exactly 64 lowercase hexadecimal characters.");
    }

    /// <summary>Tries to parse exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static bool TryParse(string? value, out MembershipId result)
    {
        if (!HexText.IsCanonical(value, HexLength))
        {
            result = default;
            return false;
        }

        result = new MembershipId(value!);
        return true;
    }

    /// <inheritdoc />
    public override string ToString() => Value;
}

/// <summary>Content-derived identifier of a signed identity record: the SHA-256 hash of its canonical signed body.</summary>
public readonly record struct RecordId
{
    /// <summary>The number of raw bytes represented by a RecordId.</summary>
    public const int ByteLength = 32;

    /// <summary>The number of lowercase hexadecimal characters in a RecordId.</summary>
    public const int HexLength = ByteLength * 2;

    private readonly string? _value;

    private RecordId(string value) => _value = value;

    /// <summary>True for the default value, which contains no identifier and must not be used.</summary>
    public bool IsEmpty => _value is null;

    /// <summary>The canonical lowercase hexadecimal identifier, or the empty string for the default value.</summary>
    public string Value => _value ?? string.Empty;

    internal byte[] CopyBytes() => _value is null ? [] : Convert.FromHexString(_value);

    /// <summary>Creates a RecordId from exactly 32 bytes.</summary>
    public static RecordId FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException("A RecordId must be exactly 32 bytes.", nameof(bytes));
        }

        return new RecordId(HexText.FromBytes(bytes));
    }

    /// <summary>Parses exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static RecordId Parse(string value)
    {
        return TryParse(value, out RecordId parsed)
            ? parsed
            : throw new FormatException("A RecordId must be exactly 64 lowercase hexadecimal characters.");
    }

    /// <summary>Tries to parse exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static bool TryParse(string? value, out RecordId result)
    {
        if (!HexText.IsCanonical(value, HexLength))
        {
            result = default;
            return false;
        }

        result = new RecordId(value!);
        return true;
    }

    /// <inheritdoc />
    public override string ToString() => Value;
}

/// <summary>Identifier of one stored invitation record. It is random and independent of the secret invitation token.</summary>
public readonly record struct InvitationId
{
    /// <summary>The number of raw bytes represented by a InvitationId.</summary>
    public const int ByteLength = 32;

    /// <summary>The number of lowercase hexadecimal characters in a InvitationId.</summary>
    public const int HexLength = ByteLength * 2;

    private readonly string? _value;

    private InvitationId(string value) => _value = value;

    /// <summary>True for the default value, which contains no identifier and must not be used.</summary>
    public bool IsEmpty => _value is null;

    /// <summary>The canonical lowercase hexadecimal identifier, or the empty string for the default value.</summary>
    public string Value => _value ?? string.Empty;

    internal byte[] CopyBytes() => _value is null ? [] : Convert.FromHexString(_value);

    /// <summary>Creates a new random 256-bit InvitationId.</summary>
    public static InvitationId New() => new(HexText.New(ByteLength));

    /// <summary>Creates a InvitationId from exactly 32 bytes.</summary>
    public static InvitationId FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException("A InvitationId must be exactly 32 bytes.", nameof(bytes));
        }

        return new InvitationId(HexText.FromBytes(bytes));
    }

    /// <summary>Parses exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static InvitationId Parse(string value)
    {
        return TryParse(value, out InvitationId parsed)
            ? parsed
            : throw new FormatException("A InvitationId must be exactly 64 lowercase hexadecimal characters.");
    }

    /// <summary>Tries to parse exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static bool TryParse(string? value, out InvitationId result)
    {
        if (!HexText.IsCanonical(value, HexLength))
        {
            result = default;
            return false;
        }

        result = new InvitationId(value!);
        return true;
    }

    /// <inheritdoc />
    public override string ToString() => Value;
}

/// <summary>Opaque identifier of a shared resource. This library does not define how a resource identifier maps to a URI or a storage object.</summary>
public readonly record struct ShareResourceId
{
    /// <summary>The number of raw bytes represented by a ShareResourceId.</summary>
    public const int ByteLength = 32;

    /// <summary>The number of lowercase hexadecimal characters in a ShareResourceId.</summary>
    public const int HexLength = ByteLength * 2;

    private readonly string? _value;

    private ShareResourceId(string value) => _value = value;

    /// <summary>True for the default value, which contains no identifier and must not be used.</summary>
    public bool IsEmpty => _value is null;

    /// <summary>The canonical lowercase hexadecimal identifier, or the empty string for the default value.</summary>
    public string Value => _value ?? string.Empty;

    internal byte[] CopyBytes() => _value is null ? [] : Convert.FromHexString(_value);

    /// <summary>Creates a new random 256-bit ShareResourceId.</summary>
    public static ShareResourceId New() => new(HexText.New(ByteLength));

    /// <summary>Creates a ShareResourceId from exactly 32 bytes.</summary>
    public static ShareResourceId FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException("A ShareResourceId must be exactly 32 bytes.", nameof(bytes));
        }

        return new ShareResourceId(HexText.FromBytes(bytes));
    }

    /// <summary>Parses exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static ShareResourceId Parse(string value)
    {
        return TryParse(value, out ShareResourceId parsed)
            ? parsed
            : throw new FormatException("A ShareResourceId must be exactly 64 lowercase hexadecimal characters.");
    }

    /// <summary>Tries to parse exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static bool TryParse(string? value, out ShareResourceId result)
    {
        if (!HexText.IsCanonical(value, HexLength))
        {
            result = default;
            return false;
        }

        result = new ShareResourceId(value!);
        return true;
    }

    /// <inheritdoc />
    public override string ToString() => Value;
}

/// <summary>Caller-selected unique identifier of one share-authorization request, used with the ledger replay set.</summary>
public readonly record struct ShareRequestId
{
    /// <summary>The number of raw bytes represented by a ShareRequestId.</summary>
    public const int ByteLength = 32;

    /// <summary>The number of lowercase hexadecimal characters in a ShareRequestId.</summary>
    public const int HexLength = ByteLength * 2;

    private readonly string? _value;

    private ShareRequestId(string value) => _value = value;

    /// <summary>True for the default value, which contains no identifier and must not be used.</summary>
    public bool IsEmpty => _value is null;

    /// <summary>The canonical lowercase hexadecimal identifier, or the empty string for the default value.</summary>
    public string Value => _value ?? string.Empty;

    internal byte[] CopyBytes() => _value is null ? [] : Convert.FromHexString(_value);

    /// <summary>Creates a new random 256-bit ShareRequestId.</summary>
    public static ShareRequestId New() => new(HexText.New(ByteLength));

    /// <summary>Creates a ShareRequestId from exactly 32 bytes.</summary>
    public static ShareRequestId FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException("A ShareRequestId must be exactly 32 bytes.", nameof(bytes));
        }

        return new ShareRequestId(HexText.FromBytes(bytes));
    }

    /// <summary>Parses exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static ShareRequestId Parse(string value)
    {
        return TryParse(value, out ShareRequestId parsed)
            ? parsed
            : throw new FormatException("A ShareRequestId must be exactly 64 lowercase hexadecimal characters.");
    }

    /// <summary>Tries to parse exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static bool TryParse(string? value, out ShareRequestId result)
    {
        if (!HexText.IsCanonical(value, HexLength))
        {
            result = default;
            return false;
        }

        result = new ShareRequestId(value!);
        return true;
    }

    /// <inheritdoc />
    public override string ToString() => Value;
}
