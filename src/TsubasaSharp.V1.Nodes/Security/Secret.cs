using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.Nodes;

/// <summary>
/// Owns a byte secret and makes accidental disclosure hard: <see cref="ToString"/> never reveals the value,
/// disposal zeroes the backing buffer, and value equality is constant time. Callers must obtain the bytes
/// through <see cref="RevealUtf8"/> only at the moment they are actually needed.
/// </summary>
public sealed class Secret : IDisposable, IEquatable<Secret>
{
    private byte[]? _value;

    /// <summary>Copies and owns the supplied UTF-8 bytes.</summary>
    public Secret(ReadOnlySpan<byte> utf8)
    {
        _value = utf8.ToArray();
    }

    /// <summary>Copies and owns the supplied UTF-8 bytes.</summary>
    public static Secret FromUtf8(ReadOnlySpan<byte> utf8) => new(utf8);

    /// <summary>Encodes the string as UTF-8 and owns the copied bytes. The source string itself is not zeroed by .NET.</summary>
    public static Secret FromString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new(Encoding.UTF8.GetBytes(value));
    }

    /// <summary>Whether <see cref="Dispose"/> has already zeroed the secret.</summary>
    [JsonIgnore]
    public bool IsDisposed => Volatile.Read(ref _value) is null;

    /// <summary>Length of the UTF-8 secret in bytes.</summary>
    [JsonIgnore]
    public int ByteLength => (Volatile.Read(ref _value) ?? throw new ObjectDisposedException(nameof(Secret))).Length;

    /// <summary>Returns the secret bytes. The returned span is only valid while this object remains undisposed.</summary>
    public ReadOnlySpan<byte> RevealUtf8() => Volatile.Read(ref _value) ?? throw new ObjectDisposedException(nameof(Secret));

    /// <summary>Materialises the secret as a string. The resulting string cannot be zeroed by this library.</summary>
    public string RevealString() => Encoding.UTF8.GetString(RevealUtf8());

    /// <summary>Creates an independent copy that the caller owns.</summary>
    public Secret Clone() => new(RevealUtf8());

    /// <summary>Compares two secrets without data-dependent early exit.</summary>
    public bool FixedTimeEquals(Secret? other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return CryptographicOperations.FixedTimeEquals(RevealUtf8(), other.RevealUtf8());
    }

    /// <summary>Zeroes the backing buffer. Further reveal calls throw <see cref="ObjectDisposedException"/>.</summary>
    public void Dispose()
    {
        byte[]? value = Interlocked.Exchange(ref _value, null);
        if (value is not null)
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }

    /// <inheritdoc />
    public bool Equals(Secret? other) => other is not null && FixedTimeEquals(other);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is Secret other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => 0;

    /// <inheritdoc />
    public override string ToString() => "[redacted]";
}
