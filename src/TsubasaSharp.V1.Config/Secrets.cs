namespace TsubasaSharp.V1.Config;

/// <summary>
/// Marks a secret value without exposing it through normal string conversion,
/// record formatting, logging, or redacted serialization. Call <see cref="Reveal"/>
/// only at the point of use (for example, when opening the referenced secret).
/// Do not put a secret value in a configuration document.
/// </summary>
public readonly struct SecretValue : IEquatable<SecretValue>
{
    /// <summary>Constant replacement text used for every secret in logs and redacted output.</summary>
    public const string Mask = "***";

    private readonly string? _value;

    public SecretValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        _value = value;
    }

    /// <summary>True when this instance was constructed with a value.</summary>
    public bool HasValue => _value is not null;

    /// <summary>
    /// Returns the secret. The return value is sensitive; never log it or include
    /// it in diagnostics, exception messages, or exported configuration.
    /// </summary>
    public string Reveal() => _value ?? throw new InvalidOperationException("The secret value is not set.");

    public bool Equals(SecretValue other) => string.Equals(_value, other._value, StringComparison.Ordinal);

    public override bool Equals(object? obj) => obj is SecretValue other && Equals(other);

    public override int GetHashCode() => _value is null ? 0 : StringComparer.Ordinal.GetHashCode(_value);

    /// <summary>Always returns the fixed mask, never the secret.</summary>
    public override string ToString() => Mask;

    public static bool operator ==(SecretValue left, SecretValue right) => left.Equals(right);
    public static bool operator !=(SecretValue left, SecretValue right) => !left.Equals(right);
}

/// <summary>Where a named secret is resolved by the host, never the secret itself.</summary>
public enum SecretReferenceKind
{
    /// <summary>An environment variable.</summary>
    Environment,

    /// <summary>An external file whose content is the secret.</summary>
    File,

    /// <summary>An operating-system or host secret store entry.</summary>
    Store,
}

/// <summary>
/// A reference to a secret held outside the configuration document. The name is
/// treated as sensitive as well: it is masked in redacted JSON and ToString.
/// </summary>
public sealed record SecretReference(SecretReferenceKind Kind, SecretValue Name)
{
    public override string ToString() => $"SecretReference {{ Kind = {Kind}, Name = {SecretValue.Mask} }}";
}
