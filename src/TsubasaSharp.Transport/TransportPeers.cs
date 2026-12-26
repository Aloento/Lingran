using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace TsubasaSharp.Transport;

/// <summary>What the server does with a peer whose key authenticated the handshake.</summary>
public enum TransportPeerAdmission
{
    Allow,
    RefuseSilently,
}

/// <summary>
/// One credential the server accepts at the latest v2 handshake. A peer's PSK picks its
/// identity and inner-address policy. The transport never offers reliable streams; a
/// streams-only key is admitted only when the host installs an admission policy for it,
/// and raw inner packets from such a session are still dropped.
/// </summary>
public sealed class TransportPeer
{
    public const int PskSize = 32;
    public const int MaxNameLength = 64;
    private readonly byte[] _psk;
    private readonly byte[] _fingerprint;
    private readonly InnerPrefix[] _allowedClientPrefixes;

    /// <summary>Creates a named client credential.</summary>
    /// <param name="name">Client name: 1-64 ASCII letters, digits, '_' or '-'.</param>
    /// <param name="psk">Pre-shared key, exactly 32 bytes (derive from the client's password with PasswordKeyDerivation.DerivePsk).</param>
    /// <param name="allowedClientPrefixes">Canonical CIDR prefixes this key may hold; empty for an unbound key.</param>
    /// <param name="streamsOnly">The client is served reliable streams and no inner packets; raw-IP sessions are refused by default.</param>
    /// <param name="refuseReason">When set, handshakes under this key are answered in silence and this reason is available to host logs.</param>
    /// <param name="tag">Optional host object attached to the credential, for a gateway adapter's own mapping.</param>
    public TransportPeer(string name, ReadOnlySpan<byte> psk, IReadOnlyList<InnerPrefix>? allowedClientPrefixes = null,
        bool streamsOnly = false, string? refuseReason = null, object? tag = null)
    {
        if (!IsValidName(name))
            throw new ArgumentException("A client name must be 1-64 ASCII letters, digits, '_' or '-'.", nameof(name));
        if (psk.Length != PskSize)
            throw new ArgumentException("A pre-shared key must be 32 bytes.", nameof(psk));
        InnerPrefix[] allowed = allowedClientPrefixes is null ? [] : allowedClientPrefixes.ToArray();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (InnerPrefix prefix in allowed)
        {
            if (!IsCanonical(prefix))
                throw new ArgumentException("Allowed prefixes must be valid canonical CIDR prefixes: " + prefix, nameof(allowedClientPrefixes));
            if (!seen.Add(prefix.ToString()))
                throw new ArgumentException("Client '" + name + "' repeats the inner prefix " + prefix + ".", nameof(allowedClientPrefixes));
        }
        if (streamsOnly && allowed.Length > 0)
            throw new ArgumentException("Client '" + name + "' is served streams only and cannot hold inner addresses.", nameof(allowedClientPrefixes));
        Name = name;
        _psk = psk.ToArray();
        _fingerprint = SHA256.HashData(_psk);
        _allowedClientPrefixes = allowed;
        StreamsOnly = streamsOnly;
        RefuseReason = string.IsNullOrWhiteSpace(refuseReason) ? null : refuseReason.Trim();
        Tag = tag;
    }

    private TransportPeer(ReadOnlySpan<byte> sharedPsk)
    {
        Name = string.Empty;
        _psk = sharedPsk.ToArray();
        _fingerprint = SHA256.HashData(_psk);
        _allowedClientPrefixes = [];
    }

    /// <summary>Client name; empty for the shared credential of the single-PSK constructor.</summary>
    public string Name { get; }

    /// <summary>Pre-shared key bytes. This is a server-side secret: never log it or return it from a control interface.</summary>
    public ReadOnlyMemory<byte> Psk => _psk;

    /// <summary>Inner prefixes this key is bound to; empty means unbound (any address no bound peer holds).</summary>
    public IReadOnlyList<InnerPrefix> AllowedClientPrefixes => _allowedClientPrefixes;

    /// <summary>True for a peer that is served reliable streams and may never send inner IP packets.</summary>
    public bool StreamsOnly { get; }

    /// <summary>Reason a key is refused in silence, or null when it is served.</summary>
    public string? RefuseReason { get; }

    /// <summary>True when handshakes under this key are always answered in silence.</summary>
    public bool IsRefused => RefuseReason is not null;

    /// <summary>True when this credential is bound to at least one inner prefix.</summary>
    public bool IsBound => _allowedClientPrefixes.Length > 0;

    /// <summary>Optional host object attached to this credential; the transport never inspects it.</summary>
    public object? Tag { get; }

    /// <summary>True when the name is valid for a named client credential.</summary>
    public static bool IsValidName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > MaxNameLength) return false;
        foreach (char c in name)
            if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '-')) return false;
        return true;
    }

    internal ReadOnlySpan<byte> PskSpan => _psk;
    internal ReadOnlySpan<byte> Fingerprint => _fingerprint;
    internal static TransportPeer CreateShared(ReadOnlySpan<byte> psk) => new(psk);

    internal static bool HasSameDefinition(TransportPeer a, TransportPeer b)
    {
        if (ReferenceEquals(a, b)) return true;
        if (!string.Equals(a.Name, b.Name, StringComparison.Ordinal)) return false;
        if (a.StreamsOnly != b.StreamsOnly) return false;
        if (!string.Equals(a.RefuseReason, b.RefuseReason, StringComparison.Ordinal)) return false;
        if (!CryptographicOperations.FixedTimeEquals(a.PskSpan, b.PskSpan)) return false;
        if (a._allowedClientPrefixes.Length != b._allowedClientPrefixes.Length) return false;
        for (int i = 0; i < a._allowedClientPrefixes.Length; i++)
        {
            InnerPrefix x = a._allowedClientPrefixes[i];
            InnerPrefix y = b._allowedClientPrefixes[i];
            if (x.Bits != y.Bits || x.Address.AddressFamily != y.Address.AddressFamily || !x.Address.Equals(y.Address)) return false;
        }
        return true;
    }

    private static bool IsCanonical(InnerPrefix prefix)
    {
        byte[] bytes = prefix.Address.GetAddressBytes();
        int whole = prefix.Bits / 8;
        int rest = prefix.Bits % 8;
        if (rest != 0)
        {
            int mask = 0xFF << (8 - rest);
            if ((bytes[whole] & mask) != 0) return false;
            whole++;
        }
        for (int i = whole; i < bytes.Length; i++)
            if (bytes[i] != 0) return false;
        return true;
    }
}

/// <summary>
/// Immutable server key set for the latest v2 handshake: optional shared credential plus named
/// per-client credentials (upstream -peers model). Lookup tries every key and compares PSKs
/// without early exit. Keys are never included in exceptions or formatted output.
/// </summary>
public sealed class TransportPeerKeyring
{
    /// <summary>Most named clients in one keyring; the optional shared credential is extra.</summary>
    public const int MaxPeers = 64;
    private readonly TransportPeer[] _keys;
    private readonly TransportPeer[] _peers;
    private readonly InnerPrefix[] _reservedPrefixes;

    private TransportPeerKeyring(TransportPeer[] keys, TransportPeer[] peers, InnerPrefix[] reservedPrefixes)
    {
        _keys = keys;
        _peers = peers;
        _reservedPrefixes = reservedPrefixes;
        HasSharedKey = keys.Length > 0 && keys[0].Name.Length == 0;
    }

    /// <summary>Builds a keyring from named peers and an optional shared PSK (32 bytes). At least one key is required.</summary>
    public static TransportPeerKeyring Create(IEnumerable<TransportPeer>? peers = null, ReadOnlySpan<byte> sharedPsk = default)
    {
        var named = new List<TransportPeer>();
        if (peers != null)
        {
            foreach (TransportPeer? peer in peers)
            {
                if (peer is null) throw new ArgumentException("A peer entry cannot be null.", nameof(peers));
                named.Add(peer);
            }
        }
        if (named.Count > MaxPeers)
            throw new ArgumentException("At most " + MaxPeers + " named peers are supported.", nameof(peers));
        if (sharedPsk.Length is not (0 or TransportPeer.PskSize))
            throw new ArgumentException("A shared key must be 32 bytes.", nameof(sharedPsk));
        var keys = new List<TransportPeer>(named.Count + 1);
        if (sharedPsk.Length == TransportPeer.PskSize) keys.Add(TransportPeer.CreateShared(sharedPsk));
        keys.AddRange(named);
        if (keys.Count == 0) throw new ArgumentException("A keyring needs at least one shared or named PSK.", nameof(peers));
        for (int i = 0; i < keys.Count; i++)
        {
            TransportPeer p = keys[i];
            for (int j = 0; j < i; j++)
            {
                TransportPeer q = keys[j];
                if (CryptographicOperations.FixedTimeEquals(p.PskSpan, q.PskSpan))
                    throw new ArgumentException("Two peer credentials have the same pre-shared key.", nameof(peers));
                if (string.Equals(p.Name, q.Name, StringComparison.Ordinal)) continue;
                foreach (InnerPrefix a in p.AllowedClientPrefixes)
                    foreach (InnerPrefix b in q.AllowedClientPrefixes)
                        if (Overlaps(a, b))
                            throw new ArgumentException("Peers '" + q.Name + "' and '" + p.Name + "' both hold " + a + ".", nameof(peers));
            }
        }
        var reserved = new List<InnerPrefix>();
        foreach (TransportPeer key in keys) reserved.AddRange(key.AllowedClientPrefixes);
        return new TransportPeerKeyring(keys.ToArray(), named.ToArray(), reserved.ToArray());
    }

    /// <summary>Named client credentials (the shared credential, when present, is not in this list).</summary>
    public IReadOnlyList<TransportPeer> Peers => _peers;
    /// <summary>True when a shared credential accompanies the named peers.</summary>
    public bool HasSharedKey { get; }
    /// <summary>Union of all inner prefixes bound to any key in this ring.</summary>
    public IReadOnlyList<InnerPrefix> ReservedPrefixes => _reservedPrefixes;
    internal IReadOnlyList<TransportPeer> Keys => _keys;

    /// <summary>Finds the credential holding exactly this PSK. Every key is compared without early exit.</summary>
    public bool TryAuthenticate(ReadOnlySpan<byte> psk, out TransportPeer? credential)
    {
        credential = null;
        Span<byte> padded = stackalloc byte[TransportPeer.PskSize];
        bool lengthMatches = psk.Length == TransportPeer.PskSize;
        if (lengthMatches) psk.CopyTo(padded);
        int match = -1;
        for (int i = 0; i < _keys.Length; i++)
        {
            bool equal = CryptographicOperations.FixedTimeEquals(padded, _keys[i].PskSpan);
            if (equal && lengthMatches && match < 0) match = i;
        }
        if (match >= 0) credential = _keys[match];
        return match >= 0;
    }

    /// <summary>
    /// Whether this credential may hold an inner address in hub mode: a key bound to prefixes
    /// only within those; an unbound key only an address no bound peer holds.
    /// </summary>
    public bool MayHoldAddress(TransportPeer credential, IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(address);
        if (credential.IsBound)
        {
            foreach (InnerPrefix prefix in credential.AllowedClientPrefixes)
                if (prefix.Contains(address)) return true;
            return false;
        }
        return !IsAddressReserved(address);
    }

    internal bool IsAddressReserved(IPAddress address)
    {
        foreach (InnerPrefix prefix in _reservedPrefixes)
            if (prefix.Contains(address)) return true;
        return false;
    }

    internal bool ContainsDefinition(TransportPeer credential)
    {
        foreach (TransportPeer key in _keys)
            if (TransportPeer.HasSameDefinition(key, credential)) return true;
        return false;
    }

    private static bool Overlaps(InnerPrefix a, InnerPrefix b)
    {
        if (a.Address.AddressFamily != b.Address.AddressFamily) return false;
        int bits = Math.Min(a.Bits, b.Bits);
        var network = new InnerPrefix(a.Address, bits);
        return network.Contains(b.Address);
    }
}
