using System.Diagnostics.CodeAnalysis;

namespace TsubasaSharp.Acme;

/// <summary>Raised when a domain (or an overlapping wildcard scope) is already managed by a different owner.</summary>
public sealed class AcmeDomainOwnershipConflictException : Exception
{
    public AcmeDomainOwnershipConflictException(string domain, string ownerId, string existingOwner)
        : base($"Domain {domain} is already owned by '{existingOwner}' and cannot also be managed by '{ownerId}'.")
    {
        Domain = domain;
        OwnerId = ownerId;
        ExistingOwner = existingOwner;
    }

    public string Domain { get; }

    public string OwnerId { get; }

    public string ExistingOwner { get; }
}

/// <summary>
/// Process-local ownership arbiter for certificate domains. Host configuration declares exactly one
/// owner for each domain: ACME (<c>acme</c>), a manual certificate manager (<c>manual</c>), etc.
/// A wildcard claim (for example <c>*.example.com</c>) also conflicts with a claim for one of its
/// direct children, because both certificates could be selected for that child. This type does not
/// persist configuration and does not replace host configuration validation; it prevents two
/// concurrently wired certificate managers from silently managing the same name.
/// </summary>
public sealed class AcmeDomainOwnershipRegistry
{
    private readonly object _gate = new();
    private readonly Dictionary<string, string> _owners = new(StringComparer.Ordinal);

    public bool TryClaim(string ownerId, IEnumerable<string> domains, out string? conflictDomain, out string? existingOwner)
    {
        string owner = NormalizeOwner(ownerId);
        IReadOnlyList<string> normalized = AcmeDnsNames.NormalizeDistinct(domains);
        lock (_gate)
        {
            foreach (string domain in normalized)
            {
                foreach ((string claimed, string currentOwner) in _owners)
                {
                    if (!string.Equals(currentOwner, owner, StringComparison.Ordinal) && DomainsOverlap(domain, claimed))
                    {
                        conflictDomain = domain;
                        existingOwner = currentOwner;
                        return false;
                    }
                }
            }

            foreach (string domain in normalized)
            {
                _owners[domain] = owner;
            }

            conflictDomain = null;
            existingOwner = null;
            return true;
        }
    }

    /// <summary>Atomically claims all domains or throws without changing any ownership.</summary>
    public void Claim(string ownerId, IEnumerable<string> domains)
    {
        if (!TryClaim(ownerId, domains, out string? domain, out string? existing))
        {
            throw new AcmeDomainOwnershipConflictException(domain!, ownerId, existing!);
        }
    }

    /// <summary>Claims domains for the lifetime of the returned handle; disposing it releases only this owner's claims.</summary>
    public IDisposable Register(string ownerId, IEnumerable<string> domains)
    {
        string owner = NormalizeOwner(ownerId);
        IReadOnlyList<string> normalized = AcmeDnsNames.NormalizeDistinct(domains);
        Claim(owner, normalized);
        return new Registration(this, owner, normalized);
    }

    public void Release(string ownerId, IEnumerable<string> domains)
    {
        string owner = NormalizeOwner(ownerId);
        IReadOnlyList<string> normalized = AcmeDnsNames.NormalizeDistinct(domains);
        lock (_gate)
        {
            foreach (string domain in normalized)
            {
                if (_owners.TryGetValue(domain, out string? current) && string.Equals(current, owner, StringComparison.Ordinal))
                {
                    _owners.Remove(domain);
                }
            }
        }
    }

    public bool TryGetOwner(string domain, [NotNullWhen(true)] out string? ownerId)
    {
        string normalized = AcmeDnsNames.Normalize(domain);
        lock (_gate)
        {
            return _owners.TryGetValue(normalized, out ownerId);
        }
    }

    public bool IsOwnedBy(string ownerId, IEnumerable<string> domains)
    {
        string owner = NormalizeOwner(ownerId);
        IReadOnlyList<string> normalized = AcmeDnsNames.NormalizeDistinct(domains);
        lock (_gate)
        {
            foreach (string domain in normalized)
            {
                if (!_owners.TryGetValue(domain, out string? current) || !string.Equals(current, owner, StringComparison.Ordinal))
                {
                    return false;
                }
            }

            return true;
        }
    }

    /// <summary>Throws <see cref="InvalidOperationException"/> unless every domain is currently claimed by exactly this owner.</summary>
    public void AssertOwnedBy(string ownerId, IEnumerable<string> domains)
    {
        string owner = NormalizeOwner(ownerId);
        IReadOnlyList<string> normalized = AcmeDnsNames.NormalizeDistinct(domains);
        lock (_gate)
        {
            foreach (string domain in normalized)
            {
                if (_owners.TryGetValue(domain, out string? current) && string.Equals(current, owner, StringComparison.Ordinal))
                {
                    continue;
                }

                string reason = current is null ? "has no declared certificate owner" : $"is owned by '{current}' instead of '{owner}'";
                throw new InvalidOperationException($"Domain {domain} {reason}; refusing to let '{owner}' manage it.");
            }
        }
    }

    private static string NormalizeOwner(string ownerId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownerId);
        string owner = ownerId.Trim();
        if (owner.Length > 128 || owner.Any(char.IsControl))
        {
            throw new ArgumentException("The owner id must be at most 128 characters and contain no control characters.", nameof(ownerId));
        }

        return owner;
    }

    private static bool DomainsOverlap(string left, string right)
    {
        if (string.Equals(left, right, StringComparison.Ordinal))
        {
            return true;
        }

        string? leftBase = AcmeDnsNames.IsWildcard(left) ? left[2..] : null;
        string? rightBase = AcmeDnsNames.IsWildcard(right) ? right[2..] : null;
        if (leftBase is not null && rightBase is null)
        {
            return IsDirectChild(right, leftBase);
        }

        if (rightBase is not null && leftBase is null)
        {
            return IsDirectChild(left, rightBase);
        }

        return false;
    }

    private static bool IsDirectChild(string name, string baseDomain)
    {
        if (name.Length <= baseDomain.Length + 1 || !name.EndsWith("." + baseDomain, StringComparison.Ordinal))
        {
            return false;
        }

        return !name[..^(baseDomain.Length + 1)].Contains('.', StringComparison.Ordinal);
    }

    private sealed class Registration : IDisposable
    {
        private readonly AcmeDomainOwnershipRegistry _registry;
        private readonly string _owner;
        private readonly IReadOnlyList<string> _domains;
        private int _disposed;

        public Registration(AcmeDomainOwnershipRegistry registry, string owner, IReadOnlyList<string> domains)
        {
            _registry = registry;
            _owner = owner;
            _domains = domains;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _registry.Release(_owner, _domains);
            }
        }
    }
}