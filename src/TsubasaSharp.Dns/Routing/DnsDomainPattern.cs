using System.Text.RegularExpressions;

namespace TsubasaSharp.Dns;

/// <summary>How a domain name is matched by DNS routing and Fake-IP policy rules.</summary>
public enum DnsDomainMatchKind
{
    /// <summary>The whole canonical name, case-insensitively.</summary>
    ExactDomain,
    /// <summary>The name itself or any subdomain of the canonical suffix.</summary>
    DomainSuffix,
    /// <summary>A case-insensitive substring of the canonical domain name.</summary>
    Keyword,
    /// <summary>A whole-name regular expression with linear-time matching and a length limit.</summary>
    Regex,
}

/// <summary>
/// An immutable, validated domain matcher used by split-DNS and Fake-IP policy. Patterns are checked
/// once at construction; regular expressions use <see cref="RegexOptions.NonBacktracking"/> and are
/// implicitly anchored to the complete canonical name.
/// </summary>
public sealed class DnsDomainPattern
{
    public const int MaxRegexLength = 512;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(1);
    private readonly string _canonical = string.Empty;
    private readonly Regex? _regex;
    private readonly Func<Regex, string, bool> _regexEvaluator;

    public DnsDomainPattern(DnsDomainMatchKind kind, string pattern)
        : this(kind, pattern, regexEvaluator: null)
    {
    }

    // Internal seam for deterministic timeout tests; production uses the real Regex engine.
    internal DnsDomainPattern(DnsDomainMatchKind kind, string pattern, Func<Regex, string, bool>? regexEvaluator)
    {
        _regexEvaluator = regexEvaluator ?? (static (regex, input) => regex.IsMatch(input));
        ArgumentException.ThrowIfNullOrWhiteSpace(pattern);
        string trimmed = pattern.Trim();
        Kind = kind;
        Pattern = trimmed;
        switch (kind)
        {
            case DnsDomainMatchKind.ExactDomain:
                _canonical = ParseName(trimmed, allowLeadingDot: false).ToCanonicalString();
                break;
            case DnsDomainMatchKind.DomainSuffix:
                _canonical = ParseName(trimmed, allowLeadingDot: true).ToCanonicalString();
                break;
            case DnsDomainMatchKind.Keyword:
                if (trimmed.Length > 253 || trimmed.Any(char.IsWhiteSpace) || trimmed.Any(char.IsControl))
                {
                    throw new ArgumentException("A keyword must be 1..253 non-control, non-whitespace characters.", nameof(pattern));
                }

                _canonical = trimmed.TrimEnd('.').ToLowerInvariant();
                if (_canonical.Length == 0)
                {
                    throw new ArgumentException("A keyword cannot be empty.", nameof(pattern));
                }
                break;
            case DnsDomainMatchKind.Regex:
                if (trimmed.Length > MaxRegexLength)
                {
                    throw new ArgumentException($"A regular expression cannot exceed {MaxRegexLength} characters.", nameof(pattern));
                }

                try
                {
                    _regex = new Regex(
                        "\\A(?:" + trimmed + ")\\z",
                        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                        RegexTimeout);
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
                {
                    throw new ArgumentException($"Invalid non-backtracking regular expression: {ex.Message}", nameof(pattern), ex);
                }
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind));
        }
    }

    public DnsDomainMatchKind Kind { get; }

    public string Pattern { get; }

    /// <summary>
    /// Tests whether the name matches the pattern. A regular expression that exceeds its bounded match
    /// timeout throws <see cref="RegexMatchTimeoutException"/>; callers enforcing policy must deny the
    /// query rather than treating a timeout as a non-match.
    /// </summary>
    public bool Matches(DnsName name)
    {
        ArgumentNullException.ThrowIfNull(name);
        string canonical = name.ToCanonicalString();
        return Kind switch
        {
            DnsDomainMatchKind.ExactDomain => string.Equals(canonical, _canonical, StringComparison.OrdinalIgnoreCase),
            DnsDomainMatchKind.DomainSuffix => string.Equals(canonical, _canonical, StringComparison.OrdinalIgnoreCase)
                || canonical.EndsWith("." + _canonical, StringComparison.OrdinalIgnoreCase)
                || _canonical == ".",
            DnsDomainMatchKind.Keyword => canonical.Contains(_canonical, StringComparison.OrdinalIgnoreCase),
            DnsDomainMatchKind.Regex => MatchesRegex(canonical),
            _ => false,
        };
    }

    public override string ToString() => $"{Kind}:{Pattern}";

    private bool MatchesRegex(string canonical) => _regexEvaluator(_regex!, canonical);

    private static DnsName ParseName(string pattern, bool allowLeadingDot)
    {
        string text = pattern;
        if (allowLeadingDot && text.StartsWith('.'))
        {
            text = text[1..];
        }

        if (text.Length == 0)
        {
            throw new ArgumentException("A domain pattern cannot be empty.", nameof(pattern));
        }

        try
        {
            DnsName parsed = DnsName.Parse(text);
            if (parsed.IsRoot)
            {
                throw new ArgumentException("The DNS root is not a valid routing or Fake-IP pattern.", nameof(pattern));
            }

            return parsed;
        }
        catch (FormatException ex)
        {
            throw new ArgumentException($"Invalid DNS name '{pattern}'.", nameof(pattern), ex);
        }
    }
}
