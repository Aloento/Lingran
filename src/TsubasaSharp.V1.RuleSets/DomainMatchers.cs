using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace TsubasaSharp.V1.RuleSets;

internal static class DomainText
{
    private static readonly IdnMapping Idn = new();

    /// <summary>
    /// Canonical host for all domain predicates: lowercase ASCII (IDN labels converted with
    /// IDNA/Punycode), one optional trailing root dot removed, no empty labels, at most 253 bytes.
    /// '*' is accepted as a literal label character, never as a wildcard: public documentation
    /// defines full/suffix matching only and a proposed wildcard field was never merged. Normal
    /// DNS names cannot contain '*', so literal patterns are unreachable from real host facts.
    /// Returns false for syntactically unusable input (matching treats it as an absent fact).
    /// </summary>
    public static bool TryNormalize(string? raw, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrEmpty(raw) || raw.Length > 1024)
        {
            return false;
        }

        string value = raw;
        if (value[^1] == '.')
        {
            value = value[..^1];
        }

        if (value.Length == 0 || value[^1] == '.')
        {
            return false;
        }

        string ascii;
        bool hasNonAscii = false;
        foreach (char c in value)
        {
            if (c > 0x7F)
            {
                hasNonAscii = true;
                break;
            }
        }

        if (hasNonAscii)
        {
            try
            {
                ascii = Idn.GetAscii(value);
            }
            catch (ArgumentException)
            {
                return false;
            }
        }
        else
        {
            ascii = value;
        }

        string lower = ascii.ToLowerInvariant();
        if (lower.Length == 0 || lower.Length > 253)
        {
            return false;
        }

        int labelLength = 0;
        foreach (char c in lower)
        {
            if (c == '.')
            {
                if (labelLength == 0)
                {
                    return false;
                }

                labelLength = 0;
                continue;
            }

            bool valid = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '*';
            if (!valid || ++labelLength > 63)
            {
                return false;
            }
        }

        if (labelLength == 0)
        {
            return false;
        }

        normalized = lower;
        return true;
    }

    public static string Reverse(string value)
    {
        char[] chars = value.ToCharArray();
        Array.Reverse(chars);
        return new string(chars);
    }
}

/// <summary>Compiled standard domain predicates (matcher keys, keywords and regexes).</summary>
internal sealed class DomainConditionSet
{
    private readonly HashSet<string> _exact;
    private readonly HashSet<string> _suffixAny;
    private readonly HashSet<string> _suffixStrict;
    private readonly string[] _keywords;
    private readonly Regex[] _regexes;

    public DomainConditionSet(HashSet<string> exact, HashSet<string> suffixAny, HashSet<string> suffixStrict, string[] keywords, Regex[] regexes)
    {
        _exact = exact;
        _suffixAny = suffixAny;
        _suffixStrict = suffixStrict;
        _keywords = keywords;
        _regexes = regexes;
    }

    public int KeyCount => _exact.Count + _suffixAny.Count + _suffixStrict.Count;

    /// <summary>Adds one decoded reversed trie key. Returns false for malformed/unsupported patterns.</summary>
    public static bool TryAddDecodedKey(ReadOnlySpan<byte> reversedKey, HashSet<string> exact, HashSet<string> suffixAny, HashSet<string> suffixStrict)
    {
        bool suffix = false;
        bool strict = false;
        if (reversedKey.Length > 1 && reversedKey[^1] == (byte)'\n')
        {
            suffix = true;
            reversedKey = reversedKey[..^1];
        }
        else if (reversedKey.Length > 1 && reversedKey[^1] == (byte)'\r')
        {
            suffix = true;
            strict = true;
            reversedKey = reversedKey[..^1];
        }

        if (reversedKey.Length == 0)
        {
            return false;
        }

        Span<byte> forward = stackalloc byte[reversedKey.Length];
        for (int i = 0; i < reversedKey.Length; i++)
        {
            byte b = reversedKey[reversedKey.Length - 1 - i];
            if (b <= 0x20 || b >= 0x7F)
            {
                return false;
            }

            forward[i] = b;
        }

        string text = Encoding.ASCII.GetString(forward);
        if (strict)
        {
            if (!text.StartsWith('.'))
            {
                return false;
            }

            text = text[1..];
        }
        else if (suffix && text.StartsWith('.'))
        {
            return false;
        }

        if (!DomainText.TryNormalize(text, out string normalized))
        {
            return false;
        }

        if (!suffix)
        {
            exact.Add(normalized);
        }
        else if (strict)
        {
            suffixStrict.Add(normalized);
        }
        else
        {
            suffixAny.Add(normalized);
        }

        return true;
    }

    /// <summary>Domain is already canonical. Matches exact, suffix at label boundaries, keyword, regex.</summary>
    public bool Matches(string domain, ref bool regexTimedOut)
    {
        if (_exact.Contains(domain))
        {
            return true;
        }

        if (_suffixAny.Contains(domain))
        {
            return true;
        }

        HashSet<string>.AlternateLookup<ReadOnlySpan<char>> suffixAny = _suffixAny.GetAlternateLookup<ReadOnlySpan<char>>();
        HashSet<string>.AlternateLookup<ReadOnlySpan<char>> suffixStrict = _suffixStrict.GetAlternateLookup<ReadOnlySpan<char>>();
        for (int i = domain.IndexOf('.'); i >= 0; i = domain.IndexOf('.', i + 1))
        {
            ReadOnlySpan<char> tail = domain.AsSpan(i + 1);
            if (suffixAny.Contains(tail) || suffixStrict.Contains(tail))
            {
                return true;
            }
        }

        foreach (string keyword in _keywords)
        {
            if (domain.Contains(keyword, StringComparison.Ordinal))
            {
                return true;
            }
        }

        foreach (Regex regex in _regexes)
        {
            try
            {
                if (regex.IsMatch(domain)) return true;
            }
            catch (RegexMatchTimeoutException)
            {
                regexTimedOut = true;
            }
        }

        return false;
    }
}

/// <summary>
/// PROVISIONAL interpretation of encoded AdGuard-domain trie keys for explicit experiments only.
/// There is no public specification for these stored markers, so this is neither an upstream
/// compatibility claim nor a verified AdGuard rule semantics. Enabled only by
/// RuleSetLimits.AllowProvisionalAdGuard. Keys are reversed hostname globs with this library
/// approximation: optional leading 0x08 means floating, optional trailing 0x0A requires a
/// label boundary on the right, trailing 0x0D is free, interior ASCII '*' is a glob, and
/// no marker is an exact reversed hostname. Immutable after compilation; thread-safe readers.
/// </summary>
internal sealed class AdGuardMatcher
{
    private readonly HashSet<string> _exact = new(StringComparer.Ordinal);
    private readonly HashSet<string> _anchoredBoundary = new(StringComparer.Ordinal);
    private readonly HashSet<string> _anchoredFree = new(StringComparer.Ordinal);
    private readonly HashSet<string> _floatingExact = new(StringComparer.Ordinal);
    private readonly HashSet<string> _floatingBoundary = new(StringComparer.Ordinal);
    private readonly HashSet<string> _floatingFree = new(StringComparer.Ordinal);
    private readonly List<WildcardPattern> _wildcards = new();
    public int KeyCount { get; private set; }

    private readonly record struct WildcardPattern(string Glob, bool Floating, char Terminal);

    /// <summary>Adds one stored (still reversed) key. Returns false if the key encoding is not recognized.</summary>
    public bool TryAddKey(ReadOnlySpan<byte> key, DecodeBudget budget)
    {
        if (key.Length == 0)
        {
            return false;
        }

        int start = 0;
        bool floating = false;
        if (key[0] == 0x08)
        {
            floating = true;
            start = 1;
        }

        int end = key.Length;
        char terminal = '\0';
        if (end > start && (key[end - 1] == 0x0A || key[end - 1] == 0x0D))
        {
            terminal = (char)key[end - 1];
            end--;
        }

        if (end == start)
        {
            return false;
        }

        char[] chars = new char[end - start];
        bool hasWildcard = false;
        int length = 0;
        for (int i = start; i < end; i++)
        {
            byte b = key[i];
            char c;
            if (b >= (byte)'A' && b <= (byte)'Z')
            {
                c = (char)(b + 0x20);
            }
            else if ((b >= (byte)'a' && b <= (byte)'z') || (b >= (byte)'0' && b <= (byte)'9') || b == '*' || b == '.' || b == '-' || b == '_')
            {
                c = (char)b;
            }
            else
            {
                return false;
            }

            if (c == '*')
            {
                hasWildcard = true;
                if (length > 0 && chars[length - 1] == '*') continue;
            }

            chars[length++] = c;
        }

        string glob = new(chars, 0, length);
        KeyCount++;
        if (hasWildcard)
        {
            budget.ReserveAdGuardWildcard(length);
            _wildcards.Add(new WildcardPattern(glob, floating, terminal));
            return true;
        }

        if (!floating)
        {
            if (terminal == '\0')
            {
                _exact.Add(glob);
            }
            else if (terminal == '\n')
            {
                _anchoredBoundary.Add(glob);
            }
            else
            {
                _anchoredFree.Add(glob);
            }
        }
        else
        {
            if (terminal == '\0')
            {
                _floatingExact.Add(glob);
            }
            else if (terminal == '\n')
            {
                _floatingBoundary.Add(glob);
            }
            else
            {
                _floatingFree.Add(glob);
            }
        }

        return true;
    }

    public bool Matches(string canonicalDomain)
    {
        string q = string.Create(canonicalDomain.Length, canonicalDomain, static (span, source) =>
        {
            for (int i = 0; i < span.Length; i++) span[i] = source[source.Length - 1 - i];
        });
        int n = q.Length;

        // Span lookups avoid allocating a substring per candidate. DomainText limits a
        // canonical domain to 253 characters, so every loop here has a fixed small upper bound.
        if (_exact.Count > 0 && _exact.GetAlternateLookup<ReadOnlySpan<char>>().Contains(q)) return true;

        if (_anchoredBoundary.Count > 0)
        {
            HashSet<string>.AlternateLookup<ReadOnlySpan<char>> lookup = _anchoredBoundary.GetAlternateLookup<ReadOnlySpan<char>>();
            for (int end = 1; end <= n; end++)
            {
                if (end != n && q[end] != '.') continue;
                if (lookup.Contains(q.AsSpan(0, end))) return true;
            }
        }

        if (_anchoredFree.Count > 0)
        {
            // PROVISIONAL approximation: trailing 0x0D without 0x08 is an original-name
            // prefix rule, tested as a suffix of the reversed domain.
            HashSet<string>.AlternateLookup<ReadOnlySpan<char>> lookup = _anchoredFree.GetAlternateLookup<ReadOnlySpan<char>>();
            for (int start = 0; start < n; start++)
            {
                if (lookup.Contains(q.AsSpan(start))) return true;
            }
        }

        if (_floatingExact.Count > 0)
        {
            HashSet<string>.AlternateLookup<ReadOnlySpan<char>> lookup = _floatingExact.GetAlternateLookup<ReadOnlySpan<char>>();
            for (int start = 0; start < n; start++)
            {
                if (lookup.Contains(q.AsSpan(start))) return true;
            }
        }

        if (_floatingBoundary.Count > 0)
        {
            HashSet<string>.AlternateLookup<ReadOnlySpan<char>> lookup = _floatingBoundary.GetAlternateLookup<ReadOnlySpan<char>>();
            for (int start = 0; start < n; start++)
            {
                for (int end = start + 1; end <= n; end++)
                {
                    if (end != n && q[end] != '.') continue;
                    if (lookup.Contains(q.AsSpan(start, end - start))) return true;
                }
            }
        }

        if (_floatingFree.Count > 0)
        {
            HashSet<string>.AlternateLookup<ReadOnlySpan<char>> lookup = _floatingFree.GetAlternateLookup<ReadOnlySpan<char>>();
            for (int start = 0; start < n; start++)
            {
                for (int end = start + 1; end <= n; end++)
                {
                    if (lookup.Contains(q.AsSpan(start, end - start))) return true;
                }
            }
        }

        foreach (WildcardPattern pattern in _wildcards)
        {
            if (MatchWildcard(pattern, q)) return true;
        }

        return false;
    }

    private static bool MatchWildcard(WildcardPattern pattern, string q)
    {
        int n = q.Length;
        // One NFA simulation handles all starts: floating patterns seed every position,
        // anchored patterns seed only position zero. This is O(pattern * domain) time and
        // stack-only (at most 127 booleans per row because canonical domains are <= 253).
        Span<bool> current = stackalloc bool[n + 1];
        Span<bool> next = stackalloc bool[n + 1];
        if (pattern.Floating)
        {
            current.Fill(true);
        }
        else
        {
            current[0] = true;
        }

        foreach (char token in pattern.Glob)
        {
            next.Clear();
            if (token == '*')
            {
                next[0] = current[0];
                for (int i = 1; i <= n; i++) next[i] = current[i] || next[i - 1];
            }
            else
            {
                for (int i = 1; i <= n; i++)
                {
                    if (current[i - 1] && q[i - 1] == token) next[i] = true;
                }
            }

            Span<bool> swap = current;
            current = next;
            next = swap;
        }

        for (int end = 1; end <= n; end++)
        {
            if (!current[end]) continue;
            if (pattern.Terminal == '\r' || end == n || (pattern.Terminal == '\n' && q[end] == '.')) return true;
        }

        return false;
    }
}

internal static class RegexFactory
{
    public static Regex Compile(string pattern, RuleSetLimits limits, DecodeBudget budget)
    {
        if (pattern.Length > limits.MaxRegexLength)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.LimitExceeded, "Regex pattern exceeds MaxRegexLength.");
        }

        budget.Regex();
        budget.ReserveMemory(512UL + (ulong)pattern.Length * 32UL, "compiled regex estimate");
        try
        {
            return new Regex(pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, limits.RegexMatchTimeout);
        }
        catch (NotSupportedException ex)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.UnsupportedRegex, "Regex uses a construct that cannot be evaluated in guaranteed linear time: " + ex.Message, ex);
        }
        catch (ArgumentException ex)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidRegex, "Invalid regular expression: " + ex.Message, ex);
        }
    }
}

/// <summary>Immutable sorted set of inclusive port ranges.</summary>
internal sealed class PortSet
{
    public static readonly PortSet Empty = new([]);
    private readonly PortRange[] _ranges;

    private PortSet(PortRange[] ranges) => _ranges = ranges;

    public bool IsEmpty => _ranges.Length == 0;

    internal PortRange[] Ranges => _ranges;

    public static PortSet FromRanges(List<PortRange> list)
    {
        if (list.Count == 0)
        {
            return Empty;
        }

        list.Sort(static (a, b) => a.Start != b.Start ? a.Start.CompareTo(b.Start) : a.End.CompareTo(b.End));
        List<PortRange> merged = new(list.Count);
        PortRange current = list[0];
        for (int i = 1; i < list.Count; i++)
        {
            PortRange next = list[i];
            if (next.Start <= current.End + 1)
            {
                if (next.End > current.End)
                {
                    current = new PortRange(current.Start, next.End);
                }
            }
            else
            {
                merged.Add(current);
                current = next;
            }
        }

        merged.Add(current);
        return new PortSet(merged.ToArray());
    }

    public bool Contains(int port)
    {
        int lo = 0;
        int hi = _ranges.Length - 1;
        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            PortRange range = _ranges[mid];
            if (port < range.Start)
            {
                hi = mid - 1;
            }
            else if (port > range.End)
            {
                lo = mid + 1;
            }
            else
            {
                return true;
            }
        }

        return false;
    }

    public static PortRange ParseRange(string text)
    {
        int colon = text.IndexOf(':');
        if (colon < 0 || text.IndexOf(':', colon + 1) >= 0)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidPortRange, "Port range must contain exactly one ':'.");
        }

        string left = text[..colon];
        string right = text[(colon + 1)..];
        if (left.Length == 0 && right.Length == 0)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidPortRange, "Port range must specify at least one bound.");
        }

        int start = left.Length == 0 ? 0 : ParsePort(left);
        int end = right.Length == 0 ? 65535 : ParsePort(right);
        if (start > end)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidPortRange, "Port range start exceeds end.");
        }

        return new PortRange((ushort)start, (ushort)end);
    }

    private static int ParsePort(string text)
    {
        if (text.Length == 0 || text.Length > 5)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidPortRange, "Invalid port number.");
        }

        int value = 0;
        foreach (char c in text)
        {
            if (c < '0' || c > '9')
            {
                throw new RuleSetFormatException(RuleSetErrorCode.InvalidPortRange, "Invalid port number.");
            }

            value = value * 10 + (c - '0');
        }

        if (value > 65535)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidPortRange, "Port number exceeds 65535.");
        }

        return value;
    }
}

internal readonly record struct PortRange(ushort Start, ushort End);
