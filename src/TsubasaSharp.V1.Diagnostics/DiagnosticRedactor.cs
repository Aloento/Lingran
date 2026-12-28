using System.Text.RegularExpressions;

namespace TsubasaSharp.V1.Diagnostics;

/// <summary>
/// Pattern-based redaction for diagnostic exports. It intentionally over-redacts text that merely looks
/// like an address, credential, host name or user path; structured message keys are translated separately.
/// </summary>
public static class DiagnosticRedactor
{
    public const string DefaultPlaceholder = "[redacted]";

    private static readonly Regex PemBlock = new(
        @"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    private static readonly Regex Url = new(
        @"\b[a-z][a-z0-9+.-]*://[^\s<>""']+",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    private static readonly Regex Email = new(
        @"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    private static readonly Regex AuthorizationHeader = new(
        @"(?im)(\bAuthorization\s*:\s*)[^\r\n]+",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex Bearer = new(
        @"\bBearer\s+[A-Za-z0-9._~+/-]+=*",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    private static readonly Regex SecretAssignment = new(
        @"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|credential)\b[""']?\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\s,;&]+)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex Ipv4 = new(
        @"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex Ipv6 = new(
        @"(?<![0-9A-Fa-f:])(?:" +
        @"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|" +
        @"(?:[0-9A-Fa-f]{1,4}:){1,7}:|" +
        @"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|" +
        @"(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|" +
        @"(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|" +
        @"(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|" +
        @"(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|" +
        @"[0-9A-Fa-f]{1,4}:(?:(?::[0-9A-Fa-f]{1,4}){1,6})|" +
        @":(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)" +
        @")(?:%[A-Za-z0-9_.-]+)?(?![0-9A-Fa-f:])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex MacAddress = new(
        @"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex WindowsUserPath = new(
        @"(?i)\b[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s""'<>|:*?]+(?:[\\/]+[^\s""'<>|:*?]*)?",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex UnixUserPath = new(
        @"(?<![\w.-])/(?:home|Users|root)/[^/\s""'<>]+(?:/[^\s""'<>]*)?",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex Fqdn = new(
        @"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex LongToken = new(
        @"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/_=-])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Redacts a free-form value. Null and empty strings are returned unchanged.</summary>
    public static string? Scrub(string? text, string placeholder = DefaultPlaceholder)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        var safePlaceholder = string.IsNullOrEmpty(placeholder) ? DefaultPlaceholder : placeholder;
        var value = PemBlock.Replace(text, _ => safePlaceholder);
        value = Url.Replace(value, _ => safePlaceholder);
        value = Email.Replace(value, _ => safePlaceholder);
        value = AuthorizationHeader.Replace(value, match => match.Groups[1].Value + safePlaceholder);
        value = Bearer.Replace(value, _ => safePlaceholder);
        value = SecretAssignment.Replace(value, match => match.Groups[1].Value + safePlaceholder);
        value = Ipv4.Replace(value, _ => safePlaceholder);
        value = Ipv6.Replace(value, _ => safePlaceholder);
        value = MacAddress.Replace(value, _ => safePlaceholder);
        value = WindowsUserPath.Replace(value, _ => safePlaceholder);
        value = UnixUserPath.Replace(value, _ => safePlaceholder);
        value = Fqdn.Replace(value, _ => safePlaceholder);
        value = LongToken.Replace(value, _ => safePlaceholder);
        return value;
    }
}
