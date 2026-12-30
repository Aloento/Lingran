using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.L3.Hosts;

/// <summary>Removes PF state entries referencing lease addresses (or a complete lease pool) and proves absence by readback.</summary>
internal interface IL3MacOsStateCleaner
{
    ValueTask<bool> ClearPoolAsync(L3IpPrefix prefix, CancellationToken cancellationToken = default);
    ValueTask<bool> ClearAddressAsync(IPAddress address, CancellationToken cancellationToken = default);
}

/// <summary>
/// macOS PF state cleaner. It reads the kernel state table through pfctl -ss, kills only states by exact lease/pool
/// address with pfctl -k, then re-reads pfctl -ss and requires zero residual entries. No procfs or shell parsing of
/// kernel memory is involved; any command, parse, cancellation or residual failure returns false (quarantine).
/// </summary>
internal sealed class L3MacOsPfStateCleaner : IL3MacOsStateCleaner
{
    private const int MaxKillAttempts = 4;
    private readonly IL3CommandRunner _runner;
    private readonly string _pfctlPath;

    public L3MacOsPfStateCleaner(IL3CommandRunner runner, string pfctlPath)
    {
        ArgumentNullException.ThrowIfNull(runner);
        ArgumentException.ThrowIfNullOrWhiteSpace(pfctlPath);
        _runner = runner;
        _pfctlPath = pfctlPath;
    }

    public ValueTask<bool> ClearPoolAsync(L3IpPrefix prefix, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        return ClearMatchingAsync(address => address.AddressFamily == prefix.Network.AddressFamily && prefix.Contains(address), cancellationToken);
    }

    public ValueTask<bool> ClearAddressAsync(IPAddress address, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) return ValueTask.FromResult(false);
        return ClearMatchingAsync(address.Equals, cancellationToken);
    }

    private async ValueTask<bool> ClearMatchingAsync(Func<IPAddress, bool> matches, CancellationToken cancellationToken)
    {
        try
        {
            for (int attempt = 0; attempt < MaxKillAttempts; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                List<IPAddress> residual = await ReadResidualAsync(matches, cancellationToken).ConfigureAwait(false) ?? throw new IOException("Could not read PF states.");
                if (residual.Count == 0) return true;
                foreach (IPAddress address in residual)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    L3CommandResult killed = await _runner.RunAsync(_pfctlPath, ["-k", address.ToString()], cancellationToken).ConfigureAwait(false);
                    if (!killed.Succeeded) return false;
                }
                if (attempt + 1 < MaxKillAttempts)
                    await Task.Delay(50, cancellationToken).ConfigureAwait(false);
            }
            List<IPAddress> final = await ReadResidualAsync(matches, CancellationToken.None).ConfigureAwait(false) ?? throw new IOException("Could not read PF states.");
            return final.Count == 0;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private async ValueTask<List<IPAddress>?> ReadResidualAsync(Func<IPAddress, bool> matches, CancellationToken cancellationToken)
    {
        L3CommandResult states = await _runner.RunAsync(_pfctlPath, ["-ss"], cancellationToken).ConfigureAwait(false);
        if (!states.Succeeded) return null;
        var result = new List<IPAddress>();
        foreach (IPAddress address in ExtractAddresses(states.StandardOutput))
        {
            if (matches(address) && !result.Contains(address)) result.Add(address);
        }
        return result;
    }

    /// <summary>
    /// Extracts IP addresses from pfctl -ss state output. Handles IPv4 addr:port, bracketed IPv6
    /// [addr]:port / [addr] and legacy IPv6 addr.port forms without treating port numbers or state labels as hosts.
    /// </summary>
    internal static List<IPAddress> ExtractAddresses(string output)
    {
        var addresses = new List<IPAddress>();
        if (string.IsNullOrEmpty(output)) return addresses;
        var seen = new HashSet<IPAddress>();
        var normalized = new StringBuilder(output.Length);
        foreach (char c in output)
        {
            normalized.Append(c is '[' or ']' or '(' or ')' or ',' or ';' or '{' or '}' ? ' ' : c);
        }
        foreach (string raw in normalized.ToString().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            string token = raw.Trim('"', '\'');
            if (token.Length == 0 || token.StartsWith('#') || token == "->" || token == "<-") continue;
            if (token.EndsWith(':')) token = token.TrimEnd(':');
            IPAddress? parsed = TryParseAddressToken(token);
            if (parsed is not null && seen.Add(parsed)) addresses.Add(parsed);
        }
        return addresses;
    }

    private static IPAddress? TryParseAddressToken(string token)
    {
        if (IPAddress.TryParse(token, out IPAddress? direct)) return direct;
        string candidate = token;
        // IPv6 state output may contain a scope suffix or, in legacy format, a .port suffix.
        int percent = candidate.IndexOf('%');
        if (percent > 0) candidate = candidate[..percent];
        for (int i = 0; i < 3; i++)
        {
            if (IPAddress.TryParse(candidate, out IPAddress? parsed)) return parsed;
            int colon = candidate.LastIndexOf(':');
            if (colon > 0 && colon + 1 < candidate.Length && candidate.AsSpan(colon + 1).IndexOfAnyExceptInRange('0', '9') < 0)
            {
                candidate = candidate[..colon];
                continue;
            }
            int dot = candidate.LastIndexOf('.');
            if (dot > 0 && dot + 1 < candidate.Length && candidate.AsSpan(dot + 1).IndexOfAnyExceptInRange('0', '9') < 0)
            {
                candidate = candidate[..dot];
                continue;
            }
            break;
        }
        return IPAddress.TryParse(candidate, out IPAddress? fallback) ? fallback : null;
    }
}
