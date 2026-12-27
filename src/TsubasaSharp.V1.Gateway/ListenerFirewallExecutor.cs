using System.Globalization;
using System.Text;
using TsubasaSharp.Firewall;

namespace TsubasaSharp.V1.Gateway;

public readonly record struct GatewayNftCommandResult(
    int ExitCode,
    string Stdout,
    string Stderr,
    bool NotFound,
    bool TimedOut)
{
    public bool Succeeded => !NotFound && !TimedOut && ExitCode == 0;

    /// <summary>A short diagnostic. Never include the script that was sent to nft.</summary>
    public string Describe()
    {
        if (NotFound) return "the nft command was not found on PATH";
        if (TimedOut) return "the nft command timed out";
        string text = string.IsNullOrWhiteSpace(Stderr) ? Stdout : Stderr;
        foreach (string line in text.Split('\n'))
        {
            string trimmed = line.Trim();
            if (trimmed.Length == 0) continue;
            return trimmed.Length > 240 ? trimmed[..240] : trimmed;
        }
        return "nft exited with code " + ExitCode.ToString(CultureInfo.InvariantCulture);
    }
}

/// <summary>
/// Injection seam for nft. Arguments exclude the executable name, matching the retained Firewall runner.
/// Scripts go through stdin as a single argument; this seam never passes through a shell.
/// </summary>
public interface IGatewayNftCommandRunner
{
    GatewayNftCommandResult Run(
        IReadOnlyList<string> arguments,
        string? stdin = null,
        CancellationToken cancellationToken = default);
}

public enum ListenerFirewallOperationStatus
{
    Applied,
    Removed,
    AlreadyAbsent,
    ForeignTable,
    UnsupportedPlatform,
    NftUnavailable,
    PermissionDenied,
    Ipv6Unavailable,
    CommandFailed,
}

public sealed record ListenerFirewallOperationResult(
    ListenerFirewallOperationStatus Status,
    string? Diagnostic,
    bool TableChanged)
{
    public bool Succeeded => Status is
        ListenerFirewallOperationStatus.Applied or
        ListenerFirewallOperationStatus.Removed or
        ListenerFirewallOperationStatus.AlreadyAbsent;
}

/// <summary>
/// Applies or revokes a listener firewall plan through the retained Firewall nft runner seam. Ownership is
/// proven by listing the exact table and finding this owner's marker before any mutation. A same-named
/// foreign table is reported and left untouched. No other table is ever flushed, updated, or deleted.
/// </summary>
public sealed class ListenerFirewallExecutor
{
    private readonly IGatewayNftCommandRunner _runner;
    private readonly bool _platformSupported;

    public ListenerFirewallExecutor(IGatewayNftCommandRunner runner, bool? platformSupported = null)
    {
        ArgumentNullException.ThrowIfNull(runner);
        _runner = runner;
        _platformSupported = platformSupported ?? OperatingSystem.IsLinux();
    }

    public static IGatewayNftCommandRunner CreateProcessRunner() => new FirewallProcessRunner();

    public ListenerFirewallOperationResult Apply(ListenerFirewallPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        cancellationToken.ThrowIfCancellationRequested();
        if (!_platformSupported)
        {
            return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.UnsupportedPlatform,
                "listener firewall ownership requires Linux nftables.", false);
        }
        if (!TryCheckNft(out ListenerFirewallOperationResult? unavailable)) return unavailable!;

        GatewayNftCommandResult probe = Run(["list", "table", "inet", plan.TableName], null, cancellationToken);
        if (probe.Succeeded)
        {
            if (!IsOwned(probe.Stdout, plan.OwnershipMarker))
            {
                return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.ForeignTable,
                    "a table with this owner's name exists without its ownership marker; it was not modified.", false);
            }

            GatewayNftCommandResult replace = Run(["-f", "-"], plan.BuildReplaceScript(), cancellationToken);
            if (replace.Succeeded) return Applied();
            return Failure(replace, plan);
        }

        if (IsMissing(probe)) 
        {
            GatewayNftCommandResult create = Run(["-f", "-"], plan.BuildCreateScript(), cancellationToken);
            if (create.Succeeded) return Applied();
            if (IsAlreadyExists(create))
            {
                GatewayNftCommandResult afterRace = Run(["list", "table", "inet", plan.TableName], null, cancellationToken);
                if (afterRace.Succeeded)
                {
                    if (!IsOwned(afterRace.Stdout, plan.OwnershipMarker))
                    {
                        return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.ForeignTable,
                            "a same-named table appeared without this owner's marker; it was not modified.", false);
                    }
                    GatewayNftCommandResult replace = Run(["-f", "-"], plan.BuildReplaceScript(), cancellationToken);
                    if (replace.Succeeded) return Applied();
                    return Failure(replace, plan);
                }
            }
            return Failure(create, plan);
        }

        return Failure(probe, plan);
    }

    public ListenerFirewallOperationResult Revoke(ListenerFirewallPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        return RevokeByOwner(plan.OwnerId, cancellationToken);
    }

    /// <summary>
    /// Revokes by owner even if the manifest or plan could not be loaded, so rollback can remove rules that
    /// this owner previously added. It still requires the exact ownership marker before deleting.
    /// </summary>
    public ListenerFirewallOperationResult RevokeByOwner(string ownerId, CancellationToken cancellationToken = default)
    {
        string tableName = ListenerFirewallNaming.TableName(ownerId);
        string marker = ListenerFirewallNaming.Marker(ownerId);
        cancellationToken.ThrowIfCancellationRequested();
        if (!_platformSupported)
        {
            return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.UnsupportedPlatform,
                "listener firewall ownership requires Linux nftables.", false);
        }
        if (!TryCheckNft(out ListenerFirewallOperationResult? unavailable)) return unavailable!;

        GatewayNftCommandResult probe = Run(["list", "table", "inet", tableName], null, cancellationToken);
        if (probe.Succeeded)
        {
            if (!IsOwned(probe.Stdout, marker))
            {
                return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.ForeignTable,
                    "a table with this owner's name exists without its ownership marker; it was not modified.", false);
            }
            GatewayNftCommandResult delete = Run(["delete", "table", "inet", tableName], null, cancellationToken);
            if (delete.Succeeded)
            {
                return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.Removed, null, true);
            }
            if (IsMissing(delete))
            {
                return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.AlreadyAbsent, null, false);
            }
            return Failure(delete, tableName, false);
        }
        if (IsMissing(probe))
        {
            return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.AlreadyAbsent, null, false);
        }
        return Failure(probe, tableName, false);
    }

    private ListenerFirewallOperationResult Applied() =>
        new(ListenerFirewallOperationStatus.Applied, null, true);

    private bool TryCheckNft(out ListenerFirewallOperationResult? result)
    {
        GatewayNftCommandResult version = Run(["--version"], null, CancellationToken.None);
        if (version.Succeeded)
        {
            result = null;
            return true;
        }
        result = new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.NftUnavailable,
            version.Describe(), false);
        return false;
    }

    private GatewayNftCommandResult Run(IReadOnlyList<string> arguments, string? stdin, CancellationToken cancellationToken) =>
        _runner.Run(arguments, stdin, cancellationToken);

    private ListenerFirewallOperationResult Failure(GatewayNftCommandResult result, ListenerFirewallPlan plan) =>
        Failure(result, plan.TableName, plan.HasIpv6Rules);

    private ListenerFirewallOperationResult Failure(GatewayNftCommandResult result, string tableName, bool hasIpv6Rules)
    {
        if (result.NotFound || result.TimedOut)
        {
            return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.NftUnavailable,
                result.Describe(), false);
        }
        if (IsPermissionDenied(result.Stderr))
        {
            return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.PermissionDenied,
                "nft reported that the process lacks permission for firewall changes.", false);
        }
        if (hasIpv6Rules && IsIpv6Unavailable(result.Stderr))
        {
            return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.Ipv6Unavailable,
                "nft reported that the IPv6 address family is not supported.", false);
        }
        return new ListenerFirewallOperationResult(ListenerFirewallOperationStatus.CommandFailed,
            result.Describe(), false);
    }

    private static bool IsOwned(string listOutput, string marker) =>
        listOutput.Contains("comment \"" + marker + "\"", StringComparison.Ordinal);

    private static bool IsMissing(GatewayNftCommandResult result) =>
        !result.NotFound && !result.TimedOut && NftFloodTableScript.IsMissingObjectError(result.Stderr);

    private static bool IsAlreadyExists(GatewayNftCommandResult result) =>
        !result.NotFound && !result.TimedOut &&
        (result.Stderr.Contains("File exists", StringComparison.OrdinalIgnoreCase) ||
         result.Stderr.Contains("already exists", StringComparison.OrdinalIgnoreCase));

    private static bool IsPermissionDenied(string stderr) =>
        stderr.Contains("Permission denied", StringComparison.OrdinalIgnoreCase) ||
        stderr.Contains("Operation not permitted", StringComparison.OrdinalIgnoreCase) ||
        stderr.Contains("must be root", StringComparison.OrdinalIgnoreCase);

    private static bool IsIpv6Unavailable(string stderr) =>
        stderr.Contains("Address family not supported", StringComparison.OrdinalIgnoreCase) ||
        stderr.Contains("address family not supported by protocol", StringComparison.OrdinalIgnoreCase);

    private sealed class FirewallProcessRunner : IGatewayNftCommandRunner
    {
        private readonly ProcessNftCommandRunner _inner = new();

        public GatewayNftCommandResult Run(IReadOnlyList<string> arguments, string? stdin = null, CancellationToken cancellationToken = default)
        {
            NftCommandResult result = _inner.Run(arguments, stdin, cancellationToken);
            return new GatewayNftCommandResult(result.ExitCode, result.Stdout, result.Stderr, result.NotFound, result.TimedOut);
        }
    }
}
