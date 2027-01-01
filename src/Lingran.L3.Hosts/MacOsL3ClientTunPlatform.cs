using System.Net;
using System.Net.Sockets;
using Lingran.Client.Net;
using Lingran.L3.Quic;
using Lingran.SplitTun.Platform;
using Lingran.Tun.Host;

namespace Lingran.L3.Hosts;

/// <summary>
/// macOS client TUN platform transaction over the existing utun device and platform coordinator. Apply recovers
/// incomplete macOS transactions, prepares/readbacks a fail-closed plan, journals originals durably, then applies
/// MTU, addresses, bypass routes and capture routes in that order. Partial apply compensates in reverse order.
/// Rollback removes only owned addresses/routes and restores the observed MTU; any compensation failure retains the
/// durable journal for explicit retry/recovery. DNS and OS proxy settings are never touched.
/// </summary>
public sealed class MacOsL3ClientTunPlatform : IL3ClientTunPlatform
{
    private readonly L3ClientPlatformRequest _request;
    private readonly MacOsTunPlatformBackend _backend;
    private FilePlatformJournalStore? _store;
    private PlatformTunTransactionManager? _manager;
    private PlatformTransactionJournal? _journal;
    private bool _disposed;

    public MacOsL3ClientTunPlatform(L3ClientPlatformRequest request)
        : this(request, new MacOsTunPlatformBackend())
    {
    }

    private MacOsL3ClientTunPlatform(L3ClientPlatformRequest request, MacOsTunPlatformBackend backend)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(backend);
        if (string.IsNullOrWhiteSpace(request.InterfaceName))
            throw new ArgumentException("A non-empty utun interface name is required.", nameof(request));
        if (string.IsNullOrWhiteSpace(request.StateDirectory) || !Path.IsPathFullyQualified(request.StateDirectory))
            throw new ArgumentException("StateDirectory must be an absolute path.", nameof(request));
        _request = request;
        _backend = backend;
    }

    /// <summary>Creates the macOS platform over an injected command runner for unit tests on any host OS.</summary>
    internal static MacOsL3ClientTunPlatform CreateForTesting(
        L3ClientPlatformRequest request,
        IL3CommandRunner runner,
        string routePath = MacOsTunPlatformBackend.DefaultRoutePath,
        string ifconfigPath = MacOsTunPlatformBackend.DefaultIfconfigPath,
        string netstatPath = MacOsTunPlatformBackend.DefaultNetstatPath)
    {
        if (!OperatingSystem.IsMacOS() && runner is L3ProcessCommandRunner)
            throw new PlatformNotSupportedException("The macOS utun route/address platform can only be used on macOS.");
        return new MacOsL3ClientTunPlatform(request, MacOsTunPlatformBackend.CreateForTesting(runner, routePath, ifconfigPath, netstatPath));
    }

    public async ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_journal is not null)
            throw new InvalidOperationException("This macOS client TUN platform transaction is already applied.");
        ValidateLeaseAndPlan(lease, plan);
        var store = FilePlatformJournalStore.Open(_request.StateDirectory);
        var manager = new PlatformTunTransactionManager(_backend, store);
        _store = store;
        _manager = manager;
        _journal = null;
        PlatformTunTransaction? prepared = null;
        try
        {
            PlatformRecoveryReport recovery = await manager.RecoverAsync(cancellationToken).ConfigureAwait(false);
            if (!recovery.IsComplete)
            {
                throw new L3TunHostException("l3.recovery_failed",
                    "An incomplete macOS client TUN transaction journal could not be recovered; refusing to apply new routes.");
            }
            prepared = await manager.PrepareAsync(plan, cancellationToken).ConfigureAwait(false);
            MacOsTunPlatformBackend.MacOsRouteBaseline baseline = await _backend.CaptureRouteBaselineAsync(plan, cancellationToken).ConfigureAwait(false);
            _journal = await manager.ApplyAsync(prepared, cancellationToken).ConfigureAwait(false);
            PlatformResourceKey[] installedKeys = _journal.Entries
                .Where(static entry => entry.NewValue is not null)
                .Select(static entry => entry.Key)
                .ToArray();
            try
            {
                await _backend.VerifyAppliedAsync(baseline, plan, installedKeys, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception verifyException)
            {
                PlatformTransactionJournal rolledBack;
                try
                {
                    rolledBack = await manager.RollbackAsync(_journal, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception rollbackException)
                {
                    _journal = await LoadRetainedJournalAsync(store, prepared, _journal.TransactionId).ConfigureAwait(false);
                    throw new L3TunHostException("l3.rollback_failed",
                        "The macOS client TUN apply failed post-apply route verification and compensation also failed; the durable journal was retained for explicit recovery.", rollbackException);
                }
                if (rolledBack.Status != PlatformTransactionStatus.RolledBack)
                {
                    _journal = rolledBack;
                    throw new L3TunHostException("l3.rollback_failed",
                        "The macOS client TUN apply failed post-apply route verification and compensation did not reach a rolled-back journal state; the durable journal was retained for explicit recovery.", verifyException);
                }
                _journal = null;
                await DisposeStoreAsync().ConfigureAwait(false);
                throw new L3TunHostException("l3.apply_verify_failed",
                    "The macOS client TUN apply failed post-apply route verification; all owned capture routes were rolled back.", verifyException);
            }
        }
        catch (L3TunHostException)
        {
            if (_journal is null)
                await DisposeStoreAsync().ConfigureAwait(false);
            throw;
        }
        catch (PlatformTransactionRollbackException exception)
        {
            // The coordinator persisted a non-terminal journal (typically RollbackFailed) before throwing.
            // Keep the store and manager reachable so RollbackAsync on this same platform retries the
            // persisted compensation instead of silently returning success while owned state remains installed.
            _journal = await LoadRetainedJournalAsync(store, prepared, exception.TransactionId).ConfigureAwait(false);
            throw new L3TunHostException("l3.rollback_failed",
                "The macOS client TUN apply failed and compensation also failed; the durable journal was retained for explicit recovery.",
                exception);
        }
        catch (Exception exception)
        {
            if (_journal is null)
                await DisposeStoreAsync().ConfigureAwait(false);
            throw new L3TunHostException("l3.platform_apply_failed",
                "The macOS client TUN address/route transaction failed closed (" + exception.GetType().Name + ").", exception);
        }
    }

    public async ValueTask RollbackAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed)
            return;
        if (_journal is null || _manager is null)
        {
            await DisposeStoreAsync().ConfigureAwait(false);
            return;
        }
        try
        {
            PlatformTransactionJournal rolledBack = await _manager.RollbackAsync(_journal, cancellationToken).ConfigureAwait(false);
            if (rolledBack.Status != PlatformTransactionStatus.RolledBack)
            {
                _journal = rolledBack;
                throw new L3TunHostException("l3.rollback_failed",
                    "The macOS client TUN route/address rollback did not reach a rolled-back journal state; the durable journal was retained for explicit recovery.");
            }
            _journal = null;
            await DisposeStoreAsync().ConfigureAwait(false);
        }
        catch (L3TunHostException)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new L3TunHostException("l3.rollback_failed",
                "The macOS client TUN route/address rollback failed; the durable journal was retained for explicit recovery.", exception);
        }
    }

    private void ValidateLeaseAndPlan(L3LeaseSnapshot lease, PlatformTunPlan plan)
    {
        if (!string.Equals(_request.InterfaceName, plan.Interface.Name, StringComparison.Ordinal))
            throw new L3TunHostException("l3.offer_plan_mismatch",
                "The platform request interface does not match the accepted OFFER plan interface.");
        if (!L3AddressFamilies.IsValidMask(lease.FamilyMask))
            throw new L3TunHostException("l3.offer_plan_mismatch", "The accepted OFFER has an invalid address-family mask.");
        if (lease.Mtu < L3Protocol.MinMtu || lease.Mtu > L3Protocol.MaxMtu || plan.Interface.Mtu != lease.Mtu)
            throw new L3TunHostException("l3.offer_plan_mismatch",
                "The accepted OFFER MTU must be 1280..1500 and equal to the macOS platform plan MTU.");
        bool hasV4 = (lease.FamilyMask & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (lease.FamilyMask & L3AddressFamilies.IPv6) != 0;
        IPAddress? offeredV4 = hasV4 ? lease.Ipv4Address : null;
        IPAddress? offeredV6 = hasV6 ? lease.Ipv6Address : null;
        if (offeredV4 is not null && offeredV4.AddressFamily != AddressFamily.InterNetwork)
            throw new L3TunHostException("l3.offer_plan_mismatch", "The accepted OFFER IPv4 address has the wrong address family.");
        if (offeredV6 is not null && offeredV6.AddressFamily != AddressFamily.InterNetworkV6)
            throw new L3TunHostException("l3.offer_plan_mismatch", "The accepted OFFER IPv6 address has the wrong address family.");
        if (!Equals(plan.Interface.IPv4Address, offeredV4) || !Equals(plan.Interface.IPv6Address, offeredV6))
            throw new L3TunHostException("l3.offer_plan_mismatch",
                "The macOS platform plan addresses do not exactly match the accepted OFFER lease addresses.");
    }

    private ValueTask DisposeStoreAsync()
    {
        _store?.Dispose();
        _store = null;
        _manager = null;
        _journal = null;
        return ValueTask.CompletedTask;
    }

    private static async ValueTask<PlatformTransactionJournal> LoadRetainedJournalAsync(
        IPlatformJournalStore store,
        PlatformTunTransaction? prepared,
        string transactionId)
    {
        try
        {
            PlatformTransactionJournal? persisted = await store.LoadAsync(transactionId, CancellationToken.None).ConfigureAwait(false);
            if (persisted is not null && prepared is not null
                && string.Equals(persisted.PlatformId, prepared.Journal.PlatformId, StringComparison.Ordinal))
                return persisted;
        }
        catch (Exception)
        {
            // Fall through to the in-memory handle: RollbackAsync reloads the authoritative snapshot by id.
        }
        if (prepared is null)
            throw new InvalidOperationException("The macOS client TUN apply failed before a transaction was prepared.");
        return prepared.Journal with
        {
            TransactionId = transactionId,
            Status = PlatformTransactionStatus.RollbackFailed,
        };
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
            return;
        _disposed = true;
        await DisposeStoreAsync().ConfigureAwait(false);
    }
}
