using System.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.Tun.Host;
using TsubasaSharp.Tun.Platform;
using TsubasaSharp.Tun.Windows;

namespace TsubasaSharp.L3.Hosts.Windows;

/// <summary>
/// Windows implementation of the L3 client TUN platform. It drives the adapter already opened by L3TunHost through
/// the durable platform transaction manager and the Windows NetTCPIP backend. Apply accepts only the addresses, MTU,
/// capture prefixes and bypass protections from the accepted plan; rollback removes only owned state and keeps the
/// durable journal when rollback cannot be verified. The only firewall state managed is the scoped inbound ICMPv4
/// type 3 / ICMPv6 type 1 allowance on the owned tunnel adapter and lease address, journaled and compensated with the
/// rest of the transaction. No DNS, proxy, WFP, foreign firewall rules, or adapter creation is performed.
/// </summary>
public sealed class WindowsL3ClientTunPlatform : IL3ClientTunPlatform
{
    private static readonly TimeSpan WorkerWarmupTimeout = TimeSpan.FromSeconds(15);
    private readonly L3ClientPlatformRequest _request;
    private readonly ICommandRunner _runner;
    private readonly string _powerShellPath;
    private readonly WindowsPlatformOptions _windowsOptions;
    private IWindowsL3ClientTunPowerShellSession? _session;
    private FilePlatformJournalStore? _store;
    private PlatformTunTransactionManager? _manager;
    private PlatformTransactionJournal? _journal;
    private bool _disposed;

    public WindowsL3ClientTunPlatform(L3ClientPlatformRequest request, WindowsPlatformOptions? windowsOptions = null, string? powerShellExecutablePath = null)
        : this(request, CreateSystemRunner(), powerShellExecutablePath ?? WindowsL3ClientTunBackend.DefaultPowerShellExecutable, windowsOptions)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("The Windows L3 client TUN route/address backend can only be used on Windows; use the internal fake-runner constructor for portability tests.");
        }
        // Pre-warm the persistent worker before L3TunHost starts the QUIC session, so PowerShell startup and NetTCPIP
        // module import are paid outside the fixed 10-second OFFER/CONFIRM reservation window. Warmup only reads the
        // snapshot; every OS mutation still goes through the backend's transactional checks and explicit mutate request.
        _session = CreateWarmSession();
    }

    private WindowsL3ClientTunPlatform(L3ClientPlatformRequest request, ICommandRunner runner, string powerShellExecutablePath, WindowsPlatformOptions? windowsOptions, IWindowsL3ClientTunPowerShellSession? session = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(runner);
        WindowsL3ClientTunBackend.ValidatePowerShellPath(powerShellExecutablePath);
        WindowsL3ClientTunPlanner.ValidateAlias(request.InterfaceName, nameof(request));
        WindowsPlatformOptions validatedOptions = windowsOptions ?? new WindowsPlatformOptions();
        WindowsL3ClientTunPlanner.ValidateOptions(validatedOptions);
        _request = request;
        _runner = runner;
        _powerShellPath = powerShellExecutablePath;
        _windowsOptions = validatedOptions;
        _session = session;
    }

    private IWindowsL3ClientTunPowerShellSession CreateWarmSession()
    {
        var session = new WindowsL3PowerShellSession(_powerShellPath, WindowsL3ClientTunBackend.PowerShellWorkerScript);
        try
        {
            using var warmupTimeout = new CancellationTokenSource(WorkerWarmupTimeout);
            session.WarmupAsync(warmupTimeout.Token).AsTask().GetAwaiter().GetResult();
            return session;
        }
        catch
        {
            session.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    private static ICommandRunner CreateSystemRunner()
    {
        return OperatingSystem.IsWindows() ? new SystemCommandRunner() : throw new PlatformNotSupportedException("The Windows L3 client TUN route/address backend can only be used on Windows.");
    }

    /// <summary>Creates a platform with an injected command runner for portable unit tests; no OS checks or process launch.</summary>
    internal static WindowsL3ClientTunPlatform CreateForTesting(
        L3ClientPlatformRequest request,
        ICommandRunner runner,
        string powerShellExecutablePath = WindowsL3ClientTunBackend.DefaultPowerShellExecutable,
        WindowsPlatformOptions? windowsOptions = null,
        IWindowsL3ClientTunPowerShellSession? session = null)
        => new(request, runner, powerShellExecutablePath, windowsOptions, session);

    public async ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_journal is not null) throw new InvalidOperationException("This client TUN platform transaction is already applied or has an unresolved rollback; complete RollbackAsync before applying again.");
        FilePlatformJournalStore? store = null;
        PlatformTunTransaction? prepared = null;
        try
        {
            ValidateLeaseAndPlan(lease, plan, _request.InterfaceName);
            WindowsL3ClientTunBackend backend = _session is not null
                ? new WindowsL3ClientTunBackend(_session, _windowsOptions)
                : new WindowsL3ClientTunBackend(_runner, _powerShellPath, _windowsOptions);
            store = FilePlatformJournalStore.Open(_request.StateDirectory);
            _store = store;
            PlatformTunTransactionManager manager = new(backend, store);
            _manager = manager;
            PlatformRecoveryReport recovery = await manager.RecoverAsync(cancellationToken).ConfigureAwait(false);
            if (!recovery.IsComplete)
            {
                throw new L3TunHostException("l3.recovery_failed", "An incomplete Windows client TUN transaction journal could not be recovered; refusing to apply new routes.");
            }
            // The store holds an exclusive lock for this state directory. Any earlier Applied journal therefore belongs
            // to a process that ended without its explicit rollback; clean its owned routes/addresses before a new apply.
            IReadOnlyList<PlatformTransactionJournal> journals = await store.LoadAllAsync(cancellationToken).ConfigureAwait(false);
            foreach (PlatformTransactionJournal stale in journals)
            {
                if (!string.Equals(stale.PlatformId, backend.PlatformId, StringComparison.Ordinal)
                    || stale.Status != PlatformTransactionStatus.Applied)
                {
                    continue;
                }
                PlatformTransactionJournal rolledBack = await manager.RollbackAsync(stale, cancellationToken).ConfigureAwait(false);
                if (rolledBack.Status != PlatformTransactionStatus.RolledBack)
                {
                    throw new L3TunHostException("l3.recovery_failed", "A previously applied Windows client TUN journal did not reach a rolled-back state during recovery; refusing to apply new routes.");
                }
            }
            prepared = await manager.PrepareAsync(plan, cancellationToken).ConfigureAwait(false);
            _journal = await manager.ApplyAsync(prepared, cancellationToken).ConfigureAwait(false);
        }
        catch (L3TunHostException)
        {
            if (_journal is null)
            {
                await DisposeStoreAsync().ConfigureAwait(false);
            }
            throw;
        }
        catch (PlatformTransactionRollbackException exception)
        {
            // The coordinator persisted a non-terminal journal (typically RollbackFailed) before throwing.
            // Keep the store and manager reachable and restore a non-null journal handle so RollbackAsync on
            // this same platform retries the persisted compensation instead of taking the no-journal no-op path.
            _journal = store is null
                ? (prepared is null ? null : prepared.Journal with { TransactionId = exception.TransactionId, Status = PlatformTransactionStatus.RollbackFailed })
                : await LoadRetainedJournalAsync(store, prepared, exception.TransactionId).ConfigureAwait(false);
            if (_journal is null)
            {
                await DisposeStoreAsync().ConfigureAwait(false);
                throw new L3TunHostException("l3.platform_apply_failed",
                    "The Windows client TUN address/route transaction failed closed before a journal could be retained (" + exception.GetType().Name + ").", exception);
            }
            throw new L3TunHostException("l3.rollback_failed",
                "The Windows client TUN apply failed and compensation also failed; the durable journal was retained for explicit rollback retry.", exception);
        }
        catch (Exception exception) when (exception is not L3TunHostException)
        {
            if (_journal is null)
            {
                await DisposeStoreAsync().ConfigureAwait(false);
            }
            throw new L3TunHostException("l3.platform_apply_failed",
                "The Windows client TUN address/route transaction failed closed (" + exception.GetType().Name + ").", exception);
        }
    }

    private static async ValueTask<PlatformTransactionJournal?> LoadRetainedJournalAsync(
        IPlatformJournalStore store,
        PlatformTunTransaction? prepared,
        string transactionId)
    {
        try
        {
            PlatformTransactionJournal? persisted = await store.LoadAsync(transactionId, CancellationToken.None).ConfigureAwait(false);
            if (persisted is not null && prepared is not null
                && string.Equals(persisted.PlatformId, prepared.Journal.PlatformId, StringComparison.Ordinal)
                && string.Equals(persisted.TransactionId, transactionId, StringComparison.Ordinal))
            {
                return persisted;
            }
        }
        catch (Exception)
        {
            // Fall through to the in-memory handle: RollbackAsync reloads the authoritative persisted snapshot by id.
        }
        if (prepared is null || string.IsNullOrWhiteSpace(transactionId)) return null;
        return prepared.Journal with
        {
            TransactionId = transactionId,
            Status = PlatformTransactionStatus.RollbackFailed,
        };
    }

    public async ValueTask RollbackAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed) return;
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
                    "The Windows client TUN route/address rollback did not reach a rolled-back journal state; the durable journal was retained for explicit recovery.");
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
                "The Windows client TUN route/address rollback failed; the durable journal was retained for explicit recovery.", exception);
        }
    }

    private ValueTask DisposeStoreAsync()
    {
        _store?.Dispose();
        _store = null;
        _manager = null;
        _journal = null;
        return ValueTask.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            await DisposeStoreAsync().ConfigureAwait(false);
        }
        finally
        {
            if (_session is not null) await _session.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static void ValidateLeaseAndPlan(L3LeaseSnapshot lease, PlatformTunPlan plan, string requestedInterfaceName)
    {
        if (!string.Equals(plan.Interface.Name, requestedInterfaceName, StringComparison.OrdinalIgnoreCase))
        {
            throw new WindowsPlatformBackendException("plan.interface-mismatch", $"The plan targets adapter '{plan.Interface.Name}', but the host opened '{requestedInterfaceName}'. Refusing to configure a different adapter.");
        }
        if (lease.State is not (L3LeaseState.Reserved or L3LeaseState.Active))
        {
            throw new WindowsPlatformBackendException("lease.state", $"The accepted OFFER lease is in state '{lease.State}', not Reserved or Active; refusing to apply a stale lease.");
        }
        if (lease.LeaseId == 0)
        {
            throw new WindowsPlatformBackendException("lease.identifier", "The accepted OFFER lease has a zero lease id; refusing to apply.");
        }
        if (!L3AddressFamilies.IsValidMask(lease.FamilyMask) || lease.FamilyMask == 0)
        {
            throw new WindowsPlatformBackendException("lease.family-mask", $"The accepted OFFER lease family mask 0x{lease.FamilyMask:X2} is invalid or empty.");
        }
        if (lease.Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
        {
            throw new WindowsPlatformBackendException("lease.mtu", $"The accepted OFFER lease MTU {lease.Mtu} is outside the L3 client range {L3Protocol.MinMtu}..{L3Protocol.MaxMtu}.");
        }
        if (plan.Interface.Mtu != lease.Mtu)
        {
            throw new WindowsPlatformBackendException("plan.mtu-mismatch", $"The plan MTU {plan.Interface.Mtu} does not match the accepted OFFER lease MTU {lease.Mtu}.");
        }
        bool has4 = L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv4);
        bool has6 = L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv6);
        ValidateLeaseAddress(lease.Ipv4Address, plan.Interface.IPv4Address, has4, 4);
        ValidateLeaseAddress(lease.Ipv6Address, plan.Interface.IPv6Address, has6, 6);
        foreach (PlatformRouteRequirement capture in plan.CaptureRoutes)
        {
            if (capture is null) continue;
            if (capture.Prefix.IsIPv4 && !has4)
            {
                throw new WindowsPlatformBackendException("lease.family-mismatch", $"Capture prefix {capture.Prefix} requires IPv4, but the accepted OFFER lease does not include IPv4.");
            }
            if (capture.Prefix.IsIPv6 && !has6)
            {
                throw new WindowsPlatformBackendException("lease.family-mismatch", $"Capture prefix {capture.Prefix} requires IPv6, but the accepted OFFER lease does not include IPv6.");
            }
        }
    }

    private static void ValidateLeaseAddress(IPAddress? leaseAddress, IPAddress? planAddress, bool familyEnabled, int family)
    {
        IPAddress any = family == 4 ? IPAddress.Any : IPAddress.IPv6Any;
        if (!familyEnabled)
        {
            if (leaseAddress is not null && !leaseAddress.Equals(any))
            {
                throw new WindowsPlatformBackendException("lease.address", $"The accepted OFFER lease carries an IPv{family} address even though its family mask disables IPv{family}; refusing to apply it.");
            }
            if (planAddress is not null)
            {
                throw new WindowsPlatformBackendException("lease.family-mismatch", $"The plan requests an IPv{family} interface address, but the accepted OFFER lease disables IPv{family}; refusing to apply it.");
            }
            return;
        }
        if (leaseAddress is null || planAddress is null)
        {
            throw new WindowsPlatformBackendException("lease.address", $"The accepted OFFER lease enables IPv{family} but the lease or plan is missing its IPv{family} interface address.");
        }
        System.Net.Sockets.AddressFamily expectedFamily = family == 4 ? System.Net.Sockets.AddressFamily.InterNetwork : System.Net.Sockets.AddressFamily.InterNetworkV6;
        if (leaseAddress.AddressFamily != expectedFamily || !L3IpPacket.IsUnicast(leaseAddress))
        {
            throw new WindowsPlatformBackendException("lease.address", $"The accepted OFFER lease IPv{family} address '{leaseAddress}' is not a unicast IPv{family} address.");
        }
        if (planAddress.AddressFamily != expectedFamily || !L3IpPacket.IsUnicast(planAddress))
        {
            throw new WindowsPlatformBackendException("plan.address", $"The plan IPv{family} address '{planAddress}' is not a unicast IPv{family} address.");
        }
        if (!WindowsL3ClientTunPlanner.CanonicalAddress(leaseAddress).Equals(WindowsL3ClientTunPlanner.CanonicalAddress(planAddress), StringComparison.Ordinal))
        {
            throw new WindowsPlatformBackendException("plan.address-mismatch", $"The plan IPv{family} interface address {WindowsL3ClientTunPlanner.CanonicalAddress(planAddress)} does not match the accepted OFFER lease address {WindowsL3ClientTunPlanner.CanonicalAddress(leaseAddress)}. Refusing to apply any address other than the accepted lease.");
        }
    }
}
