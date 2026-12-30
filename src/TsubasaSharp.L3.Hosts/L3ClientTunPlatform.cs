using TsubasaSharp.L3.Hosts.Windows;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Client.Net;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.Tun.Platform;
using TsubasaSharp.Tun.Host;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts;

/// <summary>Platform inputs needed to own the client TUN address/route transaction.</summary>
public sealed record L3ClientPlatformRequest(
    string InterfaceName,
    string StateDirectory,
    string IpCommandPath,
    LinuxPlatformOptions LinuxOptions);

/// <summary>
/// Platform-owned client TUN network configuration. Apply installs MTU/addresses from the accepted lease plus the
/// capture/bypass plan while the TUN device stays open. Rollback removes only owned addresses, routes and policy
/// rules. Implementations must fail closed on collision or partial apply and retain a durable journal on rollback
/// failure. DNS and OS proxy settings are deliberately outside this contract.
/// </summary>
public interface IL3ClientTunPlatform : IAsyncDisposable
{
    ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default);
    ValueTask RollbackAsync(CancellationToken cancellationToken = default);
}

/// <summary>Linux implementation backed by the repository's existing iproute2 backend and journal transaction manager.</summary>
public sealed class LinuxL3ClientTunPlatform : IL3ClientTunPlatform
{
    private readonly L3ClientPlatformRequest _request;
    private FilePlatformJournalStore? _store;
    private PlatformTunTransactionManager? _manager;
    private PlatformTransactionJournal? _journal;
    private bool _disposed;

    public LinuxL3ClientTunPlatform(L3ClientPlatformRequest request)
    {
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("The Linux L3 client TUN route/address backend can only be used on Linux.");
        _request = request;
    }

    public async ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_journal is not null) throw new InvalidOperationException("This client TUN platform transaction is already applied.");
        var backend = new LinuxTunPlatformBackend(_request.IpCommandPath, _request.LinuxOptions);
        var store = FilePlatformJournalStore.Open(_request.StateDirectory);
        var manager = new PlatformTunTransactionManager(backend, store);
        _store = store;
        _manager = manager;
        try
        {
            PlatformRecoveryReport recovery = await manager.RecoverAsync(cancellationToken).ConfigureAwait(false);
            if (!recovery.IsComplete)
                throw new L3TunHostException("l3.recovery_failed", "An incomplete client TUN transaction journal could not be recovered; refusing to apply new routes.");
            PlatformTunTransaction prepared = await manager.PrepareAsync(plan, cancellationToken).ConfigureAwait(false);
            _journal = await manager.ApplyAsync(prepared, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not L3TunHostException)
        {
            if (_journal is null)
            {
                await DisposeStoreAsync().ConfigureAwait(false);
            }
            throw new L3TunHostException("l3.platform_apply_failed",
                "The Linux client TUN address/route transaction failed closed (" + exception.GetType().Name + ").", exception);
        }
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
                    "The Linux client TUN route/address rollback did not reach a rolled-back journal state; the durable journal was retained for explicit recovery.");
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
                "The Linux client TUN route/address rollback failed; the durable journal was retained for explicit recovery.", exception);
        }
    }

    private ValueTask DisposeStoreAsync()
    {
        _store?.Dispose();
        _store = null;
        _manager = null;
        return ValueTask.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        await DisposeStoreAsync().ConfigureAwait(false);
    }
}

/// <summary>Fail-closed platform capability reporting for client L3 network configuration.</summary>
public static class L3ClientTunPlatforms
{
    public static bool IsSupported => OperatingSystem.IsLinux() || OperatingSystem.IsWindows() || OperatingSystem.IsMacOS();

    public static IL3ClientTunPlatform Create(L3ClientPlatformRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (OperatingSystem.IsLinux()) return new LinuxL3ClientTunPlatform(request);
        if (OperatingSystem.IsWindows()) return new WindowsL3ClientTunPlatform(request);
        if (OperatingSystem.IsMacOS()) return new MacOsL3ClientTunPlatform(request);
        throw new PlatformNotSupportedException(
            "QUIC-L3/1 client TUN address/route configuration is implemented on Linux, Windows, and macOS in this build. "
            + "No route/protection backend exists on this platform for L3; refusing to start with a partial tunnel.");
    }
}

/// <summary>Binds the accepted OFFER MTU before the client session starts its TUN pumps.</summary>
public sealed class L3OfferedTunDevice : IL3TunDevice
{
    private readonly ITunDevice _inner;
    private readonly bool _ownsInner;
    private int _mtu;
    private int _bound;
    private int _disposed;

    public L3OfferedTunDevice(ITunDevice inner, string name, int requestedMtu, bool ownsInner = true)
    {
        ArgumentNullException.ThrowIfNull(inner);
        if (string.IsNullOrWhiteSpace(name) || name.Contains('\0')) throw new ArgumentException("A non-empty TUN interface name is required.", nameof(name));
        if (requestedMtu < L3Protocol.MinMtu || requestedMtu > L3Protocol.MaxMtu) throw new ArgumentOutOfRangeException(nameof(requestedMtu));
        _inner = inner;
        _ownsInner = ownsInner;
        _mtu = requestedMtu;
        Name = name;
    }

    public string Name { get; }
    public int Mtu => Volatile.Read(ref _mtu);
    public bool IsBound => Volatile.Read(ref _bound) != 0;

    /// <summary>Binds the accepted lease MTU (1280..1500). May be called only once, before packets flow.</summary>
    public void BindOfferedMtu(int acceptedMtu)
    {
        if (acceptedMtu < L3Protocol.MinMtu || acceptedMtu > L3Protocol.MaxMtu)
            throw new ArgumentOutOfRangeException(nameof(acceptedMtu), "The accepted lease MTU must be 1280..1500.");
        if (Interlocked.CompareExchange(ref _bound, 1, 0) != 0)
            throw new InvalidOperationException("The TUN device MTU is already bound to an accepted lease.");
        Volatile.Write(ref _mtu, acceptedMtu);
    }

    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        int read = await _inner.ReadPacketAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (read == 0) throw new IOException("The TUN device was closed.");
        if (read < 0 || read > buffer.Length) throw new IOException("The TUN device returned an invalid packet length.");
        return read;
    }

    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (packet.Length is < 1 || packet.Length > Mtu)
            throw new ArgumentException("A TUN write must be one complete IP packet within the accepted MTU.", nameof(packet));
        await _inner.WritePacketAsync(packet, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (_ownsInner) await _inner.DisposeAsync().ConfigureAwait(false);
    }
}
