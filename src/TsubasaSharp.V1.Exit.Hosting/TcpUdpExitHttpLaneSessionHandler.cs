using TsubasaSharp.V1.HttpLane;
using TsubasaSharp.V1.HttpLane.Hosting;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit.Hosting;

/// <summary>
/// Serves both existing exit protocols on one authenticated, already admitted TS1 session. One TCP and one UDP
/// service are constructed before either starts accepting, so both flow kinds are claimed before the first accept
/// loop observes pending flows. The supplied authorizers and connectors are always used; this handler never
/// installs an allow-all policy and never opens a socket itself. <see cref="HttpLaneSessionHandler"/> is the host
/// contract this class implements through its method group; <see cref="RunAsync"/> serves an already admitted
/// session such as an HTTP/3 lane.
/// </summary>
public sealed class TcpUdpExitHttpLaneSessionHandler
{
    /// <summary>
    /// Creates a reusable handler whose per-session services receive the same explicit policies and connectors.
    /// </summary>
    /// <param name="tcpAuthorizer">Policy deciding whether one numeric TCP destination may be dialed. Required.</param>
    /// <param name="tcpConnector">Transport that dials TCP destinations. Use <see cref="SocketTcpExitConnector"/> explicitly for real TCP.</param>
    /// <param name="udpAuthorizer">Independent policy deciding whether one numeric UDP destination may receive datagrams. Required.</param>
    /// <param name="udpConnector">Transport that dials UDP destinations. Use <see cref="SocketUdpExitConnector"/> explicitly for real UDP.</param>
    /// <param name="tcpOptions">Optional TCP service bounds and deadlines; defaults to <see cref="TcpExitServiceOptions"/> values.</param>
    /// <param name="udpOptions">Optional UDP service bounds and deadlines; defaults to <see cref="UdpExitServiceOptions"/> values.</param>
    public TcpUdpExitHttpLaneSessionHandler(
        ITcpExitAuthorizer tcpAuthorizer,
        ITcpExitConnector tcpConnector,
        IUdpExitAuthorizer udpAuthorizer,
        IUdpExitConnector udpConnector,
        TcpExitServiceOptions? tcpOptions = null,
        UdpExitServiceOptions? udpOptions = null)
    {
        ArgumentNullException.ThrowIfNull(tcpAuthorizer);
        ArgumentNullException.ThrowIfNull(tcpConnector);
        ArgumentNullException.ThrowIfNull(udpAuthorizer);
        ArgumentNullException.ThrowIfNull(udpConnector);
        TcpAuthorizer = tcpAuthorizer;
        TcpConnector = tcpConnector;
        UdpAuthorizer = udpAuthorizer;
        UdpConnector = udpConnector;
        TcpOptions = tcpOptions ?? new TcpExitServiceOptions();
        UdpOptions = udpOptions ?? new UdpExitServiceOptions();
    }

    /// <summary>The TCP policy supplied at construction, applied to every flow.</summary>
    public ITcpExitAuthorizer TcpAuthorizer { get; }

    /// <summary>The TCP connector supplied at construction.</summary>
    public ITcpExitConnector TcpConnector { get; }

    /// <summary>The independent UDP policy supplied at construction, applied to every datagram flow.</summary>
    public IUdpExitAuthorizer UdpAuthorizer { get; }

    /// <summary>The UDP connector supplied at construction.</summary>
    public IUdpExitConnector UdpConnector { get; }

    /// <summary>The per-session TCP service options snapshot.</summary>
    public TcpExitServiceOptions TcpOptions { get; }

    /// <summary>The per-session UDP service options snapshot.</summary>
    public UdpExitServiceOptions UdpOptions { get; }

    /// <summary>
    /// Runs one newly admitted HTTP lane session to completion. The lane value is only checked for null; its
    /// lifetime reaches this method through <paramref name="cancellationToken"/>. The method has the
    /// <see cref="HttpLaneSessionHandler"/> signature so it can be assigned directly to
    /// <c>ServerHostHttpLaneOptions.Handler</c>.
    /// </summary>
    public ValueTask HandleAsync(
        Ts1Session session,
        HttpLaneServerLane lane,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(lane);
        return RunAsync(session, cancellationToken);
    }

    /// <summary>
    /// Serves one already admitted session with a fresh TCP and a fresh UDP service. Both are constructed before
    /// either <c>RunAsync</c> starts, so no pending flow of either kind is refused while only one kind is claimed.
    /// The first service to exit (through cancellation, session closure or a fault) cancels the other; both are
    /// awaited and disposed before this method returns or rethrows. The caller remains responsible for the session.
    /// </summary>
    public async ValueTask RunAsync(Ts1Session session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        using var runLifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        await using var tcp = new TcpExitService(session, TcpAuthorizer, TcpConnector, TcpOptions);
        await using var udp = new UdpExitService(session, UdpAuthorizer, UdpConnector, UdpOptions);

        Task? tcpTask = null;
        Task? udpTask = null;
        try
        {
            tcpTask = tcp.RunAsync(runLifetime.Token);
            udpTask = udp.RunAsync(runLifetime.Token);
            await Task.WhenAny(tcpTask, udpTask).ConfigureAwait(false);
            if (!runLifetime.IsCancellationRequested)
                runLifetime.Cancel();
            await Task.WhenAll(tcpTask, udpTask).ConfigureAwait(false);
        }
        catch
        {
            runLifetime.Cancel();
            try
            {
                if (tcpTask is not null && udpTask is not null)
                    await Task.WhenAll(tcpTask, udpTask).ConfigureAwait(false);
                else if (tcpTask is not null)
                    await tcpTask.ConfigureAwait(false);
                else if (udpTask is not null)
                    await udpTask.ConfigureAwait(false);
            }
            catch
            {
            }

            throw;
        }
    }
}
