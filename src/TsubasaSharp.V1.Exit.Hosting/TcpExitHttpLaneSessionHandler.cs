using TsubasaSharp.V1.HttpLane;
using TsubasaSharp.V1.HttpLane.Hosting;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit.Hosting;

/// <summary>
/// Adapts one admitted HTTP lane TS1 session to a single-use <see cref="TcpExitService"/>. The supplied
/// authorizer and connector are always used; this handler never installs an allow-all policy or opens a socket
/// itself. <see cref="HttpLaneSessionHandler"/> is the host contract this class implements through its method group.
/// </summary>
public sealed class TcpExitHttpLaneSessionHandler
{
    /// <summary>
    /// Creates a reusable handler whose per-session service receives the same explicit policy and connector.
    /// </summary>
    /// <param name="authorizer">Policy deciding whether one numeric destination may be dialed. Required.</param>
    /// <param name="connector">Transport that dials destinations. Use <see cref="SocketTcpExitConnector"/> explicitly for real TCP.</param>
    /// <param name="options">Optional service bounds and deadlines; defaults to <see cref="TcpExitServiceOptions"/> values.</param>
    public TcpExitHttpLaneSessionHandler(
        ITcpExitAuthorizer authorizer,
        ITcpExitConnector connector,
        TcpExitServiceOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(connector);
        Authorizer = authorizer;
        Connector = connector;
        Options = options ?? new TcpExitServiceOptions();
    }

    /// <summary>The policy supplied at construction, applied to every flow.</summary>
    public ITcpExitAuthorizer Authorizer { get; }

    /// <summary>The connector supplied at construction.</summary>
    public ITcpExitConnector Connector { get; }

    /// <summary>The per-session service options snapshot.</summary>
    public TcpExitServiceOptions Options { get; }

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
    /// Serves one already admitted session by creating and disposing its own <see cref="TcpExitService"/>.
    /// The service accepts pending ReliableBytes flows until the session closes or the token is cancelled, and
    /// validates the options before starting. No socket is dialed unless the explicit authorizer allows the flow.
    /// </summary>
    public async ValueTask RunAsync(Ts1Session session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        await using var service = new TcpExitService(session, Authorizer, Connector, Options);
        await service.RunAsync(cancellationToken).ConfigureAwait(false);
    }
}
