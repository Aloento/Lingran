using TsubasaSharp.V1.Identity;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Relay.Tests;

internal sealed class DelegateAuthenticator : IRelayPeerAuthenticator
{
    private readonly Func<RelayAuthenticationContext, CancellationToken, ValueTask<RelayPeerAuthenticationResult>> _callback;
    private int _calls;
    private RelayAuthenticationContext? _lastContext;

    public DelegateAuthenticator(Func<RelayAuthenticationContext, CancellationToken, ValueTask<RelayPeerAuthenticationResult>> callback)
        => _callback = callback;

    public int Calls => Volatile.Read(ref _calls);
    public RelayAuthenticationContext? LastContext => Volatile.Read(ref _lastContext);

    public static DelegateAuthenticator Allow(RelayAuthenticatedPrincipal principal) =>
        new((_, _) => ValueTask.FromResult(RelayPeerAuthenticationResult.Authenticated(principal)));

    public ValueTask<RelayPeerAuthenticationResult> AuthenticateAsync(
        RelayAuthenticationContext context, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        Volatile.Write(ref _lastContext, context);
        return _callback(context, cancellationToken);
    }
}

internal sealed class DelegateAuthorizer : IRelayHopAuthorizer
{
    private readonly Func<RelayAuthorizationContext, CancellationToken, ValueTask<RelayAuthorizationDecision>> _callback;
    private int _calls;
    private RelayAuthorizationContext? _lastContext;

    public DelegateAuthorizer(Func<RelayAuthorizationContext, CancellationToken, ValueTask<RelayAuthorizationDecision>> callback)
        => _callback = callback;

    public int Calls => Volatile.Read(ref _calls);
    public RelayAuthorizationContext? LastContext => Volatile.Read(ref _lastContext);

    public static DelegateAuthorizer Permit() =>
        new((_, _) => ValueTask.FromResult(RelayAuthorizationDecision.Permit()));

    public ValueTask<RelayAuthorizationDecision> AuthorizeAsync(
        RelayAuthorizationContext context, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        Volatile.Write(ref _lastContext, context);
        return _callback(context, cancellationToken);
    }
}

internal sealed class DelegateConnector : IRelayNextHopConnector
{
    private readonly Func<RelayNextHopRequest, CancellationToken, ValueTask<Ts1Session?>> _callback;
    private int _calls;
    private RelayNextHopRequest? _lastRequest;

    public DelegateConnector(Func<RelayNextHopRequest, CancellationToken, ValueTask<Ts1Session?>> callback)
        => _callback = callback;

    public int Calls => Volatile.Read(ref _calls);
    public RelayNextHopRequest? LastRequest => Volatile.Read(ref _lastRequest);

    public ValueTask<Ts1Session?> GetSessionAsync(RelayNextHopRequest request, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        Volatile.Write(ref _lastRequest, request);
        return _callback(request, cancellationToken);
    }
}

internal sealed class DelegateTerminalHandler : IRelayTerminalHandler
{
    private readonly Func<RelayTerminalContext, CancellationToken, ValueTask> _callback;
    private int _calls;
    private RelayTerminalContext? _lastContext;

    public DelegateTerminalHandler(Func<RelayTerminalContext, CancellationToken, ValueTask> callback)
        => _callback = callback;

    public int Calls => Volatile.Read(ref _calls);
    public RelayTerminalContext? LastContext => Volatile.Read(ref _lastContext);

    public ValueTask HandleAsync(RelayTerminalContext context, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        Volatile.Write(ref _lastContext, context);
        return _callback(context, cancellationToken);
    }
}

internal sealed class EchoTerminalHandler : IRelayTerminalHandler
{
    private int _calls;
    private RelayTerminalContext? _lastContext;

    public int Calls => Volatile.Read(ref _calls);
    public RelayTerminalContext? LastContext => Volatile.Read(ref _lastContext);

    public async ValueTask HandleAsync(RelayTerminalContext context, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        Volatile.Write(ref _lastContext, context);
        byte[] buffer = new byte[512];
        long consumed = context.HeaderBytesConsumed;
        Ts1Flow flow = context.Flow;
        while (true)
        {
            int read = await flow.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read > 0)
            {
                consumed += read;
                await RelayTestOps.WriteAllAsync(flow, buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                continue;
            }
            RelayTestOps.ThrowIfAbnormalClosed(flow);
            if (flow.IsClosed || (flow.PeerFinReceived && (ulong)consumed >= flow.PeerFinalBytes)) break;
            await Task.Delay(2, cancellationToken).ConfigureAwait(false);
        }
        await flow.FinishAsync(cancellationToken).ConfigureAwait(false);
    }
}

internal static class RelayTestOps
{
    public static void ThrowIfAbnormalClosed(Ts1Flow flow)
    {
        if (flow.IsClosed && !flow.ClosedNormally)
        {
            throw new IOException($"TS1 flow closed abnormally with {flow.CloseReason?.ToString() ?? "no code"}.");
        }
    }

    public static async Task WriteAllAsync(Ts1Flow flow, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int written = await flow.WriteAsync(data[offset..], cancellationToken).ConfigureAwait(false);
            if (written < 0 || written > data.Length - offset)
            {
                throw new InvalidOperationException($"TS1 WriteAsync returned an invalid count {written}.");
            }
            if (written > 0)
            {
                offset += written;
                continue;
            }
            if (flow.IsClosed) throw new IOException("TS1 flow closed while writing.");
            await Task.Delay(2, cancellationToken).ConfigureAwait(false);
        }
    }

    public static async Task<byte[]> ReadExactlyAsync(Ts1Flow flow, int count, CancellationToken cancellationToken)
    {
        byte[] result = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int read = await flow.ReadAsync(result.AsMemory(offset, count - offset), cancellationToken).ConfigureAwait(false);
            if (read > 0)
            {
                offset += read;
                continue;
            }
            ThrowIfAbnormalClosed(flow);
            if (flow.IsClosed) throw new EndOfStreamException($"TS1 flow ended after {offset} of {count} bytes.");
            await Task.Delay(2, cancellationToken).ConfigureAwait(false);
        }
        return result;
    }

    public static async Task<byte[]> ReadToEndAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        using var output = new MemoryStream();
        byte[] buffer = new byte[1024];
        long consumed = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int read = await flow.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read > 0)
            {
                output.Write(buffer, 0, read);
                consumed += read;
                continue;
            }
            ThrowIfAbnormalClosed(flow);
            if (flow.IsClosed || (flow.PeerFinReceived && (ulong)consumed >= flow.PeerFinalBytes)) break;
            await Task.Delay(2, cancellationToken).ConfigureAwait(false);
        }
        return output.ToArray();
    }

    public static async Task WaitForAsync(Func<bool> predicate, string description, CancellationToken cancellationToken)
    {
        long deadline = Environment.TickCount64 + 10_000;
        while (!predicate())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Environment.TickCount64 >= deadline)
            {
                throw new TimeoutException($"Timed out waiting for {description}.");
            }
            await Task.Delay(5, cancellationToken).ConfigureAwait(false);
        }
    }

    public static async Task<(Ts1Flow Client, Ts1Flow Server)> OpenAcceptedAsync(LoopbackPair pair)
    {
        TimeSpan timeout = TimeSpan.FromSeconds(10);
        Ts1Flow client = await pair.Client.OpenReliableBytesAsync().WaitAsync(timeout).ConfigureAwait(false);
        await WaitForAsync(() => pair.Server.PendingAcceptFlowIds.Contains(client.FlowId), "pending inbound flow", CancellationToken.None).ConfigureAwait(false);
        Ts1Flow server = await pair.Server.AcceptFlowAsync(client.FlowId).WaitAsync(timeout).ConfigureAwait(false);
        await client.WaitUntilEstablishedAsync().WaitAsync(timeout).ConfigureAwait(false);
        await server.WaitUntilEstablishedAsync().WaitAsync(timeout).ConfigureAwait(false);
        return (client, server);
    }

    public static RelayAuthorizationContext CreateAuthorizationContext(
        RelayRouteId routeId, RelayAuthenticatedPrincipal principal)
    {
        RelayNodeId local = RelayNodeId.New();
        var definitions = new[] { new RelayRouteDefinition(routeId, new[] { local }) };
        RelayTopology topology = RelayTopology.Compile(local, definitions);
        RelayRoutePlan plan = topology.Plans[0];
        RelayEnvelope envelope = RelayEnvelope.Create(routeId, ShareRequestId.New(), plan.Hops);
        return new RelayAuthorizationContext(local, plan, envelope, principal);
    }
}