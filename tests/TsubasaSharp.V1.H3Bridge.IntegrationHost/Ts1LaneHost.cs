using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.H3Bridge.IntegrationHost;

internal interface IIntegrationLaneHandler : IFabricLaneHandler
{
    void Allow(string subject, string tokenId);
}

/// <summary>Test-only TS1 echo endpoint over an authenticated H3Bridge fabric lane.</summary>
internal sealed class Ts1LaneHandler : IIntegrationLaneHandler
{
    private readonly object _gate = new();
    private readonly Dictionary<string, string> _subjectsByTokenId = new(StringComparer.Ordinal);
    private readonly int _expectedMaxDatagramPayload;

    public Ts1LaneHandler(int expectedMaxDatagramPayload)
    {
        _expectedMaxDatagramPayload = expectedMaxDatagramPayload;
    }

    public void Allow(string subject, string tokenId)
    {
        lock (_gate)
        {
            _subjectsByTokenId[tokenId] = subject;
        }
    }

    private bool Allows(string subject, string tokenId)
    {
        lock (_gate)
        {
            return _subjectsByTokenId.TryGetValue(tokenId, out string? allowedSubject)
                && string.Equals(allowedSubject, subject, StringComparison.Ordinal);
        }
    }

    public async ValueTask HandleLaneAsync(OpenedLane lane, CancellationToken cancellationToken)
    {
        if (!Allows(lane.Subject, lane.TokenId) || lane.MaxDatagramPayload != _expectedMaxDatagramPayload)
        {
            throw new InvalidOperationException("Unexpected authenticated lane identity or payload limit.");
        }

        var sessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 };
        await using var carrier = new FabricLaneCarrierConnection(lane);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Ts1Session session = Ts1ServerSession.Create(carrier, sessionOptions);
        var flowTasks = new List<Task>();
        try
        {
            while (!cancellationToken.IsCancellationRequested && !session.IsClosed)
            {
                foreach (uint flowId in session.PendingAcceptFlowIds)
                {
                    try
                    {
                        Ts1Flow flow = await session.AcceptFlowAsync(flowId, cancellationToken: cancellationToken).ConfigureAwait(false);
                        flowTasks.Add(EchoFlowAsync(flow, lifetime.Token));
                    }
                    catch (Ts1SessionException)
                    {
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }
                }

                try
                {
                    await Task.Delay(5, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            lifetime.Cancel();
            try
            {
                await session.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
            try
            {
                await Task.WhenAll(flowTasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    private static async Task EchoFlowAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[64 * 1024];
        try
        {
            while (!flow.IsClosed && !cancellationToken.IsCancellationRequested)
            {
                int read = await flow.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read > 0)
                {
                    int written = 0;
                    while (written < read)
                    {
                        int count = await flow.WriteAsync(buffer.AsMemory(written, read - written), cancellationToken).ConfigureAwait(false);
                        if (count == 0)
                        {
                            await Task.Delay(5, cancellationToken).ConfigureAwait(false);
                            continue;
                        }
                        written += count;
                    }
                    continue;
                }

                if (flow.PeerFinReceived && flow.ReadableBytes == 0)
                {
                    try
                    {
                        await flow.FinishAsync(cancellationToken).ConfigureAwait(false);
                        await flow.WaitUntilClosedAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (Ts1SessionException)
                    {
                    }
                    return;
                }

                await Task.Delay(5, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Ts1SessionException)
        {
        }
    }
}
