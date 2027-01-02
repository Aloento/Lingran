using System.Net;
using System.Net.Sockets;
using Lingran.Client.Net;
using Lingran.Entry;

namespace Lingran.Tun.Host;

/// <summary>
/// ICMP / ICMPv6 echo proxy. Every accepted echo opens one IEntryIcmpFlow, forwards the payload without
/// the echo header, returns the reply payload (or null for no reply/timeout), and always disposes the flow.
/// Concurrency is bounded; saturated, blocked and failed requests fail closed without producing a reply.
/// </summary>
public sealed class ProxyIcmpEchoTransport : IIcmpEchoTransport
{
    private readonly Func<IPEndPoint, IPAddress, CancellationToken, ValueTask<IEntryIcmpFlow>> _openFlow;
    private readonly Func<IPAddress, bool>? _destinationAllowed;
    private readonly SemaphoreSlim _concurrency;
    private readonly TimeSpan _timeout;
    private int _active;
    private long _requests;
    private long _replies;
    private long _nullReplies;
    private long _timeouts;
    private long _cancellations;
    private long _busyRejected;
    private long _blockedDestinations;
    private long _openFailures;
    private long _echoFailures;
    private long _disposeFailures;
    private long _flowsDisposed;

    public ProxyIcmpEchoTransport(
        Func<IPEndPoint, IPAddress, CancellationToken, ValueTask<IEntryIcmpFlow>> openFlow,
        int maxConcurrency = 64,
        TimeSpan? timeout = null,
        Func<IPAddress, bool>? destinationAllowed = null)
    {
        ArgumentNullException.ThrowIfNull(openFlow);
        if (maxConcurrency < 1) throw new ArgumentOutOfRangeException(nameof(maxConcurrency));
        TimeSpan limit = timeout ?? TimeSpan.FromSeconds(5);
        if (limit <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeout));
        _openFlow = openFlow;
        _concurrency = new SemaphoreSlim(maxConcurrency, maxConcurrency);
        _timeout = limit;
        _destinationAllowed = destinationAllowed;
    }

    /// <summary>
    /// Sends one echo request payload (without the eight-byte ICMP header) and returns the reply payload
    /// without its header, or null when no reply arrived or the request was rejected fail-closed.
    /// </summary>
    public async ValueTask<ReadOnlyMemory<byte>?> EchoAsync(FlowKey flow, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _requests);
        ValidateFlow(flow);
        if (_destinationAllowed is not null && !_destinationAllowed(flow.DestinationAddress.ToIPAddress()))
        {
            Interlocked.Increment(ref _blockedDestinations);
            return null;
        }
        if (!_concurrency.Wait(0))
        {
            Interlocked.Increment(ref _busyRejected);
            return null;
        }
        Interlocked.Increment(ref _active);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_timeout);
            CancellationToken token = timeout.Token;
            IEntryIcmpFlow? upstream = null;
            try
            {
                try
                {
                    upstream = await _openFlow(
                        new IPEndPoint(flow.SourceAddress.ToIPAddress(), 0),
                        flow.DestinationAddress.ToIPAddress(),
                        token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    Interlocked.Increment(ref _cancellations);
                    throw;
                }
                catch (OperationCanceledException)
                {
                    Interlocked.Increment(ref _timeouts);
                    return null;
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref _openFailures);
                    throw;
                }
                if (upstream is null)
                {
                    Interlocked.Increment(ref _openFailures);
                    return null;
                }
                ReadOnlyMemory<byte>? reply;
                try
                {
                    reply = await upstream.EchoAsync(payload, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    Interlocked.Increment(ref _cancellations);
                    throw;
                }
                catch (OperationCanceledException)
                {
                    Interlocked.Increment(ref _timeouts);
                    return null;
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref _echoFailures);
                    throw;
                }
                if (reply is null)
                {
                    Interlocked.Increment(ref _nullReplies);
                    if (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
                        Interlocked.Increment(ref _timeouts);
                }
                else
                {
                    Interlocked.Increment(ref _replies);
                }
                return reply;
            }
            finally
            {
                if (upstream is not null)
                {
                    try
                    {
                        await upstream.DisposeAsync().ConfigureAwait(false);
                        Interlocked.Increment(ref _flowsDisposed);
                    }
                    catch (Exception)
                    {
                        Interlocked.Increment(ref _disposeFailures);
                    }
                }
            }
        }
        finally
        {
            Interlocked.Decrement(ref _active);
            _concurrency.Release();
        }
    }

    /// <summary>Returns the current adapter counters.</summary>
    public ProxyIcmpTransportSnapshot GetSnapshot() => new()
    {
        ActiveEchoes = Volatile.Read(ref _active),
        Requests = Interlocked.Read(ref _requests),
        Replies = Interlocked.Read(ref _replies),
        NullReplies = Interlocked.Read(ref _nullReplies),
        Timeouts = Interlocked.Read(ref _timeouts),
        Cancellations = Interlocked.Read(ref _cancellations),
        BusyRejected = Interlocked.Read(ref _busyRejected),
        BlockedDestinations = Interlocked.Read(ref _blockedDestinations),
        OpenFailures = Interlocked.Read(ref _openFailures),
        EchoFailures = Interlocked.Read(ref _echoFailures),
        DisposeFailures = Interlocked.Read(ref _disposeFailures),
        FlowsDisposed = Interlocked.Read(ref _flowsDisposed),
    };

    private static void ValidateFlow(FlowKey flow)
    {
        if (flow.Family is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || flow.SourceAddress.Family != flow.Family
            || flow.DestinationAddress.Family != flow.Family
            || flow.Protocol != (flow.Family == AddressFamily.InterNetwork ? 1 : 58))
        {
            throw new ArgumentException("An ICMP echo flow must carry the matching IPv4/ICMP or IPv6/ICMPv6 addresses and protocol.", nameof(flow));
        }
    }
}
