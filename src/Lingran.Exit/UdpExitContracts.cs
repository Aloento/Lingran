using System.Net;

namespace Lingran.Exit;

/// <summary>Details supplied to a UDP exit destination authorizer. Denial is the default; the server passes the authenticated association open request.</summary>
public sealed record UdpExitAuthorizationContext
{
    /// <summary>Creates an authorization context for one decoded UDP association open request.</summary>
    /// <param name="flowId">The carrier flow identifier supplied by the native UDP association transport.</param>
    /// <param name="request">The decoded numeric UDP destination.</param>
    public UdpExitAuthorizationContext(uint flowId, UdpExitRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        FlowId = flowId;
        Request = request;
    }

    /// <summary>The carrier flow identifier.</summary>
    public uint FlowId { get; }

    /// <summary>The decoded numeric UDP destination.</summary>
    public UdpExitRequest Request { get; }
}

/// <summary>Policy hook that must explicitly allow each numeric UDP destination before any connector call.</summary>
public interface IUdpExitAuthorizer
{
    /// <summary>Returns true only when the exit may open a UDP association to the supplied destination.</summary>
    /// <param name="context">The flow and destination being authorized.</param>
    /// <param name="cancellationToken">Cancels the authorization wait when the service is stopping or its authorization deadline fires.</param>
    ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default);
}

/// <summary>An explicit deny-all authorizer for callers that want a fail-closed default instance.</summary>
public sealed class DenyAllUdpExitAuthorizer : IUdpExitAuthorizer
{
    private DenyAllUdpExitAuthorizer()
    {
    }

    /// <summary>The shared deny-all authorizer.</summary>
    public static DenyAllUdpExitAuthorizer Instance { get; } = new();

    /// <inheritdoc />
    public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(false);
    }
}

/// <summary>Factory for the upstream UDP socket association used by an exit flow.</summary>
public interface IUdpExitConnector
{
    /// <summary>Creates and connects one UDP socket association for the authorized numeric destination, or throws to report failure.</summary>
    /// <param name="request">The authorized numeric UDP destination.</param>
    /// <param name="cancellationToken">Cancels the bounded connect attempt.</param>
    ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default);
}

/// <summary>The outcome of receiving one datagram from an <see cref="IUdpExitConnection"/>.</summary>
/// <param name="Length">The number of bytes placed in the caller's buffer; zero is also a valid empty datagram.</param>
/// <param name="Oversized">True when a datagram was discarded because the caller's buffer was too small; in that case Length is zero.</param>
public readonly record struct UdpExitReceiveResult(int Length, bool Oversized);

/// <summary>The connected upstream UDP association produced by an <see cref="IUdpExitConnector"/>.</summary>
public interface IUdpExitConnection : IAsyncDisposable
{
    /// <summary>The server-side socket endpoint after the OS chose the source address and port for this flow.</summary>
    EndPoint LocalEndPoint { get; }

    /// <summary>Sends one complete datagram; the implementation must not split, concatenate or retry it.</summary>
    /// <param name="datagram">The complete UDP payload to send.</param>
    /// <param name="cancellationToken">Cancels the pending send during teardown.</param>
    /// <returns>A task that completes when the datagram was handed to the operating system.</returns>
    ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default);

    /// <summary>Receives one datagram, preserving its boundary. An oversized datagram is reported via <see cref="UdpExitReceiveResult.Oversized"/> rather than as a crash.</summary>
    /// <param name="buffer">Destination for one UDP payload.</param>
    /// <param name="cancellationToken">Cancels the pending receive during teardown.</param>
    /// <returns>One datagram length, or the oversized marker.</returns>
    ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);
}
