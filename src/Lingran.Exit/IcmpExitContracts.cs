using System.Net;

namespace Lingran.Exit;

/// <summary>Details supplied to an ICMP echo exit authorizer. Denial is the default.</summary>
public sealed record IcmpExitAuthorizationContext
{
    /// <summary>Creates an authorization context for one decoded echo open request.</summary>
    /// <param name="flowId">The carrier flow identifier.</param>
    /// <param name="request">The decoded numeric echo destination.</param>
    public IcmpExitAuthorizationContext(uint flowId, IcmpExitRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        FlowId = flowId;
        Request = request;
    }

    /// <summary>The carrier flow identifier.</summary>
    public uint FlowId { get; }

    /// <summary>The decoded numeric echo destination.</summary>
    public IcmpExitRequest Request { get; }
}

/// <summary>Policy hook that must explicitly allow each numeric echo destination before any connector call.</summary>
public interface IIcmpExitAuthorizer
{
    /// <summary>Returns true only when the exit may open an echo flow to the supplied destination.</summary>
    /// <param name="context">The flow and destination being authorized.</param>
    /// <param name="cancellationToken">Cancels the authorization wait.</param>
    ValueTask<bool> AuthorizeAsync(IcmpExitAuthorizationContext context, CancellationToken cancellationToken = default);
}

/// <summary>Fail-closed authorizer used when no ICMP policy is configured.</summary>
public sealed class DenyAllIcmpExitAuthorizer : IIcmpExitAuthorizer
{
    private DenyAllIcmpExitAuthorizer() { }

    /// <summary>The shared deny-all authorizer.</summary>
    public static DenyAllIcmpExitAuthorizer Instance { get; } = new();

    /// <inheritdoc />
    public ValueTask<bool> AuthorizeAsync(IcmpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(false);
    }
}

/// <summary>Result of one echo attempt.</summary>
/// <param name="Received">True when a matching reply arrived before the deadline.</param>
/// <param name="Payload">The reply payload when received; otherwise empty.</param>
public readonly record struct IcmpEchoReply(bool Received, ReadOnlyMemory<byte> Payload);

/// <summary>A connected echo exit bound to one ICMP or ICMPv6 destination.</summary>
public interface IIcmpExitConnection : IAsyncDisposable
{
    /// <summary>Sends one echo request payload and waits for the matching reply or connector timeout.</summary>
    /// <param name="payload">Echo data without the eight-byte echo header.</param>
    /// <param name="cancellationToken">Cancels the pending echo.</param>
    ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default);
}

/// <summary>Factory for the upstream ICMP echo connection used by an exit flow.</summary>
public interface IIcmpExitConnector
{
    /// <summary>Creates one echo connection for the authorized numeric destination.</summary>
    /// <param name="request">The authorized numeric destination.</param>
    /// <param name="cancellationToken">Cancels the bounded connect attempt.</param>
    ValueTask<IIcmpExitConnection> ConnectAsync(IcmpExitRequest request, CancellationToken cancellationToken = default);
}
