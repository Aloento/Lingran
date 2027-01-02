using Lingran.Exit;

namespace Lingran.TunnelCore;

/// <summary>Decoded open request carried by an OPEN frame: legacy TCP, enveloped TCP, UDP association or ICMP echo.</summary>
public readonly record struct TunnelFlowOpenRequest(
    TunnelFlowKind Kind,
    TcpExitRequest? Tcp,
    UdpExitRequest? Udp,
    IcmpExitRequest? Icmp);

internal static class TunnelFlowOpenPayload
{
    /// <summary>Largest valid OPEN payload: the envelope plus one IPv4/IPv6 UDP, TCP or ICMP open message.</summary>
    public const int MaxPayloadBytes = 23;

    /// <summary>Validates one OPEN payload and returns its kind and typed destination.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> open, out TunnelFlowOpenRequest request)
    {
        request = default;
        if (open.Length is < 1 or > MaxPayloadBytes) return false;
        if (!TunnelFlowOpenEnvelope.TryDecode(open, out TunnelFlowKind kind, out ReadOnlySpan<byte> payload)) return false;
        switch (kind)
        {
            case TunnelFlowKind.Tcp:
                if (!TcpExitProtocol.TryDecodeRequest(payload, out TcpExitRequest? tcp, out _) || tcp is null) return false;
                request = new TunnelFlowOpenRequest(kind, tcp, null, null);
                return true;
            case TunnelFlowKind.Udp:
                if (!UdpExitProtocol.TryDecodeClientMessage(payload, out UdpExitClientMessage? udpMessage, out _)
                    || udpMessage is not UdpExitClientMessage.Open udpOpen)
                    return false;
                request = new TunnelFlowOpenRequest(kind, null, udpOpen.Request, null);
                return true;
            case TunnelFlowKind.Icmp:
                if (!IcmpExitProtocol.TryDecodeClientMessage(payload, out IcmpExitClientMessage? icmpMessage, out _)
                    || icmpMessage is not IcmpExitClientMessage.Open icmpOpen)
                    return false;
                request = new TunnelFlowOpenRequest(kind, null, null, icmpOpen.Request);
                return true;
            default:
                return false;
        }
    }
}
