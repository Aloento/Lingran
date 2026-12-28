using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.HttpLane.Hosting;

internal static class CarrierClosureMap
{
    public static Ts1CarrierClosure FromLane(HttpLaneClosure closure) => closure.Reason switch
    {
        HttpLaneCloseReason.Completed => new(Ts1CarrierCloseReason.PeerClose, "The HTTP lane ended both frame sequences normally."),
        HttpLaneCloseReason.ProtocolError => new(Ts1CarrierCloseReason.ProtocolError, "The HTTP lane rejected a malformed frame envelope."),
        HttpLaneCloseReason.CallbackError => new(Ts1CarrierCloseReason.ProtocolError, "An HTTP lane callback failed; the lane was closed."),
        HttpLaneCloseReason.LocalAbort => new(Ts1CarrierCloseReason.LocalClose, "The local owner aborted the HTTP lane."),
        HttpLaneCloseReason.Disposed => new(Ts1CarrierCloseReason.LocalClose, "The local owner disposed the HTTP lane."),
        HttpLaneCloseReason.Canceled => new(Ts1CarrierCloseReason.TransportFailure, "The HTTP lane transport was canceled."),
        HttpLaneCloseReason.TransportError => new(Ts1CarrierCloseReason.TransportFailure, "The HTTP lane transport failed."),
        HttpLaneCloseReason.TokenInvalidated => new(Ts1CarrierCloseReason.AuthenticationFailed, "The HTTP lane credential was revoked, rotated, device-revoked or expired."),
        _ => new(Ts1CarrierCloseReason.Unknown, "The HTTP lane closed with an unknown reason."),
    };
}
