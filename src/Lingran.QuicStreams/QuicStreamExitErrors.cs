using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.QuicStreams;

/// <summary>Maps TcpExitStatus values to Entry dispatch failures exactly like the Lingran TCP exit path.</summary>
internal static class QuicStreamExitErrors
{
    internal static EntryFlowDispatchException Map(TcpExitStatus status) => status switch
    {
        TcpExitStatus.Denied => new EntryFlowDispatchException(
            EntryFlowFailure.Denied, "The selected exit denied this TCP destination."),
        TcpExitStatus.ConnectionRefused => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The exit could not connect to the TCP destination because the connection was refused."),
        TcpExitStatus.Timeout => new EntryFlowDispatchException(
            EntryFlowFailure.Timeout, "The exit timed out while connecting to the TCP destination."),
        TcpExitStatus.ConnectFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The exit could not connect to the TCP destination."),
        TcpExitStatus.LimitExceeded => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The exit cannot admit this TCP flow right now."),
        TcpExitStatus.InvalidRequest => new EntryFlowDispatchException(
            EntryFlowFailure.InvalidTarget, "The exit rejected this TCP destination as invalid."),
        TcpExitStatus.Unavailable => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The exit is not available for this TCP flow."),
        _ => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The exit returned an unsupported TCP exit status."),
    };
}
