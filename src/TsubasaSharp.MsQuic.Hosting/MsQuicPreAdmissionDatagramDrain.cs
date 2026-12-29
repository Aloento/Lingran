using System.Reflection;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>
/// Removes already-buffered inbound QUIC datagrams without waiting for another datagram.
/// The pinned wrapper exposes only ReceiveDatagramAsync and its ChannelReader checks a
/// cancelled token before TryRead, so a pre-cancelled token cannot drain the queue.
/// This accessor is deliberately limited to the wrapper's private bounded receive channel.
/// </summary>
internal static class MsQuicPreAdmissionDatagramDrain
{
    private static readonly FieldInfo? ReceivedDatagramsField =
        typeof(MsQuicConnection).GetField("_receivedDatagrams", BindingFlags.Instance | BindingFlags.NonPublic);

    internal static int DiscardBuffered(MsQuicConnection connection, int maximum)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentOutOfRangeException.ThrowIfLessThan(maximum, 1);
        if (ReceivedDatagramsField?.GetValue(connection) is not Channel<byte[]> channel)
        {
            throw new InvalidOperationException(
                "The pinned Meziantou.Framework.MsQuic 1.0.4 receive channel could not be inspected; refusing to admit a datagram-enabled session without discarding pre-admission datagrams.");
        }

        int count = 0;
        while (count < maximum && channel.Reader.TryRead(out _))
        {
            count++;
        }

        return count;
    }
}
