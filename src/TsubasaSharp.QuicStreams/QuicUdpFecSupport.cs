using Meziantou.Framework.MsQuic;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>Shared runtime helpers for QUIC-UDP-FEC/1 flows.</summary>
internal static class QuicUdpFecSupport
{
    /// <summary>Hard bound on unconsumed expired-tag quarantine entries retained per connection.</summary>
    internal const int MaxUdpFecQuarantineEntries = 4096;

    /// <summary>Removes every expired flow-tag quarantine entry. Callers must hold the connection's tag gate.</summary>
    internal static void PruneUdpFecQuarantine(Dictionary<uint, long> quarantine, long now)
    {
        if (quarantine.Count == 0) return;
        List<uint>? expired = null;
        foreach (KeyValuePair<uint, long> entry in quarantine)
        {
            if (entry.Value <= now) (expired ??= []).Add(entry.Key);
        }
        if (expired is null) return;
        foreach (uint tag in expired) quarantine.Remove(tag);
    }

    /// <summary>Returns the connection's smoothed RTT in whole milliseconds clamped to the wire range 0..65535.</summary>
    internal static int GetSrtMs(MsQuicConnection connection)
    {
        try
        {
            double milliseconds = connection.GetStatistics().SmoothedRoundTripTime.TotalMilliseconds;
            if (double.IsNaN(milliseconds) || double.IsInfinity(milliseconds)) return 0;
            return (int)Math.Clamp(Math.Round(milliseconds), 0, 65535);
        }
        catch (Exception)
        {
            return 0;
        }
    }

    /// <summary>Maximum UDP payload that fits the four-byte PLAIN header under the negotiated DATAGRAM size and configured limit.</summary>
    internal static int GetMaxPlainPayload(int maxDatagramSendSize, int configuredMaxPayload)
    {
        int transport = Math.Max(0, Math.Min(UdpFecProtocol.MaxPlainPayloadBytes, maxDatagramSendSize - UdpFecProtocol.PlainHeaderLength));
        return Math.Min(configuredMaxPayload, transport);
    }
}
