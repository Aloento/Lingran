namespace TsubasaSharp.QuicLook;

/// <summary>RFC 9438 CUBIC congestion control for the managed QUIC connection. Windows are in bytes.</summary>
public sealed class QuicCubicCongestionController
{
    private const double Beta = 0.7;
    private const double CubicC = 0.4;
    private const int MaximumDatagramSize = 1200;
    // Loopback and LAN links can otherwise grow the window without bound and flood peer receive buffers.
    internal const ulong MaximumCongestionWindow = 4 * 1024 * 1024;
    private double _mss;
    private long _recoveryStartMs = -1;
    private double _wMaxSegments;
    private double _kSeconds;
    private long _epochStartMs;
    private ulong _windowAtEpoch;

    public QuicCubicCongestionController(int maximumDatagramSize = MaximumDatagramSize)
    {
        if (maximumDatagramSize < 1200) throw new ArgumentOutOfRangeException(nameof(maximumDatagramSize));
        _mss = maximumDatagramSize;
        CongestionWindow = (ulong)(10 * maximumDatagramSize);
        SlowStartThreshold = ulong.MaxValue;
    }

    internal void UpdateMaximumDatagramSize(int maximumDatagramSize)
    {
        if (maximumDatagramSize < 1200 || maximumDatagramSize > 65507) throw new ArgumentOutOfRangeException(nameof(maximumDatagramSize));
        _mss = maximumDatagramSize;
    }

    public ulong CongestionWindow { get; private set; }
    public ulong SlowStartThreshold { get; private set; }
    public ulong BytesInFlight { get; private set; }
    public bool InRecovery { get; private set; }

    public bool CanSend(int packetBytes) => BytesInFlight + (ulong)packetBytes <= CongestionWindow;
    public void OnPacketSent(int packetBytes) => BytesInFlight += (ulong)packetBytes;
    public void OnPacketDiscarded(int packetBytes) => SubtractInFlight(packetBytes);

    private void SubtractInFlight(int packetBytes)
    {
        BytesInFlight = BytesInFlight <= (ulong)packetBytes ? 0 : BytesInFlight - (ulong)packetBytes;
    }

    public void OnPacketAcked(int packetBytes, long nowMs)
    {
        SubtractInFlight(packetBytes);
        if (InRecovery && nowMs < _recoveryStartMs) { }
        if (InRecovery) return;
        if (CongestionWindow < SlowStartThreshold)
        {
            CongestionWindow = Math.Min(MaximumCongestionWindow, CongestionWindow + (ulong)Math.Min(packetBytes, 64 * 1024));
            return;
        }
        double nowSeconds = (nowMs - _epochStartMs) / 1000.0;
        if (nowSeconds < 0) return;
        double delta = nowSeconds - _kSeconds;
        double targetSegments = CubicC * delta * delta * delta + _wMaxSegments;
        double renoSegments = (double)_windowAtEpoch / _mss + 1.0 * packetBytes / _mss;
        double targetBytes = Math.Max(targetSegments, renoSegments) * _mss;
        if (targetBytes > CongestionWindow)
        {
            double increase = Math.Min(targetBytes - CongestionWindow, (double)packetBytes * 4.0);
            CongestionWindow = Math.Min(MaximumCongestionWindow, CongestionWindow + (ulong)Math.Max(1, increase));
        }
    }

    /// <summary>Applies the RFC 9002 retransmission-timeout response: probe one packet, collapse the window, restart slow start.</summary>
    public void OnTimeout(long nowMs)
    {
        ulong previousWindow = CongestionWindow;
        SlowStartThreshold = (ulong)Math.Max(2.0 * _mss, previousWindow * Beta);
        CongestionWindow = (ulong)(2.0 * _mss);
        InRecovery = true;
        _recoveryStartMs = nowMs;
        _wMaxSegments = previousWindow / _mss;
        _kSeconds = Math.Cbrt(_wMaxSegments * (1.0 - Beta) / CubicC);
        _epochStartMs = nowMs;
        _windowAtEpoch = CongestionWindow;
    }

    public void OnPacketLost(int packetBytes, long nowMs)
    {
        SubtractInFlight(packetBytes);
        if (InRecovery && nowMs - _recoveryStartMs < 1000) return;
        InRecovery = true;
        _recoveryStartMs = nowMs;
        ulong previousWindow = CongestionWindow;
        SlowStartThreshold = (ulong)Math.Max(2.0 * _mss, previousWindow * Beta);
        CongestionWindow = SlowStartThreshold;
        _wMaxSegments = previousWindow / _mss;
        _kSeconds = Math.Cbrt(_wMaxSegments * (1.0 - Beta) / CubicC);
        _epochStartMs = nowMs;
        _windowAtEpoch = CongestionWindow;
    }

    public void OnRecoveryTimer(long nowMs, uint rttMs)
    {
        if (InRecovery && nowMs - _recoveryStartMs >= Math.Max(1000, rttMs)) InRecovery = false;
    }
}
