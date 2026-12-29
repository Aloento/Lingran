using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using Meziantou.Framework.MsQuic;
using Meziantou.Framework.MsQuic.Interop;

namespace TsubasaSharp.MsQuic.Tests;

public sealed class MsQuicReceiveWindowUnitTests
{
    // PeerBidiStreamCount | PeerUnidiStreamCount | DatagramReceiveEnabled = the wrapper's pre-existing default flags.
    private const ulong DefaultFlags = 0x080C0000UL;
    private const ulong StreamWindowFlag = 0x40UL;
    private const ulong StreamBufferFlag = 0x80UL;
    private const ulong ConnectionWindowFlag = 0x100UL;
    private const ulong CongestionAlgorithmFlag = 0x20000UL;

    private static MsQuicClientConnectionOptions CreateClientOptions() => new()
    {
        RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, 4433),
        ClientAuthenticationOptions = new SslClientAuthenticationOptions
        {
            ApplicationProtocols = [new SslApplicationProtocol("ts1")],
        },
    };

    [Fact]
    public void QuicSettings_pins_the_native_receive_window_field_offsets()
    {
        Assert.Equal(144, Marshal.SizeOf<QuicSettings>());
        Assert.Equal(48, (int)Marshal.OffsetOf<QuicSettings>(nameof(QuicSettings.StreamRecvWindowDefault)));
        Assert.Equal(52, (int)Marshal.OffsetOf<QuicSettings>(nameof(QuicSettings.StreamRecvBufferDefault)));
        Assert.Equal(56, (int)Marshal.OffsetOf<QuicSettings>(nameof(QuicSettings.ConnFlowControlWindow)));
        Assert.Equal(StreamWindowFlag, QuicSettings.IsSetStreamRecvWindowDefault);
        Assert.Equal(StreamBufferFlag, QuicSettings.IsSetStreamRecvBufferDefault);
        Assert.Equal(ConnectionWindowFlag, QuicSettings.IsSetConnFlowControlWindow);
    }

    [Fact]
    public void CreateSettings_without_window_options_keeps_the_existing_wrapper_default_flags()
    {
        MsQuicClientConnectionOptions options = CreateClientOptions();

        QuicSettings settings = MsQuicConfiguration.CreateSettings(options);

        Assert.Equal(DefaultFlags, settings.IsSetFlags);
        Assert.Equal(0UL, settings.IsSetFlags & (StreamWindowFlag | StreamBufferFlag | ConnectionWindowFlag | CongestionAlgorithmFlag));
        Assert.Equal(0u, settings.StreamRecvWindowDefault);
        Assert.Equal(0u, settings.StreamRecvBufferDefault);
        Assert.Equal(0u, settings.ConnFlowControlWindow);
        Assert.Equal(0u, settings.CongestionControlAlgorithm);
    }

    [Fact]
    public void CreateSettings_sets_all_three_receive_window_flags_and_values()
    {
        MsQuicClientConnectionOptions options = CreateClientOptions();
        options.StreamReceiveWindowBytes = 8 * 1024 * 1024;
        options.StreamReceiveBufferBytes = 64 * 1024;
        options.ConnectionFlowControlWindowBytes = 32 * 1024 * 1024;

        QuicSettings settings = MsQuicConfiguration.CreateSettings(options);

        Assert.Equal(DefaultFlags | StreamWindowFlag | StreamBufferFlag | ConnectionWindowFlag, settings.IsSetFlags);
        Assert.Equal(8u * 1024 * 1024, settings.StreamRecvWindowDefault);
        Assert.Equal(64u * 1024, settings.StreamRecvBufferDefault);
        Assert.Equal(32u * 1024 * 1024, settings.ConnFlowControlWindow);
    }

    [Theory]
    [InlineData(MsQuicCongestionControlAlgorithm.Default, false, 0)]
    [InlineData(MsQuicCongestionControlAlgorithm.Cubic, true, 0)]
    [InlineData(MsQuicCongestionControlAlgorithm.Bbr, true, 1)]
    public void CreateSettings_maps_congestion_control_algorithm(MsQuicCongestionControlAlgorithm algorithm, bool flagExpected, int valueExpected)
    {
        MsQuicClientConnectionOptions options = CreateClientOptions();
        options.CongestionControlAlgorithm = algorithm;

        QuicSettings settings = MsQuicConfiguration.CreateSettings(options);

        Assert.Equal(flagExpected, (settings.IsSetFlags & CongestionAlgorithmFlag) != 0);
        Assert.Equal((ushort)valueExpected, settings.CongestionControlAlgorithm);
    }

    [Fact]
    public void Default_settings_leave_every_new_quic_flag_unset()
    {
        var options = new MsQuicClientConnectionOptions();

        Assert.Null(options.StreamReceiveWindowBytes);
        Assert.Null(options.StreamReceiveBufferBytes);
        Assert.Null(options.ConnectionFlowControlWindowBytes);
        Assert.Equal(MsQuicCongestionControlAlgorithm.Default, options.CongestionControlAlgorithm);
    }

    [Theory]
    [InlineData(4096, 4096, 4096)]
    [InlineData(8192, 65537, 8192)]
    [InlineData(64 * 1024 * 1024, 16 * 1024 * 1024, 256 * 1024 * 1024)]
    public void Receive_window_limits_accept_boundaries_and_in_range_buffers(int streamWindow, int streamBuffer, int connectionWindow)
    {
        Assert.Null(Record.Exception(() => MsQuicReceiveWindowLimits.Validate(streamWindow, streamBuffer, connectionWindow)));
    }

    [Fact]
    public void Receive_window_limits_accept_all_unset()
    {
        Assert.Null(Record.Exception(() => MsQuicReceiveWindowLimits.Validate(null, null, null)));
    }

    [Fact]
    public void Receive_window_limits_reject_invalid_stream_window()
    {
        foreach (int invalid in new[] { 0, -1, 2048, 4095, 4096 + 1, 6000, 64 * 1024 * 1024 * 2 })
        {
            ArgumentOutOfRangeException ex = Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicReceiveWindowLimits.Validate(invalid, null, null));
            Assert.Equal("streamReceiveWindowBytes", ex.ParamName);
        }
    }

    [Fact]
    public void Receive_window_limits_reject_invalid_stream_buffer()
    {
        foreach (int invalid in new[] { 0, -1, 4095, 16 * 1024 * 1024 + 1 })
        {
            ArgumentOutOfRangeException ex = Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicReceiveWindowLimits.Validate(null, invalid, null));
            Assert.Equal("streamReceiveBufferBytes", ex.ParamName);
        }
    }

    [Fact]
    public void Receive_window_limits_reject_invalid_connection_window()
    {
        foreach (int invalid in new[] { 0, -1, 2048, 4095, 4096 + 1, 6000, 256 * 1024 * 1024 * 2 })
        {
            ArgumentOutOfRangeException ex = Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicReceiveWindowLimits.Validate(null, null, invalid));
            Assert.Equal("connectionFlowControlWindowBytes", ex.ParamName);
        }
    }

    [Fact]
    public void Connection_options_validate_applies_receive_window_limits()
    {
        MsQuicClientConnectionOptions options = CreateClientOptions();
        options.StreamReceiveWindowBytes = 6000;
        ArgumentOutOfRangeException streamWindow = Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicConnectionOptions.Validate(options));
        Assert.Equal("streamReceiveWindowBytes", streamWindow.ParamName);

        options = CreateClientOptions();
        options.StreamReceiveBufferBytes = 4095;
        ArgumentOutOfRangeException streamBuffer = Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicConnectionOptions.Validate(options));
        Assert.Equal("streamReceiveBufferBytes", streamBuffer.ParamName);

        options = CreateClientOptions();
        options.ConnectionFlowControlWindowBytes = 6000;
        ArgumentOutOfRangeException connectionWindow = Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicConnectionOptions.Validate(options));
        Assert.Equal("connectionFlowControlWindowBytes", connectionWindow.ParamName);

        options = CreateClientOptions();
        options.StreamReceiveWindowBytes = 8 * 1024 * 1024;
        options.StreamReceiveBufferBytes = 64 * 1024;
        options.ConnectionFlowControlWindowBytes = 32 * 1024 * 1024;
        options.CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Bbr;
        Assert.Null(Record.Exception(() => MsQuicConnectionOptions.Validate(options)));
    }

    [Fact]
    public void Statistics_snapshot_copies_every_wrapper_field_and_timestamp()
    {
        var capturedAt = new DateTimeOffset(2026, 12, 29, 12, 0, 0, TimeSpan.Zero);
        var statistics = new MsQuicConnectionStatistics
        {
            SmoothedRoundTripTime = TimeSpan.FromMicroseconds(1234),
            MinRoundTripTime = TimeSpan.FromMicroseconds(1000),
            MaxRoundTripTime = TimeSpan.FromMicroseconds(2000),
            RoundTripTimeVariation = TimeSpan.FromMicroseconds(50),
            PathMtu = 1200,
            BytesSent = 10,
            PacketsSent = 11,
            StreamBytesSent = 12,
            BytesReceived = 13,
            PacketsReceived = 14,
            StreamBytesReceived = 15,
            PacketsLost = 16,
            PacketsDropped = 17,
            CongestionEvents = 18,
            CongestionWindow = 19,
        };

        MsQuicConnectionStatisticsSnapshot snapshot = MsQuicConnectionStatisticsSnapshot.Capture(statistics, 42, capturedAt);

        Assert.Equal(42, snapshot.ConnectionId);
        Assert.Equal(capturedAt, snapshot.CapturedAt);
        Assert.Equal(statistics.SmoothedRoundTripTime, snapshot.SmoothedRoundTripTime);
        Assert.Equal(statistics.MinRoundTripTime, snapshot.MinRoundTripTime);
        Assert.Equal(statistics.MaxRoundTripTime, snapshot.MaxRoundTripTime);
        Assert.Equal(statistics.RoundTripTimeVariation, snapshot.RoundTripTimeVariation);
        Assert.Equal(statistics.PathMtu, snapshot.PathMtu);
        Assert.Equal(statistics.BytesSent, snapshot.BytesSent);
        Assert.Equal(statistics.PacketsSent, snapshot.PacketsSent);
        Assert.Equal(statistics.StreamBytesSent, snapshot.StreamBytesSent);
        Assert.Equal(statistics.BytesReceived, snapshot.BytesReceived);
        Assert.Equal(statistics.PacketsReceived, snapshot.PacketsReceived);
        Assert.Equal(statistics.StreamBytesReceived, snapshot.StreamBytesReceived);
        Assert.Equal(statistics.PacketsLost, snapshot.PacketsLost);
        Assert.Equal(statistics.PacketsDropped, snapshot.PacketsDropped);
        Assert.Equal(statistics.CongestionEvents, snapshot.CongestionEvents);
        Assert.Equal(statistics.CongestionWindow, snapshot.CongestionWindow);

        var before = DateTimeOffset.UtcNow;
        MsQuicConnectionStatisticsSnapshot untagged = MsQuicConnectionStatisticsSnapshot.Capture(statistics);
        Assert.Null(untagged.ConnectionId);
        Assert.True(untagged.CapturedAt >= before);
    }
}
