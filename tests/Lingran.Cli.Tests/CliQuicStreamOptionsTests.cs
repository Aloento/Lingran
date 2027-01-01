using Lingran.Config;
using Lingran.QuicFec;
using Lingran.QuicStreams;

namespace Lingran.Cli.Tests;

public sealed class CliQuicStreamOptionsTests
{
    [Fact]
    public void Thin_client_options_default_to_bbr_for_legacy_v0_and_allow_explicit_cubic_opt_out()
    {
        QuicStreamClientOptions defaultOptions = CliCommandLine.CreateThinQuicClientOptions(
            new ClientQuicStreamConfig(), [], new QuicFecOptions(), new UdpFecOptions());
        Assert.Equal(QuicStreamProfile.LegacyV0, defaultOptions.Profile);
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr, defaultOptions.CongestionControlAlgorithm);
        Assert.Null(defaultOptions.BbrInflightGain);
        defaultOptions.Validate();

        QuicStreamClientOptions tunedOptions = CliCommandLine.CreateThinQuicClientOptions(
            new ClientQuicStreamConfig { BbrInflightGain = 1.25 }, [], new QuicFecOptions(), new UdpFecOptions());
        Assert.Equal(1.25, tunedOptions.BbrInflightGain);
        tunedOptions.Validate();

        QuicStreamClientOptions disabledOptions = CliCommandLine.CreateThinQuicClientOptions(
            new ClientQuicStreamConfig { BbrInflightGain = 0 }, [], new QuicFecOptions(), new UdpFecOptions());
        Assert.Equal(0, disabledOptions.BbrInflightGain);
        disabledOptions.Validate();

        QuicStreamClientOptions cubicOptions = CliCommandLine.CreateThinQuicClientOptions(
            new ClientQuicStreamConfig { CongestionControl = QuicStreamCongestionControl.Cubic }, [], new QuicFecOptions(), new UdpFecOptions());
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, cubicOptions.CongestionControlAlgorithm);
        cubicOptions.Validate();
    }

    [Fact]
    public void Thin_client_options_keep_http3_exit_omitted_congestion_control_cubic_and_reject_explicit_bbr()
    {
        QuicStreamClientOptions http3Options = CliCommandLine.CreateThinQuicClientOptions(
            new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit }, [], new QuicFecOptions(), new UdpFecOptions());
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, http3Options.CongestionControlAlgorithm);
        http3Options.Validate();
        Assert.Throws<ArgumentException>(() => CliCommandLine.CreateThinQuicClientOptions(
            new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, CongestionControl = QuicStreamCongestionControl.Bbr },
            [], new QuicFecOptions(), new UdpFecOptions()).Validate());
    }
}
