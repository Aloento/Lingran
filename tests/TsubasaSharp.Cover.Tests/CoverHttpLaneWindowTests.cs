using Microsoft.AspNetCore.Server.Kestrel.Core;
using Xunit;

namespace TsubasaSharp.Cover.Tests;

public sealed class CoverHttpLaneWindowTests
{
    [Fact]
    public void ConfigureKestrel_SizesHttp2WindowsForAuthenticatedLanes()
    {
        var kestrel = new KestrelServerOptions();

        CoverServer.ConfigureHttpLaneHttp2Windows(kestrel);

        Assert.Equal(32 * 1024 * 1024, kestrel.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(64 * 1024 * 1024, kestrel.Limits.Http2.InitialConnectionWindowSize);
    }

    [Fact]
    public void CoverOnlyConfiguration_KeepsNormalKestrelFlowControlWindows()
    {
        var kestrel = new KestrelServerOptions();
        var defaultStreamWindow = kestrel.Limits.Http2.InitialStreamWindowSize;
        var defaultConnectionWindow = kestrel.Limits.Http2.InitialConnectionWindowSize;

        CoverServer.ConfigureHttp2WindowTuning(new CoverServerOptions(), kestrel);

        Assert.False(new CoverServerOptions().EnableHttpLaneHttp2Tuning);
        Assert.Equal(defaultStreamWindow, kestrel.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(defaultConnectionWindow, kestrel.Limits.Http2.InitialConnectionWindowSize);
        Assert.True(defaultStreamWindow < 16 * 1024 * 1024);
        Assert.True(defaultConnectionWindow < 64 * 1024 * 1024);
    }

    [Fact]
    public void ExplicitHttpLaneOptIn_EnlargesTheWindows()
    {
        var kestrel = new KestrelServerOptions();

        CoverServer.ConfigureHttp2WindowTuning(new CoverServerOptions { EnableHttpLaneHttp2Tuning = true }, kestrel);

        Assert.Equal(32 * 1024 * 1024, kestrel.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(64 * 1024 * 1024, kestrel.Limits.Http2.InitialConnectionWindowSize);
    }

    [Fact]
    public void OptInIsPerConfigurationAndDoesNotLeakIntoACoverOnlyListener()
    {
        var laneListener = new KestrelServerOptions();
        CoverServer.ConfigureHttp2WindowTuning(new CoverServerOptions { EnableHttpLaneHttp2Tuning = true }, laneListener);
        Assert.Equal(32 * 1024 * 1024, laneListener.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(64 * 1024 * 1024, laneListener.Limits.Http2.InitialConnectionWindowSize);

        var coverOnly = new KestrelServerOptions();
        var defaultStreamWindow = coverOnly.Limits.Http2.InitialStreamWindowSize;
        var defaultConnectionWindow = coverOnly.Limits.Http2.InitialConnectionWindowSize;
        CoverServer.ConfigureHttp2WindowTuning(new CoverServerOptions(), coverOnly);

        Assert.Equal(defaultStreamWindow, coverOnly.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(defaultConnectionWindow, coverOnly.Limits.Http2.InitialConnectionWindowSize);
        Assert.NotEqual(32 * 1024 * 1024, defaultStreamWindow);
        Assert.NotEqual(64 * 1024 * 1024, defaultConnectionWindow);
    }
}
