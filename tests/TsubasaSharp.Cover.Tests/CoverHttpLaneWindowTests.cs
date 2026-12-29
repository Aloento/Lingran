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

        Assert.Equal(16 * 1024 * 1024, kestrel.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(64 * 1024 * 1024, kestrel.Limits.Http2.InitialConnectionWindowSize);
    }
}
