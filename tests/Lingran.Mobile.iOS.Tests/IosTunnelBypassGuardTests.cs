using Lingran.Mobile.iOS.Core;
using Xunit;

namespace Lingran.Mobile.iOS.Tests;

public sealed class IosTunnelBypassGuardTests
{
    [Fact]
    public void Full_capture_includes_all_networks_keeps_local_networks_in_tunnel_and_enforces_routes()
    {
        IosTunnelBypassGuard guard = IosTunnelBypassGuard.ForCapture(IosTunnelCapture.Full);

        Assert.True(guard.IncludeAllNetworks);
        Assert.False(guard.ExcludeLocalNetworks);
        Assert.True(guard.EnforceRoutes);
    }

    [Fact]
    public void Split_capture_never_claims_all_networks_and_leaves_other_protocol_defaults_untouched()
    {
        var capture = new IosTunnelCapture(IosTunnelCaptureMode.Split, [new IosTunnelRoute("10.0.0.0", 8)]);

        IosTunnelBypassGuard guard = IosTunnelBypassGuard.ForCapture(capture);

        Assert.False(guard.IncludeAllNetworks);
        Assert.Null(guard.ExcludeLocalNetworks);
        Assert.Null(guard.EnforceRoutes);
    }

    [Fact]
    public void Null_capture_is_rejected()
    {
        Assert.Throws<ArgumentNullException>(() => IosTunnelBypassGuard.ForCapture(null!));
    }
}
