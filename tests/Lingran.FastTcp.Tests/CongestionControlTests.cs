namespace Lingran.FastTcp.Tests;

public sealed class CongestionControlTests
{
    [Fact]
    public void Reno_SlowStartAvoidanceLossAndTimeout()
    {
        RenoCongestionControl reno = new(mssBytes: 1000, initialCwndSegments: 10, maxCwndBytes: 10_000_000);
        Assert.Equal(10_000, reno.CwndBytes);
        reno.OnAck(1000, 50, 0, false);
        Assert.Equal(11_000, reno.CwndBytes);
        reno.OnLoss(100, flightBytes: 22_000, inRecovery: false);
        Assert.Equal(11_000, reno.SsthreshBytes);
        Assert.Equal(11_000, reno.CwndBytes);
        // In recovery, ACKs must not grow cwnd.
        reno.OnAck(5000, 50, 110, true);
        Assert.Equal(11_000, reno.CwndBytes);
        // Once ssthresh is below cwnd, additive increase adds about MSS^2/cwnd per acked byte.
        reno.OnAck(1000, 50, 120, false);
        Assert.Equal(11_090, reno.CwndBytes);
        reno.OnTimeout(200, flightBytes: 20_000);
        Assert.Equal(10_000, reno.SsthreshBytes);
        Assert.Equal(1000, reno.CwndBytes);
    }

    [Fact]
    public void Cubic_SlowStartLossAndRecoveryGrowth()
    {
        CubicCongestionControl cubic = new(mssBytes: 1000, initialCwndSegments: 10, maxCwndBytes: 10_000_000);
        Assert.Equal("cubic", cubic.Name);
        for (int i = 0; i < 10; i++)
        {
            cubic.OnAck(1000, 50, i * 10, false);
        }

        Assert.Equal(20_000, cubic.CwndBytes);
        long beforeLoss = cubic.CwndBytes;
        cubic.OnLoss(1000, flightBytes: beforeLoss, inRecovery: false);
        Assert.Equal(14_000, cubic.CwndBytes);
        Assert.Equal(14_000, cubic.SsthreshBytes);
        Assert.True(cubic.CwndBytes < beforeLoss);

        cubic.OnAck(10_000, 50, 1500, true);
        Assert.Equal(14_000, cubic.CwndBytes);
        cubic.OnRecoveryExit(1100);
        for (int i = 0; i < 50; i++)
        {
            cubic.OnAck(1000, 50, 1100 + (i * 50), false);
        }

        Assert.True(cubic.CwndBytes > 14_000, "CUBIC must grow after recovery.");
        Assert.True(cubic.CwndBytes <= 10_000_000);

        CubicCongestionControl timeoutCubic = new(mssBytes: 1000, initialCwndSegments: 10, maxCwndBytes: 10_000_000);
        for (int i = 0; i < 10; i++)
        {
            timeoutCubic.OnAck(1000, 50, i * 10, false);
        }

        timeoutCubic.OnLoss(0, flightBytes: 20_000, inRecovery: false);
        Assert.Equal(14_000, timeoutCubic.CwndBytes);
        timeoutCubic.OnTimeout(5000, flightBytes: 14_000);
        Assert.Equal(1000, timeoutCubic.CwndBytes);
        Assert.Equal(9_800, timeoutCubic.SsthreshBytes);
    }

    [Fact]
    public void Unbounded_RequiresExplicitOptIn_AndNeverBacksOff()
    {
        FastTcpOptions rejected = new() { CongestionControl = FastTcpCongestionControl.Unbounded };
        Assert.Throws<InvalidOperationException>(() => rejected.Validate());
        FastTcpOptions allowed = new()
        {
            CongestionControl = FastTcpCongestionControl.Unbounded,
            AllowUnboundedNegativeControl = true,
        };
        allowed.Validate();
        IFastTcpCongestionControl controller = FastTcpCongestionControlFactory.Create(allowed, 4_000_000);
        long before = controller.CwndBytes;
        controller.OnLoss(0, 1_000_000, false);
        controller.OnTimeout(100, 1_000_000);
        controller.OnAck(10_000, 20, 200, false);
        Assert.Equal(before, controller.CwndBytes);
        Assert.Equal(4_000_000, controller.CwndBytes);
    }

    [Fact]
    public void Options_Validation_RejectsInvalidValues()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new FastTcpOptions { MssBytes = 100 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new FastTcpOptions { ReceiveBufferBytes = 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new FastTcpOptions { SendBufferBytes = 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new FastTcpOptions { InitialRtoMs = 50, MinRtoMs = 100 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new FastTcpOptions { TimerPeriodMs = 0 }.Validate());
    }
}
