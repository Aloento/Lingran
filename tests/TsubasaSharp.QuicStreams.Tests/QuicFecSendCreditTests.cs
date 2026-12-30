namespace TsubasaSharp.QuicStreams.Tests;

public sealed class QuicFecSendCreditTests
{
    [Fact]
    public void Acquires_grant_up_to_remaining_budget_and_release_restores_capacity()
    {
        var credit = new QuicFecSendCredit(100);
        Assert.Equal(60, credit.TryAcquire(60));
        Assert.Equal(60, credit.UsedBytes);
        Assert.Equal(40, credit.TryAcquire(60));
        Assert.Equal(100, credit.UsedBytes);
        Assert.Equal(0, credit.TryAcquire(1));
        credit.Release(50);
        Assert.Equal(50, credit.UsedBytes);
        Assert.Equal(40, credit.TryAcquire(40));
        Assert.Equal(90, credit.UsedBytes);
        Assert.Equal(10, credit.TryAcquire(40));
        Assert.Equal(100, credit.UsedBytes);
        credit.Release(100);
        Assert.Equal(0, credit.UsedBytes);
    }

    [Fact]
    public void Invalid_construction_or_over_release_is_rejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicFecSendCredit(0));
        var credit = new QuicFecSendCredit(100);
        Assert.Throws<ArgumentOutOfRangeException>(() => credit.Release(-1));
        Assert.Throws<InvalidOperationException>(() => credit.Release(1));
    }

    [Fact]
    public void Concurrent_acquires_never_exceed_the_connection_budget()
    {
        var credit = new QuicFecSendCredit(100);
        Parallel.For(0, 2000, _ =>
        {
            int granted = credit.TryAcquire(7);
            if (granted == 0) return;
            Assert.True(credit.UsedBytes <= 100);
            credit.Release(granted);
        });
        Assert.Equal(0, credit.UsedBytes);
    }
}
