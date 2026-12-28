namespace TsubasaSharp.V1.Diagnostics.Tests;

public sealed class DiagnosticReportStoreTests
{
    [Fact]
    public void Store_DoesNotPersistUntilExplicitlyRetained()
    {
        var clock = new ManualTimeProvider(TestData.Start);
        var store = new DiagnosticReportStore(clock);
        var report = TestData.SampleReport();

        Assert.Equal(0, store.Count);
        Assert.False(store.TryGet(report.ReportId, out var missing));
        Assert.Null(missing);
        Assert.Empty(store.List());

        store.Retain(report, TimeSpan.FromMinutes(1));
        Assert.Equal(1, store.Count);
        Assert.True(store.TryGet(report.ReportId, out var stored));
        Assert.Same(report, stored);
        Assert.Same(report, Assert.Single(store.List()));
    }

    [Fact]
    public void Store_ExpiresRetainedReportAtDeadline()
    {
        var clock = new ManualTimeProvider(TestData.Start);
        var store = new DiagnosticReportStore(clock);
        var report = TestData.SampleReport();
        store.Retain(report, TimeSpan.FromMinutes(1));

        clock.Advance(TimeSpan.FromSeconds(59));
        Assert.True(store.TryGet(report.ReportId, out _));

        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.False(store.TryGet(report.ReportId, out var expired));
        Assert.Null(expired);
        Assert.Equal(0, store.Count);
        Assert.Empty(store.List());
    }

    [Fact]
    public void Store_PurgeExpiredCountsWithoutPriorLookup()
    {
        var clock = new ManualTimeProvider(TestData.Start);
        var store = new DiagnosticReportStore(clock);
        store.Retain(TestData.SampleReport("report-one"), TimeSpan.FromMinutes(1));
        store.Retain(TestData.SampleReport("report-two"), TimeSpan.FromMinutes(2));

        clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(1, store.PurgeExpired());
        Assert.Equal(1, store.Count);
        Assert.Equal(0, store.PurgeExpired());
        Assert.False(store.TryGet("report-one", out _));
        Assert.True(store.TryGet("report-two", out _));
    }

    [Fact]
    public void Store_RetainReplacesSameReportAndRenewsExpiry()
    {
        var clock = new ManualTimeProvider(TestData.Start);
        var store = new DiagnosticReportStore(clock);
        var report = TestData.SampleReport();
        store.Retain(report, TimeSpan.FromMinutes(1));

        clock.Advance(TimeSpan.FromSeconds(40));
        store.Retain(report, TimeSpan.FromMinutes(1));
        clock.Advance(TimeSpan.FromSeconds(30));

        Assert.Equal(1, store.Count);
        Assert.True(store.TryGet(report.ReportId, out _));
    }

    [Fact]
    public void Store_RejectsRetentionOutsideAllowedRange()
    {
        var store = new DiagnosticReportStore(new ManualTimeProvider(TestData.Start));
        var report = TestData.SampleReport();

        Assert.Throws<ArgumentOutOfRangeException>(() => store.Retain(report, TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => store.Retain(report, TimeSpan.FromSeconds(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => store.Retain(report, DiagnosticReportStore.MaxRetention + TimeSpan.FromTicks(1)));

        store.Retain(report, DiagnosticReportStore.MaxRetention);
        Assert.Equal(1, store.Count);
    }

    [Fact]
    public void Store_ClearAllAndRemoveDeleteRetainedReports()
    {
        var clock = new ManualTimeProvider(TestData.Start);
        var store = new DiagnosticReportStore(clock);
        store.Retain(TestData.SampleReport("report-one"), TimeSpan.FromMinutes(1));
        store.Retain(TestData.SampleReport("report-two"), TimeSpan.FromMinutes(1));

        Assert.True(store.Remove("report-one"));
        Assert.False(store.Remove("report-one"));
        Assert.Equal(1, store.Count);

        Assert.Equal(1, store.ClearAll());
        Assert.Equal(0, store.Count);
        Assert.Empty(store.List());
        Assert.Equal(0, store.ClearAll());
    }

    [Fact]
    public void Store_CapsRetainedEntriesAndEvictsEarliestExpiry()
    {
        var clock = new ManualTimeProvider(TestData.Start);
        var store = new DiagnosticReportStore(clock);
        for (var i = 0; i <= DiagnosticReportStore.MaxEntries; i++)
        {
            store.Retain(TestData.SampleReport($"report-{i:D2}"), TimeSpan.FromMinutes(1));
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(DiagnosticReportStore.MaxEntries, store.Count);
        Assert.False(store.TryGet("report-00", out _));
        Assert.True(store.TryGet("report-01", out _));
        Assert.True(store.TryGet($"report-{DiagnosticReportStore.MaxEntries:D2}", out _));
    }
}
