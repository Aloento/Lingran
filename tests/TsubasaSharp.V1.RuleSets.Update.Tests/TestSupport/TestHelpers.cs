namespace TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        RootPath = Path.Combine(Path.GetTempPath(), "TsubasaSharp-rules-update-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(RootPath);
    }

    public string RootPath { get; }

    public void Dispose()
    {
        try { Directory.Delete(RootPath, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

internal static class TestWait
{
    public static async Task UntilAsync(Func<bool> condition, string what, int timeoutMilliseconds = 15_000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMilliseconds);
        while (DateTime.UtcNow < deadline)
        {
            if (condition()) return;
            await Task.Delay(5).ConfigureAwait(false);
        }
        Assert.Fail("Timed out waiting for " + what + ".");
    }

    public static T Measured<T>(Task<T> task) => task.WaitAsync(TimeSpan.FromSeconds(20)).GetAwaiter().GetResult();
}

internal static class TestScenario
{
    public static async Task<RuleSetBundleStore> CreateStoreAsync(string rootPath, SyntheticBundle builtin)
    {
        var store = new RuleSetBundleStore(rootPath);
        await store.InitializeBuiltinAsync(builtin.Source());
        return store;
    }

    public static RuleSetUpdateService CreateService(
        RuleSetBundleStore store,
        RuleSetUpdateOptions options,
        TimeProvider timeProvider,
        LoopbackHttpsServer server,
        Random? random = null)
        => new(store, options, timeProvider, server.CreateTrustingHandler(), random ?? new Random(0xC0FFEE));
}

internal static class TestOptions
{
    public static RuleSetUpdateOptions Fast(Uri feedUri) => new()
    {
        // Tests pass the loopback root; the feed manifest lives at /manifest.json.
        FeedUri = feedUri.AbsolutePath.EndsWith("/", StringComparison.Ordinal) ? new Uri(feedUri, "manifest.json") : feedUri,
        RequestTimeout = TimeSpan.FromSeconds(5),
        Retry = new RuleSetUpdateRetryPolicy
        {
            MaxAttempts = 1,
            BaseDelay = TimeSpan.FromSeconds(1),
            MaxDelay = TimeSpan.FromSeconds(10),
            JitterFraction = 0,
        },
        Schedule = new RuleSetUpdateSchedulePolicy
        {
            CheckInterval = TimeSpan.FromHours(12),
            FailureBackoffBase = TimeSpan.FromMinutes(15),
            FailureBackoffMaximum = TimeSpan.FromHours(24),
            JitterFraction = 0,
        },
        MaxPublishedAtSkew = TimeSpan.FromDays(1),
    };
}
