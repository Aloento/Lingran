using System.Net.Http;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

namespace TsubasaSharp.V1.RuleSets.Update.Tests;

public sealed class TransportTests
{
    private static async Task HangUntilAbortedAsync(HttpContext context)
    {
        try { await Task.Delay(Timeout.InfiniteTimeSpan, context.RequestAborted); }
        catch (OperationCanceledException) { }
    }

    [Fact]
    public async Task PublicConstructor_UsesPlatformTls_AndRejectsLoopbackSelfSignedCertificate()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = new RuleSetUpdateService(store, TestOptions.Fast(server.BaseUri), clock);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.TlsValidationFailed);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Empty(server.Requests);
        Assert.Equal(RuleSetPublisherAuthentication.TlsOnly, service.PublisherAuthentication);
    }

    [Fact]
    public async Task SameOriginHttpsRedirects_AreFollowed_ForManifestAndSetRequests()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        Func<HttpContext, Task> feed = TestHttp.StaticFeed(candidate);
        server.Handler = async context =>
        {
            string path = context.Request.Path.Value ?? "";
            if (path == "/manifest.json")
            {
                context.Response.Redirect("/moved/manifest.json", permanent: false);
                return;
            }
            if (path == "/moved/manifest.json")
            {
                await TestHttp.WriteBytesAsync(context, candidate.ManifestJson);
                return;
            }
            if (path == "/airlane-cn.srs")
            {
                context.Response.Redirect("/mirror/airlane-cn.srs", permanent: false);
                return;
            }
            if (path == "/mirror/airlane-cn.srs")
            {
                await TestHttp.WriteBytesAsync(context, candidate.Sets["airlane-cn"], contentType: "application/octet-stream");
                return;
            }
            await feed(context);
        };
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Updated(result);
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Equal(19, server.Requests.Count); // two manifest hops, two cn hops, fifteen direct sets
        Assert.Equal(2, server.Requests.Count(r => r.PathAndQuery == "/manifest.json" || r.PathAndQuery == "/moved/manifest.json"));
        Assert.Equal(17, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal))); // 16 logical set downloads plus the airlane-cn redirect hop
        Assert.Equal(2, server.Requests.Count(r => r.PathAndQuery is "/airlane-cn.srs" or "/mirror/airlane-cn.srs"));
        Assert.All(server.Requests, request => Assert.Equal("GET", request.Method));
    }

    [Fact]
    public async Task CrossOriginPlainHttpAndUserInfoRedirects_AreRejectedAndNeverContacted()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        await using var other = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);
        string httpsFeed = new Uri(server.BaseUri, "manifest.json").AbsoluteUri;

        server.Handler = context =>
        {
            context.Response.Redirect(new Uri(other.BaseUri, "manifest.json").AbsoluteUri, permanent: false);
            return Task.CompletedTask;
        };
        RuleSetUpdateResult crossOrigin = await service.CheckAndApplyAsync(CancellationToken.None);
        TestAssert.Failed(crossOrigin, RuleSetUpdateReason.RedirectRejected);
        Assert.Empty(other.Requests);

        var plain = new UriBuilder(httpsFeed) { Scheme = "http" };
        server.Handler = context =>
        {
            context.Response.Redirect(plain.Uri.AbsoluteUri, permanent: false);
            return Task.CompletedTask;
        };
        RuleSetUpdateResult downgrade = await service.CheckAndApplyAsync(CancellationToken.None);
        TestAssert.Failed(downgrade, RuleSetUpdateReason.RedirectRejected);

        var credentials = new UriBuilder(httpsFeed) { UserName = "not-a-real-user", Password = "not-a-real-password" };
        server.Handler = context =>
        {
            context.Response.Redirect(credentials.Uri.AbsoluteUri, permanent: false);
            return Task.CompletedTask;
        };
        RuleSetUpdateResult userInfo = await service.CheckAndApplyAsync(CancellationToken.None);
        TestAssert.Failed(userInfo, RuleSetUpdateReason.RedirectRejected);

        Assert.Empty(other.Requests);
        Assert.Equal(3, server.Requests.Count); // only the three redirecting manifest responses; targets were never requested
        Assert.DoesNotContain(server.Requests, request => request.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal));
        Assert.Equal(1, store.State.Current!.BundleVersion);
    }

    [Fact]
    public async Task RedirectLoop_StopsAtConfiguredMaximum()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(context =>
        {
            context.Response.Redirect("/manifest.json", permanent: false);
            return Task.CompletedTask;
        });
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri) with { MaxRedirects = 2 };
        using var service = TestScenario.CreateService(store, options, clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.TooManyRedirects);
        Assert.Equal(302, result.HttpStatusCode);
        Assert.Equal(3, server.Requests.Count); // initial plus two allowed redirect hops, then refused
        Assert.Equal(1, store.State.Current!.BundleVersion);
    }

    [Fact]
    public async Task OversizedManifestAndOversizedSet_AreRejectedBeforeActivation()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri);

        using (var tiny = TestScenario.CreateService(store, options with { MaxManifestBytes = 16 }, clock, server))
        {
            RuleSetUpdateResult result = await tiny.CheckAndApplyAsync(CancellationToken.None);
            TestAssert.Failed(result, RuleSetUpdateReason.ResponseTooLarge);
            Assert.Single(server.Requests);
            Assert.Equal(1, store.State.Current!.BundleVersion);
        }

        Func<HttpContext, Task> feed = TestHttp.StaticFeed(candidate);
        byte[] cn = candidate.Sets["airlane-cn"];
        byte[] oversized = new byte[cn.Length + 64];
        cn.CopyTo(oversized, 0);
        server.Handler = async context =>
        {
            if (context.Request.Path.Value == "/airlane-cn.srs")
            {
                await TestHttp.WriteBytesAsync(context, oversized, contentType: "application/octet-stream");
                return;
            }
            await feed(context);
        };
        using var service = TestScenario.CreateService(store, options, clock, server);
        RuleSetUpdateResult setResult = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(setResult, RuleSetUpdateReason.ResponseTooLarge);
        Assert.Equal("/airlane-cn.srs", server.Requests[^1].PathAndQuery);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Equal(3, server.Requests.Count); // tiny manifest attempt + rejected manifest + rejected first set
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));
        Assert.Single(Directory.EnumerateDirectories(Path.Combine(temp.RootPath, "bundles")));
    }

    [Fact]
    public async Task Timeout_IsReportedAsTimeout_PreservesActiveBundle_AndRecordsBackoff()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(HangUntilAbortedAsync);
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        TimeSpan timeout = TimeSpan.FromSeconds(20);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri) with { RequestTimeout = timeout };
        using var service = TestScenario.CreateService(store, options, clock, server);

        Task<RuleSetUpdateResult> pending = service.CheckAndApplyAsync(CancellationToken.None);
        await TestWait.UntilAsync(() => server.Requests.Count == 1 && clock.ActiveTimerCount > 0, "manifest request and timeout timer");
        Assert.True(clock.Advance(timeout) > 0);
        RuleSetUpdateResult result = await pending.WaitAsync(TimeSpan.FromSeconds(20));

        TestAssert.Failed(result, RuleSetUpdateReason.Timeout);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Equal(RuleSetUpdateReason.Timeout, store.State.LastAttempt!.Reason);
        Assert.Equal(1, store.State.ConsecutiveFailures);
        Assert.Equal(clock.UtcNow.AddMinutes(15), store.State.NextEarliestAttemptAt);
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task TimeoutThenRetry_UsesInjectedBackoffTimer_AndSucceeds()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        int manifestAttempts = 0;
        Func<HttpContext, Task> feed = TestHttp.StaticFeed(candidate);
        await using var server = await LoopbackHttpsServer.StartAsync(async context =>
        {
            if (context.Request.Path.Value == "/manifest.json" && Interlocked.Increment(ref manifestAttempts) == 1)
            {
                await HangUntilAbortedAsync(context);
                return;
            }
            await feed(context);
        });
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        TimeSpan timeout = TimeSpan.FromSeconds(30);
        TimeSpan retryDelay = TimeSpan.FromSeconds(4);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri) with
        {
            RequestTimeout = timeout,
            Retry = new RuleSetUpdateRetryPolicy { MaxAttempts = 2, BaseDelay = retryDelay, MaxDelay = TimeSpan.FromSeconds(8), JitterFraction = 0 },
        };
        using var service = TestScenario.CreateService(store, options, clock, server);

        Task<RuleSetUpdateResult> pending = service.CheckAndApplyAsync(CancellationToken.None);
        await TestWait.UntilAsync(() => manifestAttempts == 1 && clock.ActiveTimerCount > 0, "first manifest should hang until timeout timer");
        Assert.True(clock.Advance(timeout) > 0);
        await TestWait.UntilAsync(() => clock.ActiveDueTimes.Contains(clock.UtcNow + retryDelay), "retry delay should be registered on injected clock");
        Assert.True(clock.Advance(retryDelay) > 0);
        RuleSetUpdateResult result = await pending.WaitAsync(TimeSpan.FromSeconds(20));

        TestAssert.Updated(result);
        Assert.Equal(2, manifestAttempts);
        Assert.Equal(18, server.Requests.Count); // hung attempt, successful retry, then all 16 sets
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Equal(clock.UtcNow.AddHours(12), store.State.NextEarliestAttemptAt);
    }

    [Fact]
    public async Task Server503Retries_UseInjectedExponentialBackoff_WithDownwardJitterPolicy()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        int manifestAttempts = 0;
        Func<HttpContext, Task> feed = TestHttp.StaticFeed(candidate);
        await using var server = await LoopbackHttpsServer.StartAsync(async context =>
        {
            if (context.Request.Path.Value == "/manifest.json" && Interlocked.Increment(ref manifestAttempts) < 3)
            {
                context.Response.StatusCode = 503;
                return;
            }
            await feed(context);
        });
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri) with
        {
            Retry = new RuleSetUpdateRetryPolicy { MaxAttempts = 3, BaseDelay = TimeSpan.FromSeconds(2), MaxDelay = TimeSpan.FromSeconds(30), JitterFraction = 0 },
        };
        using var service = TestScenario.CreateService(store, options, clock, server);

        Task<RuleSetUpdateResult> pending = service.CheckAndApplyAsync(CancellationToken.None);
        await TestWait.UntilAsync(() => server.Requests.Count == 1 && clock.ActiveDueTimes.Contains(clock.UtcNow.AddSeconds(2)), "first 503 and 2s retry timer");
        clock.Advance(TimeSpan.FromSeconds(2));
        await TestWait.UntilAsync(() => server.Requests.Count == 2 && clock.ActiveDueTimes.Contains(clock.UtcNow.AddSeconds(4)), "second 503 and 4s retry timer");
        clock.Advance(TimeSpan.FromSeconds(4));
        RuleSetUpdateResult result = await pending.WaitAsync(TimeSpan.FromSeconds(20));

        TestAssert.Updated(result);
        Assert.Equal(3, manifestAttempts);
        Assert.Equal(19, server.Requests.Count);
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Equal(0, store.State.ConsecutiveFailures);
    }

    [Fact]
    public async Task CallerCancellation_ThrowsOperationCanceled_RecordsAttemptAndDoesNotRetry()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(HangUntilAbortedAsync);
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri) with
        {
            RequestTimeout = TimeSpan.FromMinutes(1),
            Retry = new RuleSetUpdateRetryPolicy { MaxAttempts = 3, BaseDelay = TimeSpan.FromSeconds(2), MaxDelay = TimeSpan.FromSeconds(10), JitterFraction = 0 },
        };
        using var service = TestScenario.CreateService(store, options, clock, server);
        using var cts = new CancellationTokenSource();

        Task<RuleSetUpdateResult> pending = service.CheckAndApplyAsync(cts.Token);
        await TestWait.UntilAsync(() => server.Requests.Count == 1, "hanging manifest request");
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await pending);

        Assert.Equal(RuleSetUpdateStatus.Cancelled, store.State.LastAttempt!.Status);
        Assert.Equal(RuleSetUpdateReason.Cancelled, store.State.LastAttempt.Reason);
        Assert.Equal(1, store.State.ConsecutiveFailures);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Single(server.Requests);
        Assert.Equal(clock.UtcNow.AddMinutes(15), store.State.NextEarliestAttemptAt);
        await Task.Delay(100);
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task RefusedConnection_IsNetworkError_AndLeavesCurrentUntouched()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        Uri feedUri = server.BaseUri;
        HttpMessageHandler handler = server.CreateTrustingHandler();
        await server.DisposeAsync();
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = new RuleSetUpdateService(store, TestOptions.Fast(feedUri), clock, handler, new Random(0xC0FFEE));

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.NetworkError);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Equal(RuleSetUpdateReason.NetworkError, store.State.LastAttempt!.Reason);
        Assert.Equal(1, store.State.ConsecutiveFailures);
    }

    [Fact]
    public async Task TruncatedTlsResponse_IsIncompleteDownload_AndNeverActivates()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        Func<HttpContext, Task> feed = TestHttp.StaticFeed(candidate);
        await using var server = await LoopbackHttpsServer.StartAsync(async context =>
        {
            if (context.Request.Path.Value == "/manifest.json")
            {
                byte[] body = candidate.ManifestJson;
                context.Response.ContentType = "application/json";
                context.Response.ContentLength = body.Length;
                await context.Response.Body.WriteAsync(body.AsMemory(0, body.Length / 2), CancellationToken.None);
                await context.Response.Body.FlushAsync(CancellationToken.None);
                context.Abort();
                return;
            }
            await feed(context);
        });
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.IncompleteDownload);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Equal(RuleSetUpdateReason.IncompleteDownload, store.State.LastAttempt!.Reason);
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(temp.RootPath, "staging")));
        Assert.Single(Directory.EnumerateDirectories(Path.Combine(temp.RootPath, "bundles")));
    }

    [Fact]
    public async Task WrappedTruncatedBodyException_IsClassifiedAsIncompleteDownload()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = new RuleSetUpdateService(store, TestOptions.Fast(new Uri("https://feed.example.test/")), clock, new TruncatedBodyHandler(), new Random(0xC0FFEE));

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.IncompleteDownload);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Equal(1, store.State.ConsecutiveFailures);
    }

    private sealed class TruncatedBodyHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromException<HttpResponseMessage>(new HttpRequestException("The response ended prematurely.", new IOException("unexpected end of stream")));
    }
}
