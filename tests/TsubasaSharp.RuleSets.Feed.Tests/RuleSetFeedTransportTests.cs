using System.Net;
using System.Text;
using TsubasaSharp.RuleSets.Feed.Tests.TestSupport;

namespace TsubasaSharp.RuleSets.Feed.Tests;

public sealed class RuleSetFeedTransportTests
{
    [Fact]
    public async Task NonHttpsAndUnknownHosts_AreRejectedBeforeAnyRequest()
    {
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        handler.Add("https://api.github.com/allowed", _ => FeedTest.BytesResponse("ok"u8.ToArray()));
        using var transport = new RuleSetFeedHttpTransport(FeedTest.Options(), clock, handler);

        FeedHttpGetResult ok = await transport.GetAsync(
            new Uri("https://api.github.com/allowed"), null, 100, "test", CancellationToken.None);

        Assert.Equal("ok", Encoding.UTF8.GetString(ok.Body!));
        Assert.False(ok.NotModified);
        Assert.Null(ok.ETag);
        Assert.Equal(1, handler.Count);

        RuleSetFeedException insecure = await Assert.ThrowsAsync<RuleSetFeedException>(() =>
            transport.GetAsync(new Uri("http://api.github.com/allowed"), null, 100, "test", CancellationToken.None));
        Assert.Equal(RuleSetFeedReason.RedirectRejected, insecure.Reason);

        RuleSetFeedException unknown = await Assert.ThrowsAsync<RuleSetFeedException>(() =>
            transport.GetAsync(new Uri("https://example.com/release"), null, 100, "test", CancellationToken.None));
        Assert.Equal(RuleSetFeedReason.RedirectRejected, unknown.Reason);

        RuleSetFeedException userInfo = await Assert.ThrowsAsync<RuleSetFeedException>(() =>
            // privacy-scan: allow-next-line email.address reason="synthetic userinfo rejection fixture; rejected before any request and never a credential"
            transport.GetAsync(new Uri("https://user:pass@api.github.com/allowed"), null, 100, "test", CancellationToken.None));
        Assert.Equal(RuleSetFeedReason.RedirectRejected, userInfo.Reason);

        Assert.Equal(1, handler.Count);
    }

    [Fact]
    public async Task RedirectToPlainHttp_IsRejectedWithoutFollowing()
    {
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        handler.Add("https://api.github.com/redirect", _ => FeedTest.RedirectResponse("http://github.com/release"));
        using var transport = new RuleSetFeedHttpTransport(FeedTest.Options(), clock, handler);

        RuleSetFeedException error = await Assert.ThrowsAsync<RuleSetFeedException>(() =>
            transport.GetAsync(new Uri("https://api.github.com/redirect"), null, 100, "test", CancellationToken.None));

        Assert.Equal(RuleSetFeedReason.RedirectRejected, error.Reason);
        Assert.Equal(1, handler.Count);
    }

    [Fact]
    public async Task OversizedResponseWithoutContentLength_IsStoppedAtTheLimit()
    {
        using var clock = new ManualTimeProvider(FeedTest.Now);
        using var handler = new FakeGitHubHandler();
        handler.Add("https://api.github.com/oversized", _ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new UnknownLengthContent(new byte[101]) };
            return response;
        });
        using var transport = new RuleSetFeedHttpTransport(FeedTest.Options(), clock, handler);

        RuleSetFeedException error = await Assert.ThrowsAsync<RuleSetFeedException>(() =>
            transport.GetAsync(new Uri("https://api.github.com/oversized"), null, 100, "test", CancellationToken.None));

        Assert.Equal(RuleSetFeedReason.ResponseTooLarge, error.Reason);
    }

    [Fact]
    public async Task RequestTimeout_IsReportedThroughTheInjectedClock()
    {
        using var clock = new ManualTimeProvider(FeedTest.Now);
        var handler = new HangingHandler();
        using var transport = new RuleSetFeedHttpTransport(FeedTest.Options(), clock, handler);

        Task<FeedHttpGetResult> pending = transport.GetAsync(
            new Uri("https://api.github.com/slow"), null, 100, "test", CancellationToken.None);
        await handler.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        clock.Advance(FeedTest.Options().RequestTimeout);

        RuleSetFeedException error = await Assert.ThrowsAsync<RuleSetFeedException>(async () => await pending);
        Assert.Equal(RuleSetFeedReason.Timeout, error.Reason);
    }

    private sealed class UnknownLengthContent(byte[] body) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(body, 0, body.Length);

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken) =>
            stream.WriteAsync(body, 0, body.Length, cancellationToken);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class HangingHandler : HttpMessageHandler
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Started.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }
}
