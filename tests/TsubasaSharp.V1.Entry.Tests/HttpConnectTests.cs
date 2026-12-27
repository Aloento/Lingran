using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Entry.Tests;

public class HttpConnectTests
{
    private static EntryServerOptions OptionsWithVerifier(TestVerifier verifier) => new()
    {
        ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
        CredentialVerifier = verifier,
    };

    private static async Task<(string Head, byte[] Body)> SendExpectingErrorAsync(EntryTestHarness harness, byte[] request)
    {
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        await TestIo.WriteAsync(stream, request);
        (string head, byte[] body) = await TestIo.ReadHttpResponseAsync(stream);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        return (head, body);
    }

    [Fact]
    public async Task Connect_preserves_authority_and_forwards_header_leftovers_and_tunnel_data()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        byte[] head = HttpTestWire.Connect("Mixed.Example.Test.:8443", "Proxy-Connection: keep-alive");
        byte[] payload = [21, 22, 23, 24];
        await TestIo.WriteAsync(stream, [.. head, .. payload]);

        string responseHead = await TestIo.ReadHttpHeadAsync(stream);
        Assert.Equal("HTTP/1.1 200 Connection Established\r\n\r\n", responseHead);
        Assert.DoesNotContain("Access-Control-Allow-Origin", responseHead, StringComparison.OrdinalIgnoreCase);

        EntryFlowRequest request = Assert.Single(harness.Dispatcher.TcpRequests);
        Assert.Equal(EntryProtocol.HttpConnect, request.Protocol);
        Assert.Equal(EntryTransportProtocol.Tcp, request.Transport);
        Assert.Equal(EntryTargetKind.Domain, request.TargetKind);
        Assert.Equal("Mixed.Example.Test.", request.Host);
        Assert.Null(request.DestinationAddress);
        Assert.Equal(8443, request.DestinationPort);
        IPEndPoint clientLocal = Assert.IsType<IPEndPoint>(client.Client.LocalEndPoint);
        Assert.Equal(new IPEndPoint(IPAddress.Loopback, clientLocal.Port), request.SourceEndPoint);
        Assert.Equal(harness.Server.BoundEndPoint, request.ListenerEndPoint);
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
        Assert.Equal(0, harness.Dispatcher.UdpCallCount);

        Assert.Equal(payload, await TestIo.ReadBytesFromChannelAsync(flow.Written, payload.Length));
        await flow.Responses.WriteAsync(new byte[] { 31, 32, 33 });
        Assert.Equal(new byte[] { 31, 32, 33 }, await TestIo.ReadExactAsync(stream, 3));

        client.Client.Shutdown(SocketShutdown.Send);
        await flow.WritesCompleted.WaitAsync(TestTimeout.Default);
        flow.Responses.Complete();
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
        Assert.Equal(1, flow.DisposeCount);
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
    }

    [Theory]
    [InlineData("192.0.2.10:8080", EntryTargetKind.IPv4, "192.0.2.10", 8080)]
    [InlineData("[2001:db8::10]:443", EntryTargetKind.IPv6, "2001:db8::10", 443)]
    public async Task Connect_preserves_numeric_literal_authorities(
        string authority, EntryTargetKind kind, string expectedHost, int expectedPort)
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();

        await TestIo.WriteAsync(stream, HttpTestWire.Connect(authority));
        Assert.Equal("HTTP/1.1 200 Connection Established\r\n\r\n", await TestIo.ReadHttpHeadAsync(stream));
        EntryFlowRequest request = Assert.Single(harness.Dispatcher.TcpRequests);
        Assert.Equal(kind, request.TargetKind);
        Assert.Equal(expectedHost, request.Host);
        Assert.Equal(expectedPort, request.DestinationPort);
        Assert.Equal(IPAddress.Parse(expectedHost), request.DestinationAddress);

        flow.Responses.Complete();
        client.Client.Shutdown(SocketShutdown.Send);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Theory]
    [InlineData(EntryFlowFailure.Denied, 403, "Forbidden")]
    [InlineData(EntryFlowFailure.Unavailable, 503, "Service Unavailable")]
    [InlineData(EntryFlowFailure.Timeout, 504, "Gateway Timeout")]
    [InlineData(EntryFlowFailure.InvalidTarget, 400, "Bad Request")]
    [InlineData(EntryFlowFailure.Failed, 502, "Bad Gateway")]
    public async Task Dispatch_failures_map_to_sanitized_http_statuses(
        EntryFlowFailure failure, int expectedStatus, string expectedReason)
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromException<IEntryTcpFlow?>(new EntryFlowDispatchException(failure));
        (string head, byte[] body) = await SendExpectingErrorAsync(
            harness, HttpTestWire.Connect("Failure.Example.Test:443"));

        Assert.Equal(expectedStatus, TestIo.GetHttpStatus(head));
        Assert.StartsWith(
            "HTTP/1.1 " + expectedStatus.ToString(System.Globalization.CultureInfo.InvariantCulture) + " " + expectedReason + "\r\n",
            head,
            StringComparison.Ordinal);
        Assert.Equal(expectedReason + ".\n", Encoding.ASCII.GetString(body));
        Assert.Contains("Connection: close\r\n", head, StringComparison.Ordinal);
        Assert.Contains("Cache-Control: no-store\r\n", head, StringComparison.Ordinal);
        Assert.Contains("Content-Type: text/plain; charset=utf-8\r\n", head, StringComparison.Ordinal);
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Unexpected_dispatcher_exception_becomes_502_without_reflecting_details()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromException<IEntryTcpFlow?>(
            new InvalidOperationException("Synthetic detail that must not reach the peer."));
        (string head, byte[] body) = await SendExpectingErrorAsync(
            harness, HttpTestWire.Connect("Failure.Example.Test:443"));
        Assert.Equal(502, TestIo.GetHttpStatus(head));
        Assert.Equal("Bad Gateway.\n", Encoding.ASCII.GetString(body));
        Assert.DoesNotContain("Synthetic", head, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Plain_http_proxy_requests_are_rejected_with_405_and_allow_connect()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        byte[] request = HttpTestWire.Request("GET / HTTP/1.1", "Host: example.test");
        (string head, byte[] body) = await SendExpectingErrorAsync(harness, request);

        Assert.Equal(405, TestIo.GetHttpStatus(head));
        Assert.Contains("Allow: CONNECT\r\n", head, StringComparison.Ordinal);
        Assert.Equal("Method Not Allowed.\n", Encoding.ASCII.GetString(body));
        Assert.DoesNotContain("Access-Control-Allow-Origin", head, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Unsupported_http_version_is_rejected_with_505()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        byte[] request = HttpTestWire.Request(
            "CONNECT Version.Example.Test:443 HTTP/1.0", "Host: Version.Example.Test:443");
        (string head, byte[] body) = await SendExpectingErrorAsync(harness, request);

        Assert.Equal(505, TestIo.GetHttpStatus(head));
        Assert.Equal("HTTP Version Not Supported.\n", Encoding.ASCII.GetString(body));
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Host_authority_and_framing_errors_are_rejected_with_400()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        byte[][] cases =
        [
            HttpTestWire.Request("CONNECT example.test:443 HTTP/1.1"),
            HttpTestWire.Request("CONNECT example.test:443 HTTP/1.1", "Host: example.test:443", "Host: example.test:443"),
            HttpTestWire.Request("CONNECT example.test:443 HTTP/1.1", "Host: other.example.test:443"),
            HttpTestWire.Request("CONNECT example.test:443 HTTP/1.1", "Host: example.test"),
            HttpTestWire.Connect("example.test:443", "Content-Length: 0"),
            HttpTestWire.Connect("example.test:443", "Transfer-Encoding: chunked"),
            HttpTestWire.Connect("example.test:443", "Expect: 100-continue"),
            HttpTestWire.Request("CONNECT example.test:443", "Host: example.test:443"),
            HttpTestWire.Request("CONNECT example.test:443 HTTP/1.1", "Host: example.test:443", " folded"),
        ];

        foreach (byte[] request in cases)
        {
            (string head, byte[] body) = await SendExpectingErrorAsync(harness, request);
            Assert.Equal(400, TestIo.GetHttpStatus(head));
            Assert.Equal("Bad Request.\n", Encoding.ASCII.GetString(body));
        }

        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Theory]
    [InlineData("Origin: null")]
    [InlineData("Sec-Fetch-Mode: cors")]
    [InlineData("Sec-Fetch-Site: same-origin")]
    [InlineData("Access-Control-Request-Method: CONNECT")]
    public async Task Cross_origin_headers_are_rejected_with_403_before_authentication(string headerLine)
    {
        var verifier = new TestVerifier();
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(OptionsWithVerifier(verifier));
        (string head, byte[] body) = await SendExpectingErrorAsync(
            harness, HttpTestWire.Connect("Cross.Example.Test:443", headerLine));

        Assert.Equal(403, TestIo.GetHttpStatus(head));
        Assert.Equal("Forbidden.\n", Encoding.ASCII.GetString(body));
        Assert.DoesNotContain("Access-Control-Allow-Origin", head, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, verifier.Calls);
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Missing_or_wrong_http_proof_returns_407_challenge_without_dispatch()
    {
        var verifier = new TestVerifier();
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(OptionsWithVerifier(verifier));

        (string head, byte[] body) = await SendExpectingErrorAsync(
            harness, HttpTestWire.Connect("Auth.Example.Test:443"));
        Assert.Equal(407, TestIo.GetHttpStatus(head));
        Assert.Contains("Proxy-Authenticate: Basic realm=\"TsubasaSharp\"\r\n", head, StringComparison.Ordinal);
        Assert.Equal("Proxy Authentication Required.\n", Encoding.ASCII.GetString(body));
        Assert.Equal(0, verifier.Calls);

        string wrong = HttpTestWire.BasicHeader("Proxy-Authorization", TestVerifier.UserName, "example-proof-0002");
        (head, body) = await SendExpectingErrorAsync(
            harness, HttpTestWire.Connect("Auth.Example.Test:443", wrong));
        Assert.Equal(407, TestIo.GetHttpStatus(head));
        Assert.Equal("Proxy Authentication Required.\n", Encoding.ASCII.GetString(body));
        Assert.Equal(1, verifier.Calls);
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Correct_http_proof_is_verified_and_reaches_the_dispatcher()
    {
        var verifier = new TestVerifier();
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(OptionsWithVerifier(verifier));
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        string proof = HttpTestWire.BasicHeader("Proxy-Authorization", TestVerifier.UserName, TestVerifier.ProofText);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        await TestIo.WriteAsync(stream, HttpTestWire.Connect("Auth.Example.Test:443", proof));

        Assert.Equal("HTTP/1.1 200 Connection Established\r\n\r\n", await TestIo.ReadHttpHeadAsync(stream));
        Assert.Equal(1, verifier.Calls);
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
        Assert.Equal("Auth.Example.Test", Assert.Single(harness.Dispatcher.TcpRequests).Host);
        flow.Responses.Complete();
        client.Client.Shutdown(SocketShutdown.Send);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Fact]
    public async Task Http_verifier_exception_fails_closed_with_407()
    {
        var verifier = new TestVerifier { Throw = true };
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(OptionsWithVerifier(verifier));
        string proof = HttpTestWire.BasicHeader("Proxy-Authorization", TestVerifier.UserName, TestVerifier.ProofText);
        (string head, byte[] body) = await SendExpectingErrorAsync(
            harness, HttpTestWire.Connect("Auth.Example.Test:443", proof));

        Assert.Equal(407, TestIo.GetHttpStatus(head));
        Assert.Equal("Proxy Authentication Required.\n", Encoding.ASCII.GetString(body));
        Assert.Equal(1, verifier.Calls);
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Oversized_http_header_block_is_rejected_with_431_without_dispatch()
    {
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            MaxHttpHeaderBytes = 512,
        };
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(options);
        byte[] request = HttpTestWire.Connect("Large.Example.Test:443", "X-Fill: " + new string('a', 4096));
        (string head, byte[] body) = await SendExpectingErrorAsync(harness, request);

        Assert.Equal(431, TestIo.GetHttpStatus(head));
        Assert.Equal("Request Header Fields Too Large.\n", Encoding.ASCII.GetString(body));
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Incomplete_http_header_is_closed_without_a_response_or_dispatch()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        await TestIo.WriteAsync(stream, Encoding.ASCII.GetBytes("CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n"));
        client.Client.Shutdown(SocketShutdown.Send);

        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }
}
