using System.Text;
using TsubasaSharp.Telemetry.Management;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

public sealed class ManagementUserEndpointsTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    private static Task<ManagementResponse> Send(ManagementRouter router, string method, string path, IReadOnlyDictionary<string, string>? query = null, IReadOnlyDictionary<string, string>? headers = null, byte[]? body = null) =>
        ManagementTestSupport.Send(router, method, path, query, headers, body);

    private static string Body(ManagementResponse response) => ManagementTestSupport.Text(response);

    [Fact]
    public async Task UsersSerializeUpstreamCompactShapeWithUtcTimestamps()
    {
        var state = new ManagementState
        {
            Users = () =>
            [
                new UserStat { Name = "ana", Sessions = 2, Flows = 1, BytesFromClient = 10, BytesToClient = 20, Since = T0 },
                new UserStat { Name = "", Sessions = 1, Flows = 0, BytesFromClient = 3, BytesToClient = 4, Since = new DateTimeOffset(2026, 1, 2, 5, 4, 5, TimeSpan.FromHours(2)) },
            ],
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "GET", "/v1/users");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Equal(
            "[{\"name\":\"ana\",\"sessions\":2,\"flows\":1,\"bytes_from_client\":10,\"bytes_to_client\":20,\"since\":\"2026-01-02T03:04:05Z\"}," +
            "{\"name\":\"\",\"sessions\":1,\"flows\":0,\"bytes_from_client\":3,\"bytes_to_client\":4,\"since\":\"2026-01-02T03:04:05Z\"}]\n",
            Body(response));
    }

    [Fact]
    public async Task FlowsSerializeUpstreamCompactShapeWithUtcTimestamps()
    {
        var state = new ManagementState
        {
            Flows = () =>
            [
                new FlowStat { User = "ana", Kind = "udp", To = "example.com:443", BytesFromClient = 5, BytesToClient = 7, Opened = T0 },
            ],
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "GET", "/v1/flows");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Equal(
            "[{\"user\":\"ana\",\"kind\":\"udp\",\"to\":\"example.com:443\",\"bytes_from_client\":5,\"bytes_to_client\":7,\"opened\":\"2026-01-02T03:04:05Z\"}]\n",
            Body(response));
    }

    [Fact]
    public async Task EmptyAccountingListsAreEmptyArraysNotNull()
    {
        var state = new ManagementState { Users = () => [], Flows = () => [] };
        var router = new ManagementRouter(state);
        Assert.Equal("[]\n", Body(await Send(router, "GET", "/v1/users")));
        Assert.Equal("[]\n", Body(await Send(router, "GET", "/v1/flows")));
    }

    [Fact]
    public async Task MissingAccountingHooksAreNotFoundAndMethodsAreGetOnly()
    {
        var router = new ManagementRouter(new ManagementState());
        ManagementResponse users = await Send(router, "GET", "/v1/users");
        Assert.Equal(404, users.StatusCode);
        Assert.Equal("no user accounting is available\n", Body(users));
        ManagementResponse flows = await Send(router, "GET", "/v1/flows");
        Assert.Equal(404, flows.StatusCode);
        Assert.Equal("no flow accounting is available\n", Body(flows));

        var state = new ManagementState { Users = () => [], Flows = () => [] };
        var full = new ManagementRouter(state);
        foreach (string path in new[] { "/v1/users", "/v1/flows" })
        {
            ManagementResponse wrong = await Send(full, "POST", path);
            Assert.Equal(405, wrong.StatusCode);
            Assert.Equal("method not allowed\n", Body(wrong));
            Assert.Equal("GET", wrong.Headers["Allow"]);
        }
    }

    [Fact]
    public async Task ReloadWithoutHookExplainsThereIsNoPeersFile()
    {
        var router = new ManagementRouter(new ManagementState());
        ManagementResponse response = await Send(router, "POST", "/v1/reload");
        Assert.Equal(400, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Equal("{\"error\":\"the server was started without -peers: it has no clients of their own to read\"}\n", Body(response));

        ManagementResponse wrongMethod = await Send(router, "GET", "/v1/reload");
        Assert.Equal(405, wrongMethod.StatusCode);
        Assert.Equal("POST", wrongMethod.Headers["Allow"]);
        Assert.Equal("method not allowed\n", Body(wrongMethod));
    }

    [Fact]
    public async Task ReloadSerializesUpstreamResultShape()
    {
        int calls = 0;
        var state = new ManagementState
        {
            ReloadAsync = _ =>
            {
                calls++;
                return Task.FromResult(new ClientReloadResult
                {
                    Added = ["b"],
                    Changed = ["a"],
                    Removed = ["c"],
                    SessionsClosed = 2,
                    Final = [new FinalUserStat { Name = "c", BytesFromClient = 7, BytesToClient = 8 }],
                });
            },
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/v1/reload");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Equal(
            "{\"added\":[\"b\"],\"changed\":[\"a\"],\"removed\":[\"c\"],\"sessions_closed\":2,\"final\":[{\"name\":\"c\",\"bytes_from_client\":7,\"bytes_to_client\":8}]}\n",
            Body(response));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task ReloadEmptyResultStillHasAllFiveFields()
    {
        var state = new ManagementState { ReloadAsync = _ => Task.FromResult(new ClientReloadResult()) };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/v1/reload");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("{\"added\":[],\"changed\":[],\"removed\":[],\"sessions_closed\":0,\"final\":[]}\n", Body(response));
    }

    [Fact]
    public async Task ReloadHookFailuresBecomeSanitizedJsonErrors()
    {
        var state = new ManagementState
        {
            ReloadAsync = _ => throw new ManagementHookException(400, "the peers file has a bad line\r\nsecond line"),
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/v1/reload");
        Assert.Equal(400, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Equal("{\"error\":\"the peers file has a bad line second line\"}\n", Body(response));

        state.ReloadAsync = _ => throw new InvalidOperationException("password=hunter2");
        ManagementResponse unexpected = await Send(router, "POST", "/v1/reload");
        Assert.Equal(500, unexpected.StatusCode);
        Assert.Equal("{\"error\":\"reload failed\"}\n", Body(unexpected));
        Assert.DoesNotContain("hunter2", Body(unexpected));
    }

    [Fact]
    public async Task ReloadErrorMessagesAreBoundedSingleLineText()
    {
        string message = "first\nsecond\t" + new string('z', 700);
        var state = new ManagementState { ReloadAsync = _ => throw new ManagementHookException(400, message) };
        var router = new ManagementRouter(state, new ManagementOptions { MaxErrorMessageLength = 32 });
        ManagementResponse response = await Send(router, "POST", "/v1/reload");
        Assert.Equal(400, response.StatusCode);
        string error = System.Text.Json.Nodes.JsonNode.Parse(Body(response))!["error"]!.GetValue<string>();
        Assert.Equal("first second " + new string('z', 19), error);
        Assert.DoesNotContain("\n", error);
        Assert.True(error.Length <= 32);
    }

    [Fact]
    public async Task ReloadRequestsAreSerializedByTheRouter()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int active = 0;
        int maxActive = 0;
        int invocations = 0;
        var state = new ManagementState
        {
            ReloadAsync = async cancellationToken =>
            {
                int call = Interlocked.Increment(ref invocations);
                int now = Interlocked.Increment(ref active);
                if (now > maxActive) maxActive = now;
                entered.TrySetResult();
                await release.Task.WaitAsync(cancellationToken);
                Interlocked.Decrement(ref active);
                return new ClientReloadResult { Added = ["run" + call] };
            },
        };
        var router = new ManagementRouter(state);
        Task<ManagementResponse> first = Send(router, "POST", "/v1/reload");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task<ManagementResponse> second = Send(router, "POST", "/v1/reload");
        await Task.Delay(150);
        Assert.False(second.IsCompleted);
        release.SetResult();
        ManagementResponse[] responses = await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.All(responses, response => Assert.Equal(200, response.StatusCode));
        Assert.Equal(1, maxActive);
        Assert.Equal(0, active);
        Assert.Contains("run1", Body(responses[0]));
        Assert.Contains("run2", Body(responses[1]));
    }

    [Fact]
    public async Task ReloadBodyIsAcceptedEvenThoughItIsIgnored()
    {
        byte[] received = [];
        var state = new ManagementState { ReloadAsync = _ => Task.FromResult(new ClientReloadResult()) };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/v1/reload", body: received);
        Assert.Equal(200, response.StatusCode);
        ManagementResponse limited = await new ManagementRouter(state, new ManagementOptions { MaxBodyBytes = 4 }).HandleAsync(ManagementRequest.Local("POST", "/v1/reload", body: Encoding.UTF8.GetBytes("12345")));
        Assert.Equal(413, limited.StatusCode);
        Assert.Equal("request body exceeds 4 bytes\n", Body(limited));
    }
}
