using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Threading.Channels;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.HttpLane.Bond;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.HttpLane.Hosting.Tests;

/// <summary>
/// Real TLS 1.3 + HTTP/2 loopback tests for the production grouped host path
/// (HttpLaneServerCarrierConnection.FromServerAdmittedVerifiedLane and Ts1ServerSession.Create).
/// They are gated by <see cref="Tls13PlatformFactAttribute"/> and use no h2c, internal session factory, or unverified seam.
/// </summary>
public sealed class HttpLaneBondTls13Tests
{
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(10);
    private sealed record CapturedSession(Ts1Session Session, HttpLaneServerLane Lane);

    [Tls13PlatformFact]
    public async Task Real_tls13_grouped_http2_lanes_form_one_verified_session_and_exchange_reliable_bytes()
    {
        var captured = new TaskCompletionSource<CapturedSession>(TaskCreationOptions.RunContinuationsAsynchronously);
        var accepted = Channel.CreateUnbounded<Ts1Flow>();
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            captured.TrySetResult(new CapturedSession(session, lane));
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    foreach (uint flowId in session.PendingAcceptFlowIds)
                    {
                        try
                        {
                            Ts1Flow flow = await session.AcceptFlowAsync(flowId, cancellationToken: cancellationToken);
                            accepted.Writer.TryWrite(flow);
                        }
                        catch (Ts1SessionException)
                        {
                        }
                    }
                    await Task.Delay(5, cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
        };

        await using TlsBondHostingTestHost host = await TlsBondHostingTestHost.StartAsync(handler, laneCount: 2);
        await using TlsBondedClient client = await TlsBondedClient.ConnectAsync(host, laneCount: 2);
        CapturedSession server = await captured.Task.WaitAsync(TestTimeout);
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 1);

        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, client.Connection.Kind);
        Assert.Equal(Ts1TransportSecurity.VerifiedTls13, client.Connection.Security.Transport);
        Assert.True(client.Connection.Security.Authenticated);
        Assert.False(client.Connection.Security.UsedZeroRtt);
        Assert.True(client.Connection.Security.IsProductionReady);
        Assert.Equal(0, host.Server.PendingGroups);
        Assert.Equal(1, Volatile.Read(ref handlerCalls));
        Assert.NotNull(server.Lane.Group);
        Assert.Equal(client.PrimaryGroup.GroupId, server.Lane.Group!.GroupId);
        Assert.Equal(0, server.Lane.Group.LaneIndex);
        Assert.Equal(2, server.Lane.Group.LaneCount);

        TlsBondRequestObservation[] observations = host.Observations.ToArray();
        Assert.Equal(2, observations.Length);
        Assert.Equal(2, observations.Select(observation => observation.ConnectionId).Distinct(StringComparer.Ordinal).Count());
        Assert.All(observations, observation =>
        {
            Assert.Equal("HTTP/2", observation.HttpProtocol);
            Assert.Equal(SslProtocols.Tls13, observation.TlsProtocol);
            Assert.True(observation.HasAuthorizationHeader);
            Assert.True(observation.HasGroupHeaders);
        });

        Ts1Flow clientFlow = await client.Session.OpenReliableBytesAsync().WaitAsync(TestTimeout);
        Ts1Flow serverFlow = await AcceptedForAsync(accepted.Reader, clientFlow.FlowId);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TestTimeout);
        byte[] request = Pattern(32768 + 2 * 113, 17);
        byte[] response = Pattern(24576 + 2 * 79, 43);
        await Task.WhenAll(WriteAllAsync(clientFlow, request), WriteAllAsync(serverFlow, response));
        Assert.Equal(request, await ReadAllAsync(serverFlow, request.Length));
        Assert.Equal(response, await ReadAllAsync(clientFlow, response.Length));
        Assert.Equal(1, Volatile.Read(ref handlerCalls));

        // Aborting only the primary member must close the whole logical carrier and its one session.
        server.Lane.Abort();
        await HostingTestWait.UntilAsync(() => server.Session.IsClosed);
        await HostingTestWait.UntilAsync(() => client.Session.IsClosed);
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 0 && host.Server.PendingGroups == 0);
        Assert.Equal(1, Volatile.Read(ref handlerCalls));

        string logs = host.LogText;
        Assert.DoesNotContain(host.Token, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(client.PrimaryGroup.GroupId, logs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(client.PrimaryGroup.Capability, logs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("X-Tsubasa-Group", logs, StringComparison.OrdinalIgnoreCase);
        // ASP.NET Core may log the authentication scheme name ("Bearer was not authenticated");
        // the actual token, group identifier and capability values are checked above.
    }

    [Tls13PlatformFact]
    public async Task Real_tls13_grouped_host_forwards_opt_in_gap_policy_and_exchanges_bytes()
    {
        var captured = new TaskCompletionSource<CapturedSession>(TaskCreationOptions.RunContinuationsAsynchronously);
        var accepted = Channel.CreateUnbounded<Ts1Flow>();
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            captured.TrySetResult(new CapturedSession(session, lane));
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    foreach (uint flowId in session.PendingAcceptFlowIds)
                    {
                        try
                        {
                            Ts1Flow flow = await session.AcceptFlowAsync(flowId, cancellationToken: cancellationToken);
                            accepted.Writer.TryWrite(flow);
                        }
                        catch (Ts1SessionException)
                        {
                        }
                    }
                    await Task.Delay(5, cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
        };
        var policy = new BondCarrierOptions
        {
            LaneCount = 2,
            InboundWindowPackets = 4096,
            InboundWindowBytes = 512 * 1024,
            GapExpiryMs = 250,
            RetireFailedLanes = true,
        };

        await using TlsBondHostingTestHost host = await TlsBondHostingTestHost.StartAsync(handler, laneCount: 2, bondOptions: policy);
        await using TlsBondedClient client = await TlsBondedClient.ConnectAsync(host, laneCount: 2, bondOptions: policy);
        CapturedSession server = await captured.Task.WaitAsync(TestTimeout);
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 1);
        Assert.Same(policy, client.Connection.Options);
        Assert.Same(policy, host.Server.BondOptions);
        Assert.Equal(4096, host.Server.BondOptions.InboundWindowPackets);
        Assert.Equal(512 * 1024, host.Server.BondOptions.InboundWindowBytes);
        Assert.Equal(250, host.Server.BondOptions.GapExpiryMs);
        Assert.True(host.Server.BondOptions.RetireFailedLanes);
        Assert.True(client.Connection.Security.IsProductionReady);
        Assert.Equal(1, Volatile.Read(ref handlerCalls));

        Ts1Flow clientFlow = await client.Session.OpenReliableBytesAsync().WaitAsync(TestTimeout);
        Ts1Flow serverFlow = await AcceptedForAsync(accepted.Reader, clientFlow.FlowId);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TestTimeout);
        BondCarrierStatus status = Assert.Single(host.Server.ActiveBondStatuses);
        Assert.Equal(2, status.LaneCount);
        Assert.Equal(2, status.HealthyLaneCount);
        Assert.Equal(0, status.RetiredLaneCount);
        byte[] request = Pattern(12288 + 37, 23);
        byte[] response = Pattern(8192 + 53, 71);
        await Task.WhenAll(WriteAllAsync(clientFlow, request), WriteAllAsync(serverFlow, response));
        Assert.Equal(request, await ReadAllAsync(serverFlow, request.Length));
        Assert.Equal(response, await ReadAllAsync(clientFlow, response.Length));
        Assert.Equal(1, Volatile.Read(ref handlerCalls));
        Assert.All(host.Observations, observation =>
        {
            Assert.Equal("HTTP/2", observation.HttpProtocol);
            Assert.Equal(SslProtocols.Tls13, observation.TlsProtocol);
            Assert.True(observation.HasAuthorizationHeader);
            Assert.True(observation.HasGroupHeaders);
        });
        Assert.Equal(2, host.Observations.Select(observation => observation.ConnectionId).Distinct(StringComparer.Ordinal).Count());
        Assert.DoesNotContain(host.Token, host.LogText, StringComparison.Ordinal);
        Assert.DoesNotContain(client.PrimaryGroup.GroupId, host.LogText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(client.PrimaryGroup.Capability, host.LogText, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(server.Lane.Group);
    }

    [Tls13PlatformFact]
    public async Task Real_tls13_negative_presentations_are_rejected_without_stranding_pending_groups()
    {
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
        };
        await using TlsBondHostingTestHost host = await TlsBondHostingTestHost.StartAsync(
            handler, laneCount: 2, formationTimeout: TimeSpan.FromMilliseconds(450));
        using HttpClient raw = host.CreateRawTls13HttpClient();
        string groupId = HttpLaneGroupAdmission.NewGroupId();
        string capability = HttpLaneGroupAdmission.NewCapability();
        string wrongCapability = HttpLaneGroupAdmission.NewCapability();

        // Valid bearer credentials with no group presentation are rejected before any 200 headers or pending state.
        using (HttpRequestMessage request = CreateRawRequest(host.Endpoint, host.Token))
        {
            using HttpResponseMessage response = await raw.SendAsync(request, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout);
            Assert.Equal(StatusCodes.Status400BadRequest, (int)response.StatusCode);
            string body = await response.Content.ReadAsStringAsync().WaitAsync(TestTimeout);
            Assert.Equal("Grouped lanes are required.", body);
            AssertSafe(body, host.Token, groupId, capability);
        }

        var malformed = new (Action<HttpRequestMessage> Configure, string Expected)[]
        {
            (request => request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.GroupIdHeader, groupId),
                "Invalid lane group presentation."),
            (request =>
            {
                request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.GroupIdHeader, groupId);
                request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.CapabilityHeader, capability);
                request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.LaneIndexHeader, "0");
            }, "Invalid lane group presentation."),
            (request => AddGroupHeaders(request, groupId, capability, 2, 2),
                "Invalid lane group presentation."),
            (request =>
            {
                request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.GroupIdHeader, groupId);
                request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.GroupIdHeader, groupId);
                AddGroupHeaders(request, groupId, capability, 0, 2);
            }, "Invalid lane group presentation."),
            (request => AddGroupHeaders(request, groupId, new string('z', 64), 0, 2),
                "Invalid lane group presentation."),
        };
        foreach ((Action<HttpRequestMessage> configure, string expected) in malformed)
        {
            using HttpRequestMessage request = CreateRawRequest(host.Endpoint, host.Token, configure);
            using HttpResponseMessage response = await raw.SendAsync(request, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout);
            Assert.Equal(StatusCodes.Status400BadRequest, (int)response.StatusCode);
            string body = await response.Content.ReadAsStringAsync().WaitAsync(TestTimeout);
            Assert.Equal(expected, body);
            AssertSafe(body, host.Token, groupId, capability);
        }

        // Unknown bearer credentials cannot create pending state even with a complete syntactic presentation.
        // privacy-scan: allow-next-line secret.assignment reason="deliberately meaningless synthetic invalid bearer for negative test; not a credential"
        string unknownToken = "synthetic-invalid-bearer-token";
        using (HttpRequestMessage request = CreateRawRequest(
                   host.Endpoint,
                   unknownToken,
                   message => AddGroupHeaders(message, groupId, capability, 0, 2)))
        {
            using HttpResponseMessage response = await raw.SendAsync(request, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout);
            Assert.Equal(StatusCodes.Status401Unauthorized, (int)response.StatusCode);
            string body = await response.Content.ReadAsStringAsync().WaitAsync(TestTimeout);
            Assert.DoesNotContain(unknownToken, body, StringComparison.Ordinal);
        }
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0 && host.Server.ActiveSessions == 0);
        Assert.Equal(0, Volatile.Read(ref handlerCalls));

        // A second member with the wrong capability must fail the whole pending group promptly.
        HttpLaneClient first = await host.ConnectSingleLaneAsync(HttpLaneGroupAdmission.Create(groupId, capability, 0, 2));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 1);
        HttpLaneClient? wrongMember = await TryConnectSingleLaneAsync(
            host, HttpLaneGroupAdmission.Create(groupId, wrongCapability, 1, 2));
        await first.WaitForClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        if (wrongMember is not null) await wrongMember.WaitForClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0 && host.Server.ActiveSessions == 0);
        await first.DisposeAsync();
        if (wrongMember is not null) await wrongMember.DisposeAsync();
        Assert.Equal(0, Volatile.Read(ref handlerCalls));

        // A lone member of an otherwise unknown group is closed by the bounded formation timeout.
        HttpLaneClient incomplete = await host.ConnectSingleLaneAsync(
            HttpLaneGroupAdmission.Create(HttpLaneGroupAdmission.NewGroupId(), HttpLaneGroupAdmission.NewCapability(), 0, 2));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 1);
        await incomplete.WaitForClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0 && host.Server.ActiveSessions == 0);
        await incomplete.DisposeAsync();
        Assert.Equal(0, Volatile.Read(ref handlerCalls));

        // Cleanup must leave capacity for a fresh valid group to form and serve one handler session.
        await using TlsBondHostingTestHost freshHost = await TlsBondHostingTestHost.StartAsync(handler, laneCount: 2);
        HttpLaneGroupAdmission freshGroup;
        await using (TlsBondedClient fresh = await TlsBondedClient.ConnectAsync(freshHost, laneCount: 2))
        {
            freshGroup = fresh.PrimaryGroup;
            await HostingTestWait.UntilAsync(() => freshHost.Server.ActiveSessions == 1 && Volatile.Read(ref handlerCalls) == 1);
            Assert.Equal(0, freshHost.Server.PendingGroups);
            Assert.True(fresh.Connection.Security.IsProductionReady);
        }
        await HostingTestWait.UntilAsync(() => freshHost.Server.ActiveSessions == 0 && freshHost.Server.PendingGroups == 0);

        Assert.All(host.Observations, observation =>
        {
            Assert.Equal("HTTP/2", observation.HttpProtocol);
            Assert.Equal(SslProtocols.Tls13, observation.TlsProtocol);
            Assert.True(observation.HasAuthorizationHeader);
        });
        Assert.Contains(host.Observations, observation => !observation.HasGroupHeaders);
        Assert.Contains(host.Observations, observation => observation.HasGroupHeaders);

        string logs = host.LogText;
        Assert.DoesNotContain(host.Token, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(unknownToken, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(groupId, logs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(capability, logs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(wrongCapability, logs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("X-Tsubasa-Group", logs, StringComparison.OrdinalIgnoreCase);
        // Framework diagnostics may name the "Bearer" scheme without including credential data.
        // Assert exact token, group and capability values are absent both here and for the fresh host.
        string freshLogs = freshHost.LogText;
        Assert.DoesNotContain(freshHost.Token, freshLogs, StringComparison.Ordinal);
        Assert.DoesNotContain(freshGroup.GroupId, freshLogs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(freshGroup.Capability, freshLogs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("X-Tsubasa-Group", freshLogs, StringComparison.OrdinalIgnoreCase);
    }

    private static HttpRequestMessage CreateRawRequest(Uri endpoint, string token, Action<HttpRequestMessage>? configure = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent([]),
        };
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        configure?.Invoke(request);
        return request;
    }

    private static void AddGroupHeaders(HttpRequestMessage request, string groupId, string capability, int index, int count)
    {
        request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.GroupIdHeader, groupId);
        request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.CapabilityHeader, capability);
        request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.LaneIndexHeader, index.ToString(System.Globalization.CultureInfo.InvariantCulture));
        request.Headers.TryAddWithoutValidation(HttpLaneGroupAdmission.LaneCountHeader, count.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    private static void AssertSafe(string body, string token, string groupId, string capability)
    {
        Assert.DoesNotContain(token, body, StringComparison.Ordinal);
        Assert.DoesNotContain(groupId, body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(capability, body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("X-Tsubasa-Group", body, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<HttpLaneClient?> TryConnectSingleLaneAsync(TlsBondHostingTestHost host, HttpLaneGroupAdmission group)
    {
        try
        {
            return await host.ConnectSingleLaneAsync(group);
        }
        catch (HttpLaneRejectedException)
        {
            return null;
        }
        catch (HttpRequestException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static async Task<Ts1Flow> AcceptedForAsync(ChannelReader<Ts1Flow> reader, uint flowId)
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        while (true)
        {
            Ts1Flow flow = await reader.ReadAsync(timeout.Token);
            if (flow.FlowId == flowId) return flow;
        }
    }

    private static byte[] Pattern(int length, int salt)
    {
        var bytes = new byte[length];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)((i * 31) + salt);
        return bytes;
    }

    private static async Task WriteAllAsync(Ts1Flow flow, byte[] data)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        int written = 0;
        while (written < data.Length)
        {
            int count = await flow.WriteAsync(data.AsMemory(written), timeout.Token);
            if (count == 0)
            {
                await Task.Delay(5, timeout.Token);
                continue;
            }
            Assert.InRange(count, 1, data.Length - written);
            written += count;
        }
    }

    private static async Task<byte[]> ReadAllAsync(Ts1Flow flow, int count)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var data = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = await flow.ReadAsync(data.AsMemory(read), timeout.Token);
            if (n == 0)
            {
                await Task.Delay(5, timeout.Token);
                continue;
            }
            Assert.InRange(n, 1, count - read);
            read += n;
        }
        return data;
    }
}
