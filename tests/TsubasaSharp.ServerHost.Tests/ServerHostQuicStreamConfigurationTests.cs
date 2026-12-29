using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using TsubasaSharp.Auth;

namespace TsubasaSharp.ServerHost.Tests;

public sealed class ServerHostQuicStreamConfigurationTests
{
    internal static JsonObject WithQuicStream(
        JsonObject document, string storeDirectory, string bind = "127.0.0.1", int port = 4443, params int[] ports)
    {
        var allow = new JsonArray();
        foreach (var allowedPort in ports.Length == 0 ? [443] : ports)
            allow.Add(new JsonObject { ["cidr"] = "127.0.0.1/32", ["ports"] = new JsonArray { allowedPort } });
        document["quicStream"] = new JsonObject
        {
            ["bind"] = bind,
            ["port"] = port,
            ["tokenStoreDirectory"] = storeDirectory,
            ["allow"] = allow,
        };
        return document;
    }

    private static string CreateStoreDirectory(TestDirectory workspace)
    {
        var directory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(directory);
        return directory;
    }

    private static async Task<(int ExitCode, string StandardOutput, string StandardError)> RunAsync(
        TestDirectory workspace, JsonObject document, params string[] extraArguments)
    {
        var path = HostConfigJson.Write(workspace, document);
        using var output = new StringWriter();
        using var error = new StringWriter();
        string[] arguments = ["check-config", "--config", path, .. extraArguments];
        var exit = await ServerHostCommandLine.RunAsync(arguments, output, error);
        return (exit, output.ToString(), error.ToString());
    }

    [Fact]
    public async Task Check_config_accepts_quic_stream_and_reports_the_real_carrier_without_store_path()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var document = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        var result = await RunAsync(workspace, document);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("carrier: QUIC-STREAM/1", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains(
            "quic-stream: bind=127.0.0.1 port=4443 alpn=ts1-quic-stream/1 tls=TLS 1.3 allowRules=1 maxConcurrentSessions=4 maxConcurrentFlows=64",
            result.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain(store, result.StandardOutput + result.StandardError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_quic_stream_does_not_bind_its_udp_port()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        using var occupied = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)occupied.Client.LocalEndPoint!).Port;
        var document = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: port);
        var result = await RunAsync(workspace, document);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("port=" + port, result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("check-config: accepted", result.StandardOutput, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_rejects_quic_stream_with_http_lane_and_names_the_conflict()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var document = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        document["httpLane"] = new JsonObject
        {
            ["path"] = "/api/stream",
            ["tokenStoreDirectory"] = store,
            ["allow"] = new JsonArray
            {
                new JsonObject { ["cidr"] = "127.0.0.1/32", ["ports"] = new JsonArray { 443 } },
            },
        };
        var result = await RunAsync(workspace, document);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("check-config: rejected", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.QuicStreamHttpLaneConflict, result.StandardError, StringComparison.Ordinal);
        Assert.Contains("$.quicStream", result.StandardError, StringComparison.Ordinal);
        Assert.DoesNotContain("check-config: accepted", result.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain(store, result.StandardOutput + result.StandardError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_rejects_quic_stream_with_tls12_compatibility()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var document = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        var result = await RunAsync(workspace, document, "--tls12-compatibility");

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("check-config: rejected", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.QuicStreamTls12Conflict, result.StandardError, StringComparison.Ordinal);
        Assert.Contains("$.quicStream", result.StandardError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_rejects_missing_quic_stream_token_store_without_creating_or_leaking_it()
    {
        using var workspace = new TestDirectory();
        var missing = workspace.PathOf("quic-store-must-not-exist");
        var document = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), missing, port: 4443);
        var result = await RunAsync(workspace, document);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("check-config: rejected", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.QuicStreamCredentialStoreUnavailable, result.StandardError, StringComparison.Ordinal);
        Assert.Contains("$.quicStream.tokenStoreDirectory", result.StandardError, StringComparison.Ordinal);
        Assert.DoesNotContain(missing, result.StandardOutput + result.StandardError, StringComparison.Ordinal);
        Assert.False(Directory.Exists(missing));
    }

    [Fact]
    public async Task Check_config_rejects_corrupt_quic_stream_token_store_without_leaking_path()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        File.WriteAllText(Path.Combine(store, JsonFileBearerTokenStore.SnapshotFileName), "{not-json");
        var document = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        var result = await RunAsync(workspace, document);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("check-config: rejected", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.QuicStreamCredentialStoreUnavailable, result.StandardError, StringComparison.Ordinal);
        Assert.DoesNotContain(store, result.StandardOutput + result.StandardError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_rejects_invalid_quic_stream_bind_before_host_start()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var document = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, bind: "localhost", port: 4443);
        var result = await RunAsync(workspace, document);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("check-config: rejected", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("config.invalid_ip_address", result.StandardError, StringComparison.Ordinal);
        Assert.Contains("$.quicStream.bind", result.StandardError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Serve_rejects_missing_quic_stream_token_store_before_native_start()
    {
        using var workspace = new TestDirectory();
        var missing = workspace.PathOf("quic-serve-missing-store");
        var path = HostConfigJson.Write(workspace, WithQuicStream(HostConfigJson.SelfSigned(port: 18443), missing, port: 4443));
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(
            ["serve", "--config", path, "--ephemeral-ports-for-testing"], output, error);

        Assert.Equal(1, exit);
        Assert.Contains("serve: rejected", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("serve: listening", output.ToString(), StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.QuicStreamCredentialStoreUnavailable, error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(missing, output.ToString() + error.ToString(), StringComparison.Ordinal);
    }
}
