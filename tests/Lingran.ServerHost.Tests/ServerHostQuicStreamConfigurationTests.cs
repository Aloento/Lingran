using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.QuicStreams;

namespace Lingran.ServerHost.Tests;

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
    public async Task Quic_stream_server_maps_optional_udp_exit_to_datagram_enablement_and_independent_allowlist()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        JsonObject tcpOnlyDocument = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        ServerConfig tcpOnlyConfig = HostConfigJson.Parse(tcpOnlyDocument);
        QuicStreamConfiguredOptions tcpOnly = await QuicStreamServerConfiguration.CreateAsync(
            tcpOnlyConfig, new ServerHostOptions(), CancellationToken.None);
        Assert.True(tcpOnly.Succeeded, HostConfigJson.Describe(tcpOnly.Diagnostics));
        Assert.False(tcpOnly.Options!.EnableDatagrams);
        Assert.Same(DenyAllUdpExitAuthorizer.Instance, tcpOnly.Options.UdpAuthorizer);
        Assert.IsType<SocketUdpExitConnector>(tcpOnly.Options.UdpConnector);

        JsonObject udpDocument = WithQuicStream(HostConfigJson.SelfSigned(port: 18444), store, port: 4444);
        udpDocument["quicStream"]!.AsObject()["udpExit"] = new JsonObject
        {
            ["allow"] = new JsonArray
            {
                new JsonObject
                {
                    ["cidr"] = "127.0.0.1/32",
                    ["ports"] = new JsonArray { 5353 },
                },
            },
        };
        ServerConfig udpConfig = HostConfigJson.Parse(udpDocument);
        QuicStreamConfiguredOptions udp = await QuicStreamServerConfiguration.CreateAsync(
            udpConfig, new ServerHostOptions(), CancellationToken.None);
        Assert.True(udp.Succeeded, HostConfigJson.Describe(udp.Diagnostics));
        Assert.True(udp.Options!.EnableDatagrams);
        Assert.IsType<UdpExitAllowlistAuthorizer>(udp.Options.UdpAuthorizer);
        Assert.IsType<SocketUdpExitConnector>(udp.Options.UdpConnector);
        Assert.Equal(4 * 1024 * 1024, Assert.IsType<SocketUdpExitConnector>(udp.Options.UdpConnector).SocketReceiveBufferBytes);
        Assert.True(await udp.Options.UdpAuthorizer.AuthorizeAsync(
            new UdpExitAuthorizationContext(4u, new UdpExitRequest(IPAddress.Loopback, 5353)), CancellationToken.None));
        Assert.False(await udp.Options.UdpAuthorizer.AuthorizeAsync(
            new UdpExitAuthorizationContext(4u, new UdpExitRequest(IPAddress.Loopback, 443)), CancellationToken.None));
        Assert.False(await udp.Options.UdpAuthorizer.AuthorizeAsync(
            new UdpExitAuthorizationContext(4u, new UdpExitRequest(IPAddress.Parse("203.0.113.10"), 5353)), CancellationToken.None));
        // The TCP allowlist (443) stays independent from the UDP allowlist (5353).
        Assert.True(await udp.Options.Authorizer.AuthorizeAsync(
            new TcpExitAuthorizationContext(4u, new TcpExitRequest(IPAddress.Loopback, 443)), CancellationToken.None));
        Assert.False(await udp.Options.Authorizer.AuthorizeAsync(
            new TcpExitAuthorizationContext(4u, new TcpExitRequest(IPAddress.Loopback, 5353)), CancellationToken.None));
    }

    [Fact]
    public async Task Quic_stream_server_defaults_to_bbr_for_legacy_v0_allows_cubic_and_fails_closed_for_http3_exit()
    {
        using var workspace = new TestDirectory();
        string store = CreateStoreDirectory(workspace);
        JsonObject legacyDefault = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        QuicStreamConfiguredOptions mappedDefault = await QuicStreamServerConfiguration.CreateAsync(
            HostConfigJson.Parse(legacyDefault), new ServerHostOptions(), CancellationToken.None);
        Assert.True(mappedDefault.Succeeded, HostConfigJson.Describe(mappedDefault.Diagnostics));
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr, mappedDefault.Options!.CongestionControlAlgorithm);
        Assert.Null(mappedDefault.Options.BbrInflightGain);
        Assert.Equal(1.5, mappedDefault.Options.EffectiveBbrInflightGain);

        JsonObject legacyTuned = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        legacyTuned["quicStream"]!.AsObject()["bbrInflightGain"] = 1.25;
        QuicStreamConfiguredOptions mappedTuned = await QuicStreamServerConfiguration.CreateAsync(
            HostConfigJson.Parse(legacyTuned), new ServerHostOptions(), CancellationToken.None);
        Assert.True(mappedTuned.Succeeded, HostConfigJson.Describe(mappedTuned.Diagnostics));
        Assert.Equal(1.25, mappedTuned.Options!.BbrInflightGain);
        Assert.Equal(1.25, mappedTuned.Options.EffectiveBbrInflightGain);

        JsonObject legacyDisabled = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        legacyDisabled["quicStream"]!.AsObject()["bbrInflightGain"] = 0;
        QuicStreamConfiguredOptions mappedDisabled = await QuicStreamServerConfiguration.CreateAsync(
            HostConfigJson.Parse(legacyDisabled), new ServerHostOptions(), CancellationToken.None);
        Assert.True(mappedDisabled.Succeeded, HostConfigJson.Describe(mappedDisabled.Diagnostics));
        Assert.Equal(0, mappedDisabled.Options!.BbrInflightGain);
        Assert.Null(mappedDisabled.Options.EffectiveBbrInflightGain);

        JsonObject legacyCubic = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        legacyCubic["quicStream"]!.AsObject()["congestionControl"] = "cubic";
        QuicStreamConfiguredOptions mappedCubic = await QuicStreamServerConfiguration.CreateAsync(
            HostConfigJson.Parse(legacyCubic), new ServerHostOptions(), CancellationToken.None);
        Assert.True(mappedCubic.Succeeded, HostConfigJson.Describe(mappedCubic.Diagnostics));
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, mappedCubic.Options!.CongestionControlAlgorithm);

        JsonObject http3Default = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 18443);
        http3Default["quicStream"]!.AsObject()["profile"] = "http3Exit";
        QuicStreamConfiguredOptions mappedHttp3 = await QuicStreamServerConfiguration.CreateAsync(
            HostConfigJson.Parse(http3Default), new ServerHostOptions(), CancellationToken.None);
        Assert.True(mappedHttp3.Succeeded, HostConfigJson.Describe(mappedHttp3.Diagnostics));
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, mappedHttp3.Options!.CongestionControlAlgorithm);

        JsonObject http3 = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 18443);
        http3["quicStream"]!.AsObject()["profile"] = "http3Exit";
        http3["quicStream"]!.AsObject()["congestionControl"] = "bbr";
        var rejected = await RunAsync(workspace, http3);
        Assert.NotEqual(0, rejected.ExitCode);
        string diagnostics = rejected.StandardOutput + rejected.StandardError;
        Assert.Contains("config.option_not_allowed", diagnostics, StringComparison.Ordinal);
        Assert.Contains("$.quicStream.congestionControl", diagnostics, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Quic_stream_fec_opt_in_is_explicit_and_cli_override_controls_the_profile()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        JsonObject document = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        document["quicStream"]!.AsObject()["fec"] = new JsonObject
        {
            ["enabled"] = true,
            ["maxBlockK"] = 32,
            ["maxSymbolBytes"] = 1200,
        };
        ServerConfig config = HostConfigJson.Parse(document);

        QuicStreamConfiguredOptions enabled = await QuicStreamServerConfiguration.CreateAsync(
            config, new ServerHostOptions(), CancellationToken.None);
        Assert.True(enabled.Succeeded, HostConfigJson.Describe(enabled.Diagnostics));
        Assert.True(enabled.Options!.Fec.Enabled);
        Assert.Equal(32, enabled.Options.Fec.MaxBlockK);
        Assert.Equal(1200, enabled.Options.Fec.MaxSymbolBytes);
        Assert.False(enabled.Options.EnableDatagrams);
        Assert.False(enabled.Options.Fec.UdpFec);

        QuicStreamConfiguredOptions disabled = await QuicStreamServerConfiguration.CreateAsync(
            config, new ServerHostOptions { EnableQuicFec = false }, CancellationToken.None);
        Assert.True(disabled.Succeeded, HostConfigJson.Describe(disabled.Diagnostics));
        Assert.False(disabled.Options!.Fec.Enabled);
        Assert.False(disabled.Options.EnableDatagrams);

        QuicStreamConfiguredOptions forced = await QuicStreamServerConfiguration.CreateAsync(
            HostConfigJson.Parse(WithQuicStream(HostConfigJson.SelfSigned(port: 18445), store, port: 4445)),
            new ServerHostOptions { EnableQuicFec = true }, CancellationToken.None);
        Assert.True(forced.Succeeded, HostConfigJson.Describe(forced.Diagnostics));
        Assert.True(forced.Options!.Fec.Enabled);
        Assert.False(forced.Options.EnableDatagrams);

        var enabledResult = await RunAsync(workspace, document);
        Assert.Equal(0, enabledResult.ExitCode);
        Assert.Contains(
            "quic-fec: enabled=true alpn=ts1-quic-fec/1 tcpFec=true udpFec=false maxBlockK=32 maxParityR=96 maxSymbolBytes=1200 blockFlushMs=10 targetResidual=0.002 maxOverheadRatio=1.25 reportIntervalMs=20 harqEnabled=true directRetransmitEnabled=true flowWindowBytes=33554432 connectionWindowBytes=67108864 maxBlocksAhead=512 allowPlainFallback=false",
            enabledResult.StandardOutput, StringComparison.Ordinal);
        var disabledResult = await RunAsync(workspace, document, "--no-quic-fec");
        Assert.Equal(0, disabledResult.ExitCode);
        Assert.Contains("quic-fec: enabled=false alpn=none", disabledResult.StandardOutput, StringComparison.Ordinal);
        var tunedResult = await RunAsync(workspace, document,
            "--quic-fec-block-k", "16", "--quic-fec-parity-r", "12", "--quic-fec-symbol-bytes", "1000",
            "--quic-fec-block-flush-ms", "7", "--quic-fec-target-residual", "0.005", "--quic-fec-max-overhead-ratio", "1.1",
            "--quic-fec-report-interval-ms", "15", "--no-quic-fec-harq", "--no-quic-fec-direct-retransmit",
            "--quic-fec-flow-window-bytes", "2097152", "--quic-fec-connection-window-bytes", "4194304",
            "--quic-fec-max-blocks-ahead", "64", "--quic-fec-allow-plain-fallback",
            "--quic-fec-tcp", "--no-quic-fec-udp");
        Assert.Equal(0, tunedResult.ExitCode);
        Assert.Contains(
            "quic-fec: enabled=true alpn=ts1-quic-fec/1 tcpFec=true udpFec=false maxBlockK=16 maxParityR=12 maxSymbolBytes=1000 blockFlushMs=7 targetResidual=0.005 maxOverheadRatio=1.1 reportIntervalMs=15 harqEnabled=false directRetransmitEnabled=false flowWindowBytes=2097152 connectionWindowBytes=4194304 maxBlocksAhead=64 allowPlainFallback=true",
            tunedResult.StandardOutput, StringComparison.Ordinal);
        var badValue = await RunAsync(workspace, document, "--quic-fec-block-k", "65");
        Assert.Equal(2, badValue.ExitCode);
        Assert.Contains("--quic-fec-block-k must be an integer between 8 and 64", badValue.StandardError, StringComparison.Ordinal);
        var duplicate = await RunAsync(workspace, document, "--quic-fec-harq", "--no-quic-fec-harq");
        Assert.Equal(2, duplicate.ExitCode);
        Assert.Contains("conflicts with an earlier QUIC-FEC tuning flag", duplicate.StandardError, StringComparison.Ordinal);
        var udpFlag = await RunAsync(workspace, document, "--quic-fec-udp");
        Assert.Equal(1, udpFlag.ExitCode);
        Assert.Contains("udpFec must be false", udpFlag.StandardError, StringComparison.Ordinal);
        var tcpDisabled = await RunAsync(workspace, document, "--no-quic-fec-tcp");
        Assert.Equal(1, tcpDisabled.ExitCode);
        Assert.Contains("tcpFec must be true", tcpDisabled.StandardError, StringComparison.Ordinal);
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
    public async Task Quic_stream_udp_fec_opt_in_is_explicit_and_cli_override_controls_the_tail_profile()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        JsonObject document = WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        document["quicStream"]!.AsObject()["udpFec"] = new JsonObject
        {
            ["enabled"] = true,
            ["mode"] = "tail",
            ["smallDatagramBytes"] = 100,
            ["smallMaxPacketsPerSecond"] = 75,
            ["tailMinLoss"] = 0.02,
            ["allowPlainFallback"] = false,
        };
        ServerConfig config = HostConfigJson.Parse(document);

        QuicStreamConfiguredOptions enabled = await QuicStreamServerConfiguration.CreateAsync(
            config, new ServerHostOptions(), CancellationToken.None);
        Assert.True(enabled.Succeeded, HostConfigJson.Describe(enabled.Diagnostics));
        Assert.True(enabled.Options!.UdpFec.Enabled);
        Assert.Equal(100, enabled.Options.UdpFec.SmallDatagramBytes);
        Assert.Equal(75, enabled.Options.UdpFec.SmallMaxPacketsPerSecond);
        Assert.Equal(0.02, enabled.Options.UdpFec.TailMinLoss);
        Assert.False(enabled.Options.UdpFec.AllowPlainFallback);
        Assert.False(enabled.Options.EnableDatagrams);
        Assert.Same(DenyAllUdpExitAuthorizer.Instance, enabled.Options.UdpAuthorizer);

        QuicStreamConfiguredOptions disabled = await QuicStreamServerConfiguration.CreateAsync(
            config, new ServerHostOptions { UdpFec = new UdpFecOverrides { Enabled = false } }, CancellationToken.None);
        Assert.True(disabled.Succeeded, HostConfigJson.Describe(disabled.Diagnostics));
        Assert.False(disabled.Options!.UdpFec.Enabled);
        Assert.False(disabled.Options.EnableDatagrams);

        QuicStreamConfiguredOptions forced = await QuicStreamServerConfiguration.CreateAsync(
            HostConfigJson.Parse(WithQuicStream(HostConfigJson.SelfSigned(port: 18445), store, port: 4445)),
            new ServerHostOptions { UdpFec = new UdpFecOverrides { Enabled = true } }, CancellationToken.None);
        Assert.True(forced.Succeeded, HostConfigJson.Describe(forced.Diagnostics));
        Assert.True(forced.Options!.UdpFec.Enabled);
        Assert.False(forced.Options.EnableDatagrams);
        Assert.Same(DenyAllUdpExitAuthorizer.Instance, forced.Options.UdpAuthorizer);

        var enabledResult = await RunAsync(workspace, document);
        Assert.Equal(0, enabledResult.ExitCode);
        Assert.Contains(
            "quic-udp-fec: enabled=true mode=tail smallDatagramBytes=100 smallMaxPacketsPerSecond=75 tailMinLoss=0.02 maxBlockK=64 maxParityR=96 maxSymbolBytes=1400 blockFlushMs=5 targetResidual=0.002 maxOverheadRatio=1.25 reportIntervalMs=50 flowWindowBytes=1048576 connectionWindowBytes=8388608 maxBlocksAhead=8 allowPlainFallback=false",
            enabledResult.StandardOutput, StringComparison.Ordinal);
        var disabledResult = await RunAsync(workspace, document, "--no-quic-udp-fec");
        Assert.Equal(0, disabledResult.ExitCode);
        Assert.Contains("quic-udp-fec: enabled=false mode=tail smallDatagramBytes=100", disabledResult.StandardOutput, StringComparison.Ordinal);

        JsonObject defaultsDocument = WithQuicStream(HostConfigJson.SelfSigned(port: 18446), store, port: 4446);
        var defaultsResult = await RunAsync(workspace, defaultsDocument);
        Assert.Equal(0, defaultsResult.ExitCode);
        Assert.Contains(
            "quic-udp-fec: enabled=false mode=both smallDatagramBytes=128 smallMaxPacketsPerSecond=200 tailMinLoss=0.005 maxBlockK=64 maxParityR=96 maxSymbolBytes=1400 blockFlushMs=5 targetResidual=0.002 maxOverheadRatio=1.25 reportIntervalMs=50 flowWindowBytes=1048576 connectionWindowBytes=8388608 maxBlocksAhead=8 allowPlainFallback=false",
            defaultsResult.StandardOutput, StringComparison.Ordinal);

        var tunedResult = await RunAsync(workspace, defaultsDocument,
            "--quic-udp-fec", "--quic-udp-fec-mode", "both", "--quic-udp-fec-small-bytes", "64",
            "--quic-udp-fec-small-pps", "50", "--quic-udp-fec-tail-min-loss", "0.01",
            "--quic-udp-fec-block-k", "16", "--quic-udp-fec-parity-r", "12",
            "--quic-udp-fec-symbol-bytes", "1000", "--quic-udp-fec-block-flush-ms", "7",
            "--quic-udp-fec-target-residual", "0.005", "--quic-udp-fec-max-overhead-ratio", "1.1",
            "--quic-udp-fec-report-interval-ms", "25", "--quic-udp-fec-flow-window-bytes", "524288",
            "--quic-udp-fec-connection-window-bytes", "2097152", "--quic-udp-fec-max-blocks-ahead", "4",
            "--quic-udp-fec-allow-plain-fallback");
        Assert.Equal(0, tunedResult.ExitCode);
        Assert.Contains(
            "quic-udp-fec: enabled=true mode=both smallDatagramBytes=64 smallMaxPacketsPerSecond=50 tailMinLoss=0.01 maxBlockK=16 maxParityR=12 maxSymbolBytes=1000 blockFlushMs=7 targetResidual=0.005 maxOverheadRatio=1.1 reportIntervalMs=25 flowWindowBytes=524288 connectionWindowBytes=2097152 maxBlocksAhead=4 allowPlainFallback=true",
            tunedResult.StandardOutput, StringComparison.Ordinal);

        var blockMode = await RunAsync(workspace, defaultsDocument, "--quic-udp-fec-mode", "block");
        Assert.Equal(0, blockMode.ExitCode);
        Assert.Contains("quic-udp-fec: enabled=false mode=block", blockMode.StandardOutput, StringComparison.Ordinal);

        var badFlowWindow = await RunAsync(workspace, defaultsDocument, "--quic-udp-fec",
            "--quic-udp-fec-flow-window-bytes", "2097152", "--quic-udp-fec-connection-window-bytes", "1048576");
        Assert.Equal(1, badFlowWindow.ExitCode);
        Assert.Contains("$.quicStream.udpFec", badFlowWindow.StandardError, StringComparison.Ordinal);
        var bothProfiles = await RunAsync(workspace, defaultsDocument, "--quic-fec", "--quic-udp-fec");
        Assert.Equal(1, bothProfiles.ExitCode);
        Assert.Contains("cannot be enabled together", bothProfiles.StandardError, StringComparison.Ordinal);
        var badValue = await RunAsync(workspace, defaultsDocument, "--quic-udp-fec-small-bytes", "1401");
        Assert.Equal(2, badValue.ExitCode);
        Assert.Contains("--quic-udp-fec-small-bytes must be an integer between 0 and 1400", badValue.StandardError, StringComparison.Ordinal);
        var duplicate = await RunAsync(workspace, defaultsDocument, "--quic-udp-fec", "--no-quic-udp-fec");
        Assert.Equal(2, duplicate.ExitCode);
        Assert.Contains("conflicts with an earlier QUIC-UDP-FEC tuning flag", duplicate.StandardError, StringComparison.Ordinal);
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
