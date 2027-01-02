namespace Lingran.FairBench.Tests;

public sealed class RawProductRunnerTests
{
    private static string RunnerPath()
        => Path.Combine(AppContext.BaseDirectory, "fasttcp-raw.product.linux-arm64.runner.json");

    [Fact]
    public void Raw_product_runner_declares_its_own_tc_topology_and_configures_product_entry()
    {
        RunnerSpec spec = RunnerSpec.Load(RunnerPath());
        Assert.Equal("lingran-fasttcp-raw-product-linux-arm64", spec.Name);
        RunnerShapingValidation.Validate(spec.Shaping, fairBenchShapingActive: false);
        Assert.Throws<ArgumentException>(() => RunnerShapingValidation.Validate(spec.Shaping, fairBenchShapingActive: true));
        Assert.True(spec.Shaping.Shaped);
        Assert.Equal("runner", spec.Shaping.Owner);
        Assert.Equal("tc-netem", spec.Shaping.Kind);
        Assert.True(spec.Shaping.KernelSoftirqCpuExcluded);
        Assert.NotEmpty(spec.Shaping.Topology);
        Assert.NotEmpty(spec.Shaping.Commands);
        Assert.NotEmpty(spec.Shaping.Limitations);
        Assert.NotEmpty(spec.Shaping.CpuAccounting);

        Assert.Equal("10.98.0.1", spec.TargetHost);
        Assert.Equal("10.99.0.2", spec.Socks5.Host);
        Assert.Equal("{socksPort}", spec.Socks5.Port);
        Assert.Equal("/usr/sbin/ip", spec.Server.Exe);
        Assert.Equal("/usr/sbin/ip", spec.Client.Exe);
        Assert.Equal("lfraws", spec.Server.Args[2]);
        Assert.Equal("lfrawc", spec.Client.Args[2]);
        Assert.Contains("--fasttcp-raw-linux-tun", spec.Server.Args);
        Assert.Contains("--fasttcp-raw-protocol-profile", spec.Server.Args);
        Assert.Contains("lossy-wan", spec.Server.Args);
        Assert.Contains("--fasttcp-bootstrap-port", spec.Server.Args);
        Assert.Contains("--fasttcp-bootstrap-token-store", spec.Server.Args);
        Assert.Contains("{runDir}/fixtures/token-store", spec.Server.Args);
        Assert.Contains("fasttcp-raw:", spec.Server.ReadyLogs);
        Assert.Contains("profile: streamCoreV1", spec.Server.ReadyLogs);
        Assert.Contains("protocolProfile=lossy-wan", spec.Server.ReadyLogs);
        Assert.DoesNotContain(spec.Server.ReadyLogs, line => line.Contains("fasttcp-bootstrap:", StringComparison.Ordinal));
        Assert.Contains("carrier: FastTCP raw", spec.Client.ReadyLogs);
        Assert.Equal("10.99.0.2:{socksPort}", spec.Client.ReadyTcp);
        Assert.True(spec.Client.Env.ContainsKey("SSL_CERT_FILE"));
        Assert.True(spec.Client.Env.ContainsKey("LINGRAN_FAIR_EDGE_TOKEN"));
        Assert.Equal("1", spec.Client.Env["LINGRAN_FASTTCP_RAW_DIAG"]);
        Assert.Equal("1", spec.Server.Env["LINGRAN_FASTTCP_RAW_DIAG"]);
        Assert.Contains(spec.Shaping.Commands, command => command.Contains("INPUT", StringComparison.Ordinal) && command.Contains("lingran-raw-fairbench-input", StringComparison.Ordinal) && command.Contains("frs-h", StringComparison.Ordinal));

        RunnerSetup setup = Assert.Single(spec.Setup);
        Assert.Equal("{upstreamDir}/Lingran.FastTcp.Experiment", setup.Exe);
        Assert.Equal("raw-fairbench-net", setup.Args[0]);
        Assert.Contains("--mode", setup.Args);
        Assert.Contains("setup", setup.Args);
        Assert.Contains("--reverse-loss-pct", setup.Args);
        RunnerSetup cleanup = Assert.Single(spec.Cleanup);
        Assert.Equal("{upstreamDir}/Lingran.FastTcp.Experiment", cleanup.Exe);
        Assert.Contains("cleanup", cleanup.Args);

        RunnerFile serverFile = Assert.Single(spec.Files, file => file.Path.EndsWith("server.json", StringComparison.Ordinal));
        Assert.Contains("\"port\": {serverPort}", serverFile.Content, StringComparison.Ordinal);
        Assert.Contains("\"port\": {coverPort}", serverFile.Content, StringComparison.Ordinal);
        Assert.Contains("streamCoreV1", serverFile.Content, StringComparison.Ordinal);
        Assert.Contains("\"tlsBackend\": \"portable\"", serverFile.Content, StringComparison.Ordinal);
        Assert.Contains("{targetPort}", serverFile.Content, StringComparison.Ordinal);
        Assert.DoesNotContain("\"{targetPort}\"", serverFile.Content, StringComparison.Ordinal);
        RunnerFile clientFile = Assert.Single(spec.Files, file => file.Path.EndsWith("client.json", StringComparison.Ordinal));
        Assert.Contains("\"port\": {socksPort}", clientFile.Content, StringComparison.Ordinal);
        Assert.Contains("\"endpoint\": \"https://cover.example:{serverPort}/\"", clientFile.Content, StringComparison.Ordinal);
        Assert.Contains("\"coverBaseUri\": \"https://cover.example:{coverPort}/\"", clientFile.Content, StringComparison.Ordinal);
        Assert.Contains("\"protocolProfile\": \"lossyWan\"", clientFile.Content, StringComparison.Ordinal);
        Assert.Contains("\"destinationCidr\": [\n            \"10.98.0.1/32\"\n          ]", clientFile.Content, StringComparison.Ordinal);
    }
}
