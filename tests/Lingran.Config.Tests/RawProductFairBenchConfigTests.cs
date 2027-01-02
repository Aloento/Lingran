using System.Text.Json;
using Lingran.Config;

namespace Lingran.Config.Tests;

public sealed class RawProductFairBenchConfigTests
{
    private static string RunnerPath()
        => Path.Combine(AppContext.BaseDirectory, "fasttcp-raw.product.linux-arm64.runner.json");

    private static string RenderTemplate(string name)
    {
        using JsonDocument runner = JsonDocument.Parse(File.ReadAllText(RunnerPath()));
        string content = runner.RootElement.GetProperty("files").EnumerateArray()
            .Single(item => item.GetProperty("path").GetString() == "{runDir}/" + name)
            .GetProperty("content").GetString()!;
        return content.Replace("{runDir}", "/tmp/lfraw-lab-run", StringComparison.Ordinal)
            .Replace("{coverPort}", "19443", StringComparison.Ordinal)
            .Replace("{serverPort}", "18443", StringComparison.Ordinal)
            .Replace("{socksPort}", "1080", StringComparison.Ordinal)
            .Replace("{targetPort}", "5555", StringComparison.Ordinal);
    }

    [Fact]
    public void Raw_product_runner_server_template_parses_with_raw_streamcore_bind_and_cover_listener()
    {
        ConfigResult<ServerConfig> result = ConfigCodec.ParseServer(RenderTemplate("server.json"));
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics.Select(d => d.Code + " " + d.Path + ": " + d.Message)));
        ServerConfig server = result.GetDocumentOrThrow();
        Assert.NotNull(server.QuicStream);
        Assert.Equal(QuicStreamProfile.StreamCoreV1, server.QuicStream!.Profile);
        Assert.False(server.QuicStream.TcpFallbackEnabled);
        Assert.Equal(QuicStreamTlsBackend.Portable, server.QuicStream.TlsBackend);
        Assert.Equal("10.77.0.2", server.QuicStream.Bind);
        Assert.Equal(18443, server.QuicStream.Port);
        Assert.Equal(2, server.Listeners.Length);
        Assert.Contains(server.Listeners, listener => listener.Id == "primary" && listener.Bind == "10.88.0.2" && listener.Port == 19443);
        Assert.Contains(server.QuicStream.Allow, rule => rule.Cidr == "10.98.0.1/32" && rule.Ports.Contains(5555));
    }

    [Fact]
    public void Raw_product_runner_client_template_parses_as_explicit_lossywan_raw_exit_without_t1_fallback()
    {
        ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(RenderTemplate("client.json"));
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics.Select(d => d.Code + " " + d.Path + ": " + d.Message)));
        ClientConfig client = result.GetDocumentOrThrow();
        Assert.NotNull(client.LocalProxy);
        Assert.Equal("127.0.0.1", client.LocalProxy!.Bind);
        Assert.Equal(1080, client.LocalProxy.Port);
        ClientQuicStreamConfig quic = Assert.IsType<ClientQuicStreamConfig>(client.QuicStream);
        Assert.Equal(QuicStreamProfile.StreamCoreV1, quic.Profile);
        Assert.False(quic.TcpFallbackEnabled);
        Assert.Equal(QuicStreamTlsBackend.Portable, quic.TlsBackend);
        ClientFastTcpRawConfig raw = Assert.IsType<ClientFastTcpRawConfig>(quic.FastTcpRaw);
        Assert.Equal(new Uri("https://cover.example:19443/"), raw.CoverBaseUri);
        Assert.Equal("10.77.0.1", raw.LocalAddress);
        Assert.Equal("10.77.0.2", raw.ServerAddress);
        Assert.Equal("t2tun", raw.LinuxTunInterface);
        Assert.Equal("LINGRAN_FB_RAW_KEY", raw.AdmissionKeyEnv);
        Assert.Equal(FastTcpRawProtocolProfile.LossyWan, raw.ProtocolProfile);
        Assert.Single(client.Nodes);
        Assert.Equal("https://cover.example:18443/", client.Nodes[0].Endpoint);
        Assert.Equal("cover.example", client.Nodes[0].ServerName);
    }
}
