using System.Globalization;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.Cover.Certificates;
using TsubasaSharp.QuicStreams;

namespace TsubasaSharp.ServerHost.Tests;

[Collection(ThinQuicServerHostNativeCollection.Name)]
public sealed class ServerHostQuicStreamNativeTests
{
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(30);

    private static string CreateStoreDirectory(TestDirectory workspace)
    {
        var directory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(directory);
        return directory;
    }

    private static int ParsePort(string output, string linePrefix)
    {
        string line = output.Split('\n')
            .Select(static text => text.TrimEnd('\r'))
            .First(text => text.StartsWith(linePrefix, StringComparison.Ordinal));
        string token = line.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .First(static part => part.StartsWith("port=", StringComparison.Ordinal));
        return int.Parse(token["port=".Length..], NumberStyles.None, CultureInfo.InvariantCulture);
    }

    [ThinQuicFact]
    public async Task Quic_stream_server_host_starts_from_config_and_releases_ports_and_certificate_on_dispose()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var document = ServerHostQuicStreamConfigurationTests.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        var config = HostConfigJson.Parse(document);
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        };

        var created = await QuicStreamServerConfiguration.CreateAsync(config, options, CancellationToken.None);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        Assert.Equal(0, provider.Calls);

        QuicStreamServerHost host = await QuicStreamServerHost.StartAsync(config, created.Options!, options);
        Assert.Equal(1, provider.Calls);
        int coverPort;
        int quicPort;
        try
        {
            coverPort = host.Host.BoundPort;
            quicPort = host.DirectEndPoint.Port;
            Assert.Equal(IPAddress.Loopback, host.DirectEndPoint.Address);
            Assert.True(coverPort > 0);
            Assert.True(quicPort > 0);
            Assert.NotEqual(coverPort, quicPort);
            Assert.False(host.Host.HttpLaneEnabled);
            Assert.Equal(64 * 1024 * 1024, host.SuppliedOptions.ConnectionFlowControlWindowBytes);
        }
        finally
        {
            await host.DisposeAsync();
        }

        Assert.True(source.Disposed);
        HostProcess.WaitUntilPortCanBindAsync(coverPort);
        using var udpProbe = new UdpClient();
        udpProbe.Client.ExclusiveAddressUse = true;
        udpProbe.Client.Bind(new IPEndPoint(IPAddress.Loopback, quicPort));
    }

    [ThinQuicFact]
    public async Task Serve_from_config_starts_thin_quic_listener_beside_cover_and_stops_on_cancel()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var path = HostConfigJson.Write(workspace, ServerHostQuicStreamConfigurationTests.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443, brandName: "Thin Serve Brand"), store, port: 4443));
        using var output = new CapturingTextWriter();
        using var error = new CapturingTextWriter();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        Task<int> run = ServerHostCommandLine.RunAsync(
            ["serve", "--config", path, "--ephemeral-ports-for-testing"], output, error, cancellation.Token);
        try
        {
            await HostProcess.WaitUntilAsync(
                () => output.Text.Contains("quic-stream:", StringComparison.Ordinal)
                      && output.Text.Contains("serve: listening", StringComparison.Ordinal),
                StartupTimeout,
                "The thin QUIC serve startup summary was not printed. stderr: " + error.Text);

            string stdout = output.Text;
            Assert.Contains("serve: listening", stdout, StringComparison.Ordinal);
            Assert.Contains("carrier: QUIC-STREAM/1", stdout, StringComparison.Ordinal);
            string thinLine = stdout.Split('\n')
                .Select(static line => line.Trim())
                .First(static line => line.StartsWith("quic-stream:", StringComparison.Ordinal));
            Assert.Contains("address=127.0.0.1", thinLine, StringComparison.Ordinal);
            Assert.Contains("alpn=ts1-quic-stream/1", thinLine, StringComparison.Ordinal);
            Assert.Contains("tls=TLS 1.3", thinLine, StringComparison.Ordinal);
            Assert.Contains("mode: welcome", stdout, StringComparison.Ordinal);
            int quicPort = ParsePort(stdout, "quic-stream:");
            int coverPort = ParsePort(stdout, "listener:");
            Assert.True(quicPort > 0);
            Assert.True(coverPort > 0);
            Assert.DoesNotContain(store, stdout + error.Text, StringComparison.Ordinal);
            Assert.False(run.IsCompleted, "The serve command exited before cancellation. stderr: " + error.Text);

            cancellation.Cancel();
            int exit = await run.WaitAsync(StopTimeout);
            Assert.Equal(0, exit);
            Assert.Contains("serve: stopping", output.Text, StringComparison.Ordinal);
            Assert.Contains("serve: stopped", output.Text, StringComparison.Ordinal);
            Assert.Equal(string.Empty, error.Text);
            HostProcess.WaitUntilPortCanBindAsync(coverPort);
            using var udpProbe = new UdpClient();
            udpProbe.Client.ExclusiveAddressUse = true;
            udpProbe.Client.Bind(new IPEndPoint(IPAddress.Loopback, quicPort));
        }
        finally
        {
            if (!run.IsCompleted)
            {
                cancellation.Cancel();
                try { await run.WaitAsync(TimeSpan.FromSeconds(10)); }
                catch (Exception) { }
            }
        }
    }
}
