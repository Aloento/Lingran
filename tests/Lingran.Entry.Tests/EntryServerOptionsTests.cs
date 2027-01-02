using System.Net;
using System.Net.Sockets;

namespace Lingran.Entry.Tests;

public class EntryServerOptionsTests
{
    [Fact]
    public void Defaults_are_a_loopback_only_mixed_listener_on_7890()
    {
        var options = new EntryServerOptions();

        Assert.Equal(new IPEndPoint(IPAddress.Loopback, 7890), options.ListenEndPoint);
        Assert.Equal(7890, EntryServerOptions.DefaultMixedPort);
        Assert.Equal(7891, EntryServerOptions.DefaultLanSharePort);
        Assert.False(options.AllowLan);
        Assert.Null(options.CredentialVerifier);
        Assert.Null(options.AllowedSources);
        Assert.Equal(EntrySourceAcl.Loopback, options.EffectiveAllowedSources);
        Assert.Equal(512, options.MaxConnections);
        Assert.Equal(64, options.MaxConnectionsPerSource);
        Assert.Equal(0, options.MaxUploadBytesPerSecond);
        Assert.Equal(0, options.MaxDownloadBytesPerSecond);
        Assert.Equal(TimeSpan.FromSeconds(30), options.HandshakeTimeout);
        Assert.Equal(16 * 1024, options.MaxHttpHeaderBytes);
        Assert.Equal(32, options.MaxUdpFlowsPerAssociation);
        Assert.Equal(65507, options.MaxUdpDatagramBytes);
        Assert.Equal(16 * 1024, options.RelayBufferSize);
        Assert.Equal(0, options.AcceptedReceiveBufferBytes);
        Assert.Equal(0, options.AcceptedReceiveBufferSteadyBytes);
        Assert.Equal(0, options.AcceptedReceiveBufferRampMilliseconds);
        Assert.Equal(0, options.AcceptedReceiveBufferRampAfterBytes);
    }

    [Fact]
    public void Non_loopback_listener_without_explicit_lan_opt_in_is_rejected_before_binding()
    {
        var options = new EntryServerOptions { ListenEndPoint = new IPEndPoint(IPAddress.Any, 0) };

        Assert.Throws<ArgumentException>(() => new EntryServer(options, new TestDispatcher()));
    }

    [Fact]
    public void Lan_mode_requires_an_explicit_allow_list_and_a_verifier()
    {
        var noVerifier = new EntryServerOptions
        {
            AllowLan = true,
            AllowedSources = EntrySourceAcl.Loopback,
        };
        var noAcl = new EntryServerOptions
        {
            AllowLan = true,
            CredentialVerifier = new TestVerifier(),
        };

        Assert.Throws<ArgumentException>(() => new EntryServer(noVerifier, new TestDispatcher()));
        Assert.Throws<ArgumentException>(() => new EntryServer(noAcl, new TestDispatcher()));
    }

    [Fact]
    public async Task Lan_opt_in_with_acl_and_verifier_is_constructible_without_starting()
    {
        var options = new EntryServerOptions
        {
            AllowLan = true,
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowedSources = EntrySourceAcl.Loopback,
            CredentialVerifier = new TestVerifier(),
        };

        await using var server = new EntryServer(options, new TestDispatcher());

        Assert.False(server.IsRunning);
        Assert.Equal(IPAddress.Loopback, server.BoundEndPoint.Address);
        await server.StopAsync().WaitAsync(TestTimeout.Default);
        Assert.False(server.IsRunning);
    }

    [Fact]
    public void Invalid_limits_are_rejected()
    {
        Func<EntryServerOptions>[] invalid =
        [
            () => new EntryServerOptions { MaxConnections = 0 },
            () => new EntryServerOptions { MaxConnectionsPerSource = 0 },
            () => new EntryServerOptions { MaxHttpHeaderBytes = 511 },
            () => new EntryServerOptions { MaxHttpHeaderBytes = (1024 * 1024) + 1 },
            () => new EntryServerOptions { MaxUdpFlowsPerAssociation = 0 },
            () => new EntryServerOptions { MaxUdpDatagramBytes = 511 },
            () => new EntryServerOptions { MaxUdpDatagramBytes = 65508 },
            () => new EntryServerOptions { RelayBufferSize = 511 },
            () => new EntryServerOptions { AcceptedReceiveBufferBytes = 4095 },
            () => new EntryServerOptions { AcceptedReceiveBufferBytes = (16 * 1024 * 1024) + 1 },
            () => new EntryServerOptions { AcceptedReceiveBufferSteadyBytes = 4095, AcceptedReceiveBufferRampMilliseconds = 100 },
            () => new EntryServerOptions { AcceptedReceiveBufferSteadyBytes = (16 * 1024 * 1024) + 1, AcceptedReceiveBufferRampMilliseconds = 100 },
            () => new EntryServerOptions { AcceptedReceiveBufferRampMilliseconds = -1 },
            () => new EntryServerOptions { AcceptedReceiveBufferRampMilliseconds = 60_001 },
            () => new EntryServerOptions { AcceptedReceiveBufferRampAfterBytes = 4095 },
            () => new EntryServerOptions { AcceptedReceiveBufferRampAfterBytes = (256 * 1024 * 1024) + 1 },
            () => new EntryServerOptions { AcceptedReceiveBufferSteadyBytes = 128 * 1024 },
            () => new EntryServerOptions { AcceptedReceiveBufferBytes = 64 * 1024, AcceptedReceiveBufferSteadyBytes = 32 * 1024, AcceptedReceiveBufferRampMilliseconds = 100 },
            () => new EntryServerOptions { MaxUploadBytesPerSecond = -1 },
            () => new EntryServerOptions { MaxDownloadBytesPerSecond = -1 },
            () => new EntryServerOptions { HandshakeTimeout = TimeSpan.Zero },
        ];

        foreach (Func<EntryServerOptions> create in invalid)
            Assert.ThrowsAny<ArgumentException>(() => new EntryServer(create(), new TestDispatcher()));
    }

    [Fact]
    public async Task Receive_buffer_ramp_by_forwarded_bytes_is_constructible()
    {
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AcceptedReceiveBufferBytes = 32 * 1024,
            AcceptedReceiveBufferSteadyBytes = 128 * 1024,
            AcceptedReceiveBufferRampAfterBytes = 8 * 1024 * 1024,
        };
        await using var server = new EntryServer(options, new TestDispatcher());
        Assert.False(server.IsRunning);
    }
}
