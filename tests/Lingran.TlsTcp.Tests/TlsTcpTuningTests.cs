using System.Net;
using System.Net.Sockets;

namespace Lingran.TlsTcp.Tests;

public sealed class TlsTcpTuningTests
{
    private static string? Env(IReadOnlyDictionary<string, string?> values, string name)
        => values.TryGetValue(name, out string? value) ? value : null;

    [Fact]
    public void Socket_tuning_leaves_defaults_untouched_without_environment()
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        Socket socket = client.Client;
        int send = socket.SendBufferSize;
        int receive = socket.ReceiveBufferSize;
        TlsTcpSocketTuning.Apply(client, static _ => null);
        Assert.Equal(send, socket.SendBufferSize);
        Assert.Equal(receive, socket.ReceiveBufferSize);
    }

    [Fact]
    public void Socket_tuning_applies_configured_send_and_receive_buffers()
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        var values = new Dictionary<string, string?>
        {
            ["LINGRAN_TLS_TCP_TCP_SNDBUF"] = "1048576",
            ["LINGRAN_TLS_TCP_TCP_RCVBUF"] = "2097152",
        };
        TlsTcpSocketTuning.Apply(client, name => Env(values, name));
        // Linux doubles SO_SNDBUF/SO_RCVBUF in getsockopt; Windows reports the set value.
        Assert.InRange(client.Client.SendBufferSize, 1048576, 2 * 1048576);
        Assert.InRange(client.Client.ReceiveBufferSize, 2097152, 2 * 2097152);
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("-1")]
    [InlineData("0")]
    [InlineData("4095")]
    [InlineData("67108865")]
    public void Socket_tuning_ignores_invalid_buffer_values(string configured)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        Socket socket = client.Client;
        int send = socket.SendBufferSize;
        int receive = socket.ReceiveBufferSize;
        var values = new Dictionary<string, string?>
        {
            ["LINGRAN_TLS_TCP_TCP_SNDBUF"] = configured,
            ["LINGRAN_TLS_TCP_TCP_RCVBUF"] = configured,
        };
        TlsTcpSocketTuning.Apply(client, name => Env(values, name));
        Assert.Equal(send, socket.SendBufferSize);
        Assert.Equal(receive, socket.ReceiveBufferSize);
    }

    [Fact]
    public void Listener_tuning_applies_configured_buffers_before_start()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            var values = new Dictionary<string, string?>
            {
                ["LINGRAN_TLS_TCP_TCP_SNDBUF"] = "524288",
                ["LINGRAN_TLS_TCP_TCP_RCVBUF"] = "786432",
            };
            TlsTcpSocketTuning.ApplyListener(listener, name => Env(values, name));
            Assert.InRange(listener.Server.SendBufferSize, 524288, 2 * 524288);
            Assert.InRange(listener.Server.ReceiveBufferSize, 786432, 2 * 786432);
            listener.Start();
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void Socket_tuning_congestion_hook_never_throws_on_invalid_or_missing_module()
    {
        foreach (string algorithm in new[] { "bbr", "cubic", "not_a_real_algo", "bad value", "ABCDEFGHIJKLMNOP" })
        {
            using var client = new TcpClient(AddressFamily.InterNetwork);
            var values = new Dictionary<string, string?> { ["LINGRAN_TLS_TCP_TCP_CONGESTION"] = algorithm };
            TlsTcpSocketTuning.Apply(client, name => Env(values, name));
            Assert.NotNull(client.Client);
        }
    }

    [Fact]
    public void Flow_tuning_parses_threshold_and_clamps_to_flow_window()
    {
        Assert.Equal(262144, TlsTcpFlowTuning.WindowUpdateThresholdBytes(4 * 1024 * 1024, static _ => null));
        Assert.Equal(262144, TlsTcpFlowTuning.WindowUpdateThresholdBytes(4 * 1024 * 1024, static _ => ""));
        Assert.Equal(4096, TlsTcpFlowTuning.WindowUpdateThresholdBytes(4096, static _ => null));
        var valid = new Dictionary<string, string?> { [TlsTcpFlowTuning.WindowUpdateThresholdVariable] = "262144" };
        Assert.Equal(262144, TlsTcpFlowTuning.WindowUpdateThresholdBytes(4 * 1024 * 1024, name => Env(valid, name)));
        var large = new Dictionary<string, string?> { [TlsTcpFlowTuning.WindowUpdateThresholdVariable] = "1048576" };
        Assert.Equal(4096, TlsTcpFlowTuning.WindowUpdateThresholdBytes(4096, name => Env(large, name)));
        foreach (string invalid in new[] { "abc", "-1", "0", "1023", "16777217" })
        {
            var bad = new Dictionary<string, string?> { [TlsTcpFlowTuning.WindowUpdateThresholdVariable] = invalid };
            Assert.Equal(262144, TlsTcpFlowTuning.WindowUpdateThresholdBytes(4 * 1024 * 1024, name => Env(bad, name)));
        }
    }
}
