using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Look;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.Protocol;
using TsubasaSharp.Streams;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CliLookRelayTests
{
    private const string SamplePassword = "look-test-password-0123456789abcdef";

    [Fact]
    public void Parse_LookQuic_SelectsLookOnRelayAndSocks5()
    {
        RunOptions relay = CommandLine.Parse(new[]
        {
            "relay", "--listen", "127.0.0.1:42000", "--password", SamplePassword,
            "--look", "quic", "--look-site", "127.0.0.1:4443",
        }, _ => null);
        Assert.Equal("quic", relay.Look);
        Assert.Null(relay.LookName);
        Assert.Equal(new IPEndPoint(IPAddress.Loopback, 4443), relay.LookSite);
        Assert.Equal(CarrierSelectionMode.Udp, relay.Carrier);
        Assert.Null(relay.Obfs);

        RunOptions socks5 = CommandLine.Parse(new[]
        {
            "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", SamplePassword,
            "--look", "quic", "--look-name", "www.example.test", "--carrier", "auto",
        }, _ => null);
        Assert.Equal("quic", socks5.Look);
        Assert.Equal("www.example.test", socks5.LookName);
        Assert.Equal(CarrierSelectionMode.Udp, socks5.Carrier);
        Assert.Null(socks5.LookSite);
    }

    [Theory]
    [InlineData("relay", "--look-site", "127.0.0.1:4443")]
    [InlineData("socks5", "--look-name", "www.example.test")]
    public void Parse_LookQuic_ExplicitFakeTcpSelectsTlsRecordLookCarrier(string command, string requiredOption, string requiredValue)
    {
        string[] args = command == "relay"
            ? new[] { command, "--listen", "127.0.0.1:42000", "--password", SamplePassword, "--look", "quic", requiredOption, requiredValue, "--carrier", "fake-tcp" }
            : new[] { command, "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", SamplePassword, "--look", "quic", requiredOption, requiredValue, "--carrier", "fake-tcp" };
        RunOptions options = CommandLine.Parse(args, _ => null);
        Assert.Equal("quic", options.Look);
        Assert.Equal(CarrierSelectionMode.FakeTcp, options.Carrier);
    }

    [Theory]
    [InlineData(new[] { "relay", "--listen", "127.0.0.1:42000", "--password", "PW", "--look", "quic" }, "requires --look-site")]
    [InlineData(new[] { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", "PW", "--look", "quic" }, "requires --look-name")]
    [InlineData(new[] { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", "PW", "--look", "quic", "--look-name", "www.example.test", "--obfs" }, "cannot be combined")]
    [InlineData(new[] { "relay", "--listen", "127.0.0.1:42000", "--password", "PW", "--look", "quic", "--look-site", "127.0.0.1:443", "--obfs" }, "cannot be combined")]
    [InlineData(new[] { "relay", "--listen", "127.0.0.1:42000", "--password", "PW", "--look", "quic", "--look-site", "127.0.0.1:443", "--pq", "off" }, "inherently hybrid post-quantum")]
    [InlineData(new[] { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", "PW", "--look", "quic", "--look-name", "www.example.test", "--pq", "off" }, "inherently hybrid post-quantum")]
    [InlineData(new[] { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", "PW", "--look-name", "www.example.test" }, "require --look quic")]
    [InlineData(new[] { "client", "--listen", "127.0.0.1:42000", "--server", "127.0.0.1:42001", "--password", "PW", "--look", "quic" }, "only supported by relay and socks5")]
    [InlineData(new[] { "relay", "--listen", "127.0.0.1:42000", "--password", "PW", "--look", "tls" }, "expected quic")]
    [InlineData(new[] { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", "PW", "--look", "quic", "--look-name", "bad name" }, "expected a DNS host name")]
    [InlineData(new[] { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", "PW", "--look", "quic", "--look-name", "127.0.0.1" }, "expected a DNS host name")]
    [InlineData(new[] { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", "PW", "--look", "quic", "--look-name", "www.example.test", "--obfs-prefix", "tls" }, "requires --obfs")]
    public void Parse_LookQuic_RejectsConflictsAndMissingPieces(string[] args, string expected)
    {
        CommandLineException ex = Assert.Throws<CommandLineException>(() => CommandLine.Parse(args, _ => null));
        Assert.Contains(expected, ex.Message);
    }

    [Theory]
    [InlineData("auto", PostQuantumPolicy.Opportunistic)]
    [InlineData("require", PostQuantumPolicy.Required)]
    public void Parse_LookQuic_AcceptsAutoAndRequiredPostQuantumPolicy(string mode, PostQuantumPolicy expected)
    {
        RunOptions relay = CommandLine.Parse(new[]
        {
            "relay", "--listen", "127.0.0.1:42000", "--password", SamplePassword,
            "--look", "quic", "--look-site", "127.0.0.1:4443", "--pq", mode,
        }, _ => null);
        Assert.Equal(expected, relay.PostQuantum);
        RunOptions socks5 = CommandLine.Parse(new[]
        {
            "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", SamplePassword,
            "--look", "quic", "--look-name", "www.example.test", "--pq" + "=" + mode,
        }, _ => null);
        Assert.Equal(expected, socks5.PostQuantum);
    }


    [Fact]
    public void Parse_ProfileLookName_EnablesLookAndCanBeOverridden()
    {
        using var directory = new TempDirectory();
        string path = Path.Combine(directory.Path, "profile.json");
        const string environmentName = "TSUBASA_LOOK_TEST_PASSWORD";
        var profile = new ClientProfile
        {
            Name = "look-profile",
            ServerHost = "127.0.0.1",
            ServerPort = 42000,
            PasswordEnvironmentVariable = environmentName,
            FecGeneration = 16,
            FecRepairs = 0,
            Harq = false,
            Reorder = false,
            ObfsPrefix = ObfsPrefix.Off,
            LookName = "www.example.test",
        };
        new ProfileStore(path).Save(profile);
        string? Environment(string name) => name == environmentName ? SamplePassword : null;

        RunOptions fromProfile = CommandLine.Parse(new[] { "socks5", "--profile", path }, Environment);
        Assert.Equal("quic", fromProfile.Look);
        Assert.Equal("www.example.test", fromProfile.LookName);
        Assert.Equal(CarrierSelectionMode.Udp, fromProfile.Carrier);

        RunOptions overridden = CommandLine.Parse(new[] { "socks5", "--profile", path, "--look-name", "other.example.test", "--carrier", "udp" }, Environment);
        Assert.Equal("other.example.test", overridden.LookName);
        Assert.Equal(CarrierSelectionMode.Udp, overridden.Carrier);

        string json = File.ReadAllText(path);
        Assert.Contains("\"lookName\": \"www.example.test\"", json);
    }

    [Fact]
    public void ClientProfile_LookName_RejectsObfsFakeTcpAndInvalidNames()
    {
        ClientProfile Base() => new()
        {
            Name = "look-profile",
            ServerHost = "127.0.0.1",
            ServerPort = 42000,
            PasswordEnvironmentVariable = "TSUBASA_PASSWORD",
            FecGeneration = 16,
            FecRepairs = 0,
            Harq = false,
            Reorder = false,
            ObfsPrefix = ObfsPrefix.Off,
        };

        Assert.Throws<ClientProfileValidationException>(() => (Base() with { LookName = "www.example.test", ObfsPrefix = ObfsPrefix.Random }).Validate());
        Assert.Throws<ClientProfileValidationException>(() => (Base() with { LookName = "www.example.test", Carrier = CarrierSelectionMode.FakeTcp }).Validate());
        Assert.Throws<ClientProfileValidationException>(() => (Base() with { LookName = "-bad.example.test" }).Validate());
        Assert.Throws<ClientProfileValidationException>(() => (Base() with { LookName = "192.0.2.1" }).Validate());
        (Base() with { LookName = "www.example.test", Carrier = CarrierSelectionMode.Auto }).Validate();
        (Base() with { Carrier = CarrierSelectionMode.FakeTcp }).Validate();
    }




    [Fact]
    public void Parse_LookShape_LoadsFirstValidSampleAndRejectsBadInput()
    {
        using var directory = new TempDirectory();
        string path = Path.Combine(directory.Path, "shape.json");
        File.WriteAllText(path, ShapeJson(1400));
        RunOptions relay = CommandLine.Parse(new[]
        {
            "relay", "--listen", "127.0.0.1:42000", "--password", SamplePassword,
            "--look", "quic", "--look-site", "127.0.0.1:4443", "--look-shape", path,
        }, _ => null);
        Assert.NotNull(relay.LookShape);
        Assert.Equal(new[] { 1250, 1400, 1250 }, relay.LookShape!.Datagrams.Select(d => d.Size).ToArray());
        Assert.Equal(new[] { QuicPacketClass.Initial, QuicPacketClass.Handshake, QuicPacketClass.Handshake }, relay.LookShape.Datagrams.Select(d => d.Packets[0].Class).ToArray());

        Assert.Contains("require --look quic", Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
        {
            "relay", "--listen", "127.0.0.1:42000", "--password", SamplePassword, "--look-shape", path,
        }, _ => null)).Message);
        Assert.Contains("only supported by the relay", Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
        {
            "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:42000", "--password", SamplePassword,
            "--look", "quic", "--look-name", "www.example.test", "--look-shape", path,
        }, _ => null)).Message);
        Assert.Contains("--look-shape", Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
        {
            "relay", "--listen", "127.0.0.1:42000", "--password", SamplePassword, "--look", "quic", "--look-site", "127.0.0.1:4443",
            "--look-shape", Path.Combine(directory.Path, "missing.json"),
        }, _ => null)).Message);
        string invalid = Path.Combine(directory.Path, "invalid.json");
        File.WriteAllText(invalid, "{\"schemaVersion\":2}");
        Assert.Contains("--look-shape", Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
        {
            "relay", "--listen", "127.0.0.1:42000", "--password", SamplePassword, "--look", "quic", "--look-site", "127.0.0.1:4443",
            "--look-shape", invalid,
        }, _ => null)).Message);
    }


    private static string ShapeJson(int handshakeDatagramSize) =>
        """
        {
          "schemaVersion": 1,
          "siteHost": "www.example.test",
          "sitePort": 443,
          "sni": "www.example.test",
          "observedAt": "2026-12-24T00:00:00Z",
          "source": "test-calibration",
          "samples": [
            {
              "datagrams": [
                { "bytes": 1250, "packets": [ { "class": "initial", "size": 1250, "acknowledges": true, "crypto": [ { "offset": 0, "length": 0 } ] } ] },
                { "bytes": HAND, "packets": [ { "class": "handshake", "size": HAND } ] },
                { "bytes": 1250, "packets": [ { "class": "handshake", "size": 1250 } ] }
              ]
            }
          ]
        }
        """.Replace("HAND", handshakeDatagramSize.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);

    private static readonly HashSet<int> ReservedUdpPorts = new();

    private static int GetFreeUdpPort()
    {
        lock (ReservedUdpPorts)
        {
            while (true)
            {
                using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                int port = ((IPEndPoint)socket.LocalEndPoint!).Port;
                if (ReservedUdpPorts.Add(port)) return port;
            }
        }
    }

    private sealed class TempDirectory : IDisposable
    {
        public TempDirectory()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "tsubasa-look-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public void Dispose()
        {
            try { Directory.Delete(Path, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private sealed class TcpEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;

        public TcpEchoServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
                catch (Exception) { break; }
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        try
                        {
                            NetworkStream stream = client.GetStream();
                            var buffer = new byte[16384];
                            int n;
                            while ((n = await stream.ReadAsync(buffer, _cts.Token)) > 0)
                                await stream.WriteAsync(buffer.AsMemory(0, n), _cts.Token);
                        }
                        catch (Exception) { }
                    }
                });
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _acceptLoop; } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private sealed class UdpEchoSite : IDisposable
    {
        private readonly Socket _socket;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public UdpEchoSite()
        {
            _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            EndPoint = (IPEndPoint)_socket.LocalEndPoint!;
            _loop = Task.Run(LoopAsync);
        }

        public IPEndPoint EndPoint { get; }

        private async Task LoopAsync()
        {
            var buffer = new byte[65535];
            var any = new IPEndPoint(IPAddress.Any, 0);
            while (!_cts.IsCancellationRequested)
            {
                SocketReceiveFromResult received;
                try { received = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, any, _cts.Token); }
                catch (Exception) { break; }
                try { await _socket.SendToAsync(buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, received.RemoteEndPoint, _cts.Token); }
                catch (Exception) { break; }
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            _socket.Dispose();
            try { _loop.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
            _cts.Dispose();
        }
    }
}
