using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TsubasaSharp.Cli;
using TsubasaSharp.Crypto;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Transport;
using TsubasaSharp.Vpn;
using Xunit;

namespace TsubasaSharp.Protocol.Tests;

public sealed class LatestVpnGatewayBridgeTests
{
    private const string SharedPassword = "bridge-shared-password-0123456789-abcdef";
    private const string AlicePassword = "bridge-alice-password-0123456789-abcdef";
    private const string BobPassword = "bridge-bob-password-0123456789-abcdefgh";

    private static ServerConfigFile TestConfig(IReadOnlyList<ServerPeerConfigFile> peers, string? password = null) =>
        ServerConfigFile.Create(
            "bridge-test", password, "127.0.0.1", 443, new IPEndPoint(IPAddress.Loopback, 443),
            peers: peers, fecGeneration: 16, fecRepairs: 2, harq: true, reorder: true);

    private static TransportOptions ClientOptions(byte[] psk, ServerConfigFile server, params InnerPrefix[] prefixes) => new()
    {
        Psk = psk,
        InnerPrefixes = prefixes,
        FecEnabled = server.FecRepairs > 0,
        FecGeneration = server.FecGeneration,
        FecRepairs = server.FecRepairs,
        HarqEnabled = server.Harq,
        ReorderEnabled = server.Reorder,
        ReorderHold = TimeSpan.FromMilliseconds(10),
    };

    private static async Task WaitUntilAsync(Func<bool> condition, string what, CancellationToken cancellationToken)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new TimeoutException("Timed out waiting for " + what + ".");
            await Task.Delay(20, cancellationToken);
        }
    }

    private static byte[] Key(int seed)
    {
        byte[] key = new byte[VpnPeer.PskSize];
        for (int i = 0; i < key.Length; i++) key[i] = (byte)(seed * 31 + i);
        return key;
    }

    private static ServerPeerConfigFile[] NamedPeers() =>
    [
        new ServerPeerConfigFile
        {
            Name = "alice",
            Password = AlicePassword,
            AllowedClientPrefixes = new[] { "10.111.222.5/32", "fd74:7375:6261::5/128" },
        },
        new ServerPeerConfigFile
        {
            Name = "bob",
            Password = BobPassword,
            AllowedClientPrefixes = new[] { "10.111.222.9/32" },
        },
    ];

    [Fact]
    public void Bridge_ToPolicy_MapsConfiguredGatewayFields()
    {
        ServerGatewayConfigFile gateway = ServerGatewayConfigFile.CreateDefault() with
        {
            AllowedNetworks = new[] { "10.0.0.0/8", "2001:db8::/32" },
            ClientNetworks = new[] { "10.111.222.0/24" },
            LocalAddresses = new[] { "10.111.222.2" },
            DnsUpstream = new[] { "1.1.1.1" },
            MaxPacketBytes = 1400,
            MaxSessions = 0,
            EnableIpv6 = false,
            ClientToClient = true,
        };

        VpnGatewayPolicy policy = LatestVpnGatewayBridge.ToPolicy(gateway);
        Assert.True(policy.EnableGateway);
        Assert.True(policy.EnableClientToClient);
        Assert.False(policy.EnableStreams);
        Assert.False(policy.EnableIpv6);
        Assert.Equal(new[] { "10.0.0.0/8", "2001:db8::/32" }, policy.GatewayAllowedNetworks.Select(network => network.ToString()).ToArray());
        Assert.Empty(policy.GatewayDeniedNetworks);
        Assert.Equal(0, policy.MaxSessions);
        Assert.Equal(TimeSpan.FromMinutes(2), policy.IdleTimeout);
        Assert.Equal(1400, policy.MaxPacketBytes);

        VpnGatewayPolicy overridden = LatestVpnGatewayBridge.ToPolicy(gateway, enableGateway: false, enableStreams: true, idleTimeout: Timeout.InfiniteTimeSpan);
        Assert.False(overridden.EnableGateway);
        Assert.True(overridden.EnableStreams);
        Assert.Equal(Timeout.InfiniteTimeSpan, overridden.IdleTimeout);
    }

    [Fact]
    public void Bridge_ToDirectory_ThenToKeyring_PreservesSharedAndNamedCredentials()
    {
        ServerPeerConfigFile[] peers = NamedPeers();
        ServerConfigFile config = TestConfig(peers, SharedPassword);
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);

        VpnPeerDirectory directory = LatestVpnGatewayBridge.ToDirectory(config, credentials);
        Assert.True(directory.HasSharedKey);
        Assert.Equal(32, directory.SharedPsk.Length);
        Assert.True(directory.SharedPsk.Span.SequenceEqual(credentials.DerivedPsks[0].AsSpan()));
        Assert.Equal(new[] { "alice", "bob" }, directory.Peers.Select(peer => peer.Name).ToArray());
        VpnPeer alice = directory.Peers[0];
        Assert.Equal(new[] { "10.111.222.5/32", "fd74:7375:6261::5/128" }, alice.AllowedInnerPrefixes.Select(prefix => prefix.ToString()).ToArray());
        Assert.False(alice.StreamsOnly);
        Assert.Null(alice.RefuseReason);
        Assert.True(directory.TryAuthenticate(credentials.Keyring.Peers[0].Psk.Span, out VpnPeer? viaPsk));
        Assert.Same(alice, viaPsk);
        Assert.True(directory.TryAuthenticate(credentials.DerivedPsks[0], out VpnPeer? shared));
        Assert.Equal(string.Empty, shared!.Name);

        TransportPeerKeyring roundTripped = LatestVpnGatewayBridge.ToKeyring(directory);
        Assert.True(roundTripped.HasSharedKey);
        Assert.Equal(2, roundTripped.Peers.Count);
        Assert.Equal("alice", roundTripped.Peers[0].Name);
        Assert.True(roundTripped.Peers[0].Psk.Span.SequenceEqual(credentials.Keyring.Peers[0].Psk.Span));
        Assert.Equal(new[] { "10.111.222.5/32", "fd74:7375:6261::5/128" }, roundTripped.Peers[0].AllowedClientPrefixes.Select(prefix => prefix.ToString()).ToArray());
        Assert.True(roundTripped.MayHoldAddress(roundTripped.Peers[0], IPAddress.Parse("10.111.222.5")));
        Assert.False(roundTripped.MayHoldAddress(roundTripped.Peers[0], IPAddress.Parse("10.111.222.9")));
        Assert.True(roundTripped.TryAuthenticate(credentials.DerivedPsks[0], out TransportPeer? sharedTransport));
        Assert.Equal(string.Empty, sharedTransport!.Name);
        Assert.True(roundTripped.TryAuthenticate(credentials.Keyring.Peers[1].Psk.Span, out TransportPeer? bobTransport));
        Assert.Equal("bob", bobTransport!.Name);
    }

    [Fact]
    public void Bridge_ToDirectory_WithoutSharedKey_IsUnboundToConfiguredPeersOnly()
    {
        ServerPeerConfigFile[] peers = NamedPeers();
        ServerConfigFile config = TestConfig(peers);
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        VpnPeerDirectory directory = LatestVpnGatewayBridge.ToDirectory(config, credentials);
        Assert.False(directory.HasSharedKey);
        Assert.True(directory.SharedPsk.IsEmpty);
        Assert.Equal(2, directory.Peers.Count);
        Assert.False(LatestVpnGatewayBridge.ToKeyring(directory).HasSharedKey);

        ServerConfigFile sharedOnly = TestConfig([], SharedPassword);
        using ServerCredentialSet sharedCredentials = ServerCredentialSet.Derive(sharedOnly);
        VpnPeerDirectory sharedDirectory = LatestVpnGatewayBridge.ToDirectory(sharedOnly, sharedCredentials);
        Assert.True(sharedDirectory.HasSharedKey);
        Assert.Empty(sharedDirectory.Peers);
        Assert.True(sharedDirectory.TryAuthenticate(sharedCredentials.DerivedPsks[0], out VpnPeer? credential));
        Assert.Equal(string.Empty, credential!.Name);
        TransportPeerKeyring sharedKeyring = LatestVpnGatewayBridge.ToKeyring(sharedDirectory);
        Assert.True(sharedKeyring.HasSharedKey);
        Assert.Empty(sharedKeyring.Peers);
    }

    [Fact]
    public void Bridge_ToDirectory_RejectsCredentialsFromAnotherConfiguration()
    {
        ServerConfigFile first = TestConfig([NamedPeers()[0]]);
        ServerConfigFile second = TestConfig([NamedPeers()[1]]);
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(first);
        Assert.Throws<ArgumentException>(() => LatestVpnGatewayBridge.ToDirectory(second, credentials));
    }

    [Fact]
    public void Bridge_ToKeyring_KeepsStreamsOnlyAndRefusedFlags()
    {
        byte[] browserKey = Key(1);
        byte[] retiredKey = Key(2);
        VpnPeerDirectory source = VpnPeerDirectory.Create(
            [
                new VpnPeer("browser", browserKey, streamsOnly: true),
                new VpnPeer("retired", retiredKey, [L3VpnCidr.Parse("10.111.222.66/32")], refuseReason: " expired "),
            ],
            streamsEnabled: true);
        TransportPeerKeyring keyring = LatestVpnGatewayBridge.ToKeyring(source);
        Assert.Equal(2, keyring.Peers.Count);
        Assert.True(keyring.Peers[0].StreamsOnly);
        Assert.Empty(keyring.Peers[0].AllowedClientPrefixes);
        Assert.False(keyring.Peers[0].IsRefused);
        Assert.True(keyring.Peers[1].IsRefused);
        Assert.Equal("expired", keyring.Peers[1].RefuseReason);
        Assert.Equal(new[] { "10.111.222.66/32" }, keyring.Peers[1].AllowedClientPrefixes.Select(prefix => prefix.ToString()).ToArray());
        Assert.True(keyring.TryAuthenticate(browserKey, out TransportPeer? browser));
        Assert.Equal("browser", browser!.Name);
    }

    [Fact]
    public void Bridge_ToKeyring_RejectsMorePeersThanTheTransportAccepts()
    {
        var peers = new VpnPeer[TransportPeerKeyring.MaxPeers + 1];
        for (int i = 0; i < peers.Length; i++)
            peers[i] = new VpnPeer("u" + i, Key(i + 1), [L3VpnCidr.Parse("10.111.222." + i + "/32")]);
        VpnPeerDirectory tooMany = VpnPeerDirectory.Create(peers);
        ArgumentException thrown = Assert.Throws<ArgumentException>(() => LatestVpnGatewayBridge.ToKeyring(tooMany));
        Assert.Contains("64", thrown.Message, StringComparison.Ordinal);

        TransportPeerKeyring atLimit = LatestVpnGatewayBridge.ToKeyring(VpnPeerDirectory.Create(peers.Take(TransportPeerKeyring.MaxPeers)));
        Assert.Equal(TransportPeerKeyring.MaxPeers, atLimit.Peers.Count);
    }

    [Fact]
    public async Task Bridge_KeyringSynchronizer_InstallsAndRestoresPeersOnTheServer()
    {
        ServerPeerConfigFile alicePeer = NamedPeers()[0];
        ServerPeerConfigFile bobPeer = NamedPeers()[1];
        ServerConfigFile firstConfig = TestConfig([alicePeer]);
        ServerConfigFile secondConfig = TestConfig([bobPeer]);
        using ServerCredentialSet firstCredentials = ServerCredentialSet.Derive(firstConfig);
        using ServerCredentialSet secondCredentials = ServerCredentialSet.Derive(secondConfig);
        VpnPeerDirectory initial = LatestVpnGatewayBridge.ToDirectory(firstConfig, firstCredentials);
        VpnPeerDirectory next = LatestVpnGatewayBridge.ToDirectory(secondConfig, secondCredentials);
        await using var server = new UdpTransportServer(
            new IPEndPoint(IPAddress.Loopback, 0), firstConfig.ToTransportOptions(), LatestVpnGatewayBridge.ToKeyring(initial));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await server.StartAsync(timeout.Token);
        VpnPeerSetInstaller synchronizer = LatestVpnGatewayBridge.CreateKeyringSynchronizer(server);

        byte[] alicePsk = PasswordKeyDerivation.DerivePsk(AlicePassword);
        byte[] bobPsk = PasswordKeyDerivation.DerivePsk(BobPassword);
        IPAddress aliceAddress = IPAddress.Parse("10.111.222.5");
        IPAddress bobAddress = IPAddress.Parse("10.111.222.9");
        try
        {
            await using var alice = new UdpTransportClient(server.LocalEndPoint, ClientOptions(alicePsk, firstConfig, new InnerPrefix(aliceAddress, 32)));
            await alice.StartAsync(timeout.Token);
            await WaitUntilAsync(() => server.ActiveSessionCount == 1 && server.Sessions.Any(session => session.PeerName == "alice"), "alice session", timeout.Token);
            uint aliceSessionId = server.Sessions.Single().SessionId;
            var aliceClosed = new TaskCompletionSource<SessionEnded>(TaskCreationOptions.RunContinuationsAsynchronously);
            server.SessionClosed += ended =>
            {
                if (ended.SessionId == aliceSessionId) aliceClosed.TrySetResult(ended);
            };

            await synchronizer(initial, next, CancellationToken.None);
            SessionEnded ended = await aliceClosed.Task.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal("alice", ended.PeerName);
            await WaitUntilAsync(() => server.ActiveSessionCount == 0, "alice closed by keyring update", timeout.Token);

            await using var bob = new UdpTransportClient(server.LocalEndPoint, ClientOptions(bobPsk, secondConfig, new InnerPrefix(bobAddress, 32)));
            await bob.StartAsync(timeout.Token);
            await WaitUntilAsync(() => server.ActiveSessionCount == 1 && server.Sessions.Any(session => session.PeerName == "bob"), "bob session", timeout.Token);
            Assert.DoesNotContain(server.Sessions, session => session.PeerName == "alice");

            // Restoring the previous directory is what the reloader does when the gateway refuses a change.
            await synchronizer(next, initial, CancellationToken.None);
            await WaitUntilAsync(() => server.ActiveSessionCount == 0, "bob closed by keyring restore", timeout.Token);
            await using var aliceAgain = new UdpTransportClient(server.LocalEndPoint, ClientOptions(alicePsk, firstConfig, new InnerPrefix(aliceAddress, 32)));
            await aliceAgain.StartAsync(timeout.Token);
            await WaitUntilAsync(() => server.ActiveSessionCount == 1 && server.Sessions.Any(session => session.PeerName == "alice"), "alice session restored", timeout.Token);

            using var canceled = new CancellationTokenSource();
            canceled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await synchronizer(initial, next, canceled.Token));
            Assert.Equal("alice", server.Sessions.Single().PeerName);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(alicePsk);
            CryptographicOperations.ZeroMemory(bobPsk);
        }
    }
}
