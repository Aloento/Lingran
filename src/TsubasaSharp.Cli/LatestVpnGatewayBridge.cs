using TsubasaSharp.L3Vpn;
using TsubasaSharp.Transport;
using TsubasaSharp.Vpn;

namespace TsubasaSharp.Cli;

/// <summary>
/// Connects the strict v5 serve configuration and its latest transport keyring to the neutral
/// VPN peer model. The configuration stays authoritative for transport options; the policy
/// and directory produced here carry the same credentials and gateway choices, so a neutral
/// gateway admits exactly the configured clients and a reload can install a new key set in
/// both places from one call.
/// </summary>
internal static class LatestVpnGatewayBridge
{
    /// <summary>
    /// Maps the configured gateway fields to a neutral policy. The allowlist is copied as
    /// given; the userspace forwarder keeps its own overlay and local-address blocks.
    /// </summary>
    /// <param name="gateway">Configured gateway block.</param>
    /// <param name="enableGateway">Whether destinations outside the client overlay may be forwarded.</param>
    /// <param name="enableStreams">Whether streams-only clients are served (the v3 configuration never configures any).</param>
    /// <param name="idleTimeout">Idle limit; omitted uses the two-minute gateway default, <see cref="Timeout.InfiniteTimeSpan"/> disables reaping.</param>
    public static VpnGatewayPolicy ToPolicy(
        ServerGatewayConfigFile gateway,
        bool enableGateway = true,
        bool enableStreams = false,
        TimeSpan? idleTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(gateway);
        gateway.Validate();
        return new VpnGatewayPolicy
        {
            EnableGateway = enableGateway,
            EnableClientToClient = gateway.ClientToClient,
            EnableStreams = enableStreams,
            EnableIpv6 = gateway.EnableIpv6,
            GatewayAllowedNetworks = [.. gateway.AllowedNetworks.Select(L3VpnCidr.Parse)],
            GatewayDeniedNetworks = [],
            MaxSessions = gateway.MaxSessions,
            IdleTimeout = idleTimeout ?? TimeSpan.FromMinutes(2),
            MaxPacketBytes = gateway.MaxPacketBytes,
        }.Validate();
    }

    /// <summary>
    /// Builds the neutral peer directory for a server configuration and the credentials derived
    /// from it. Named peers keep their configured prefixes, streams-only and refused flags; the
    /// optional shared password becomes the unnamed shared credential. The returned directory
    /// copies key material, so it stays valid after the credential set is disposed.
    /// </summary>
    public static VpnPeerDirectory ToDirectory(ServerConfigFile config, ServerCredentialSet credentials, bool streamsEnabled = false)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(credentials);
        IReadOnlyList<TransportPeer> named = credentials.Keyring.Peers;
        if (named.Count != config.Peers.Count || credentials.HasSharedKey != (config.Password is not null))
            throw new ArgumentException("The credential set was not derived from this configuration.", nameof(credentials));
        var peers = new VpnPeer[named.Count];
        for (int i = 0; i < peers.Length; i++)
        {
            TransportPeer peer = named[i];
            if (!string.Equals(peer.Name, config.Peers[i].Name, StringComparison.Ordinal))
                throw new ArgumentException("The credential set was not derived from this configuration.", nameof(credentials));
            peers[i] = new VpnPeer(peer.Name, peer.Psk.Span, ToCidrs(peer.AllowedClientPrefixes), peer.StreamsOnly, peer.RefuseReason);
        }
        ReadOnlySpan<byte> shared = credentials.HasSharedKey ? credentials.DerivedPsks[0] : default;
        return VpnPeerDirectory.Create(peers, shared, streamsEnabled);
    }

    /// <summary>
    /// Builds the latest transport keyring for a neutral peer directory. The transport keyring
    /// accepts at most <see cref="TransportPeerKeyring.MaxPeers"/> named peers and rejects a
    /// larger directory.
    /// </summary>
    public static TransportPeerKeyring ToKeyring(VpnPeerDirectory directory)
    {
        ArgumentNullException.ThrowIfNull(directory);
        var peers = new List<TransportPeer>(directory.Peers.Count);
        foreach (VpnPeer peer in directory.Peers)
        {
            var prefixes = new InnerPrefix[peer.AllowedInnerPrefixes.Count];
            for (int i = 0; i < prefixes.Length; i++)
            {
                L3VpnCidr cidr = peer.AllowedInnerPrefixes[i];
                prefixes[i] = new InnerPrefix(cidr.Network, cidr.PrefixLength);
            }
            peers.Add(new TransportPeer(peer.Name, peer.Psk.Span, prefixes, peer.StreamsOnly, peer.RefuseReason));
        }
        ReadOnlySpan<byte> shared = directory.SharedPsk.Span;
        return shared.Length == 0 ? TransportPeerKeyring.Create(peers) : TransportPeerKeyring.Create(peers, shared);
    }

    /// <summary>
    /// Returns an installer for <see cref="VpnPeerFileReloader"/> that swaps the server's
    /// transport keyring to the new directory. The transport closes sessions whose credential
    /// changed, disappeared or lost its addresses; sessions for unchanged peers stay open.
    /// </summary>
    public static VpnPeerSetInstaller CreateKeyringSynchronizer(UdpTransportServer server)
    {
        ArgumentNullException.ThrowIfNull(server);
        return (previous, next, cancellationToken) =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            server.UpdatePeerKeyring(ToKeyring(next));
            return ValueTask.CompletedTask;
        };
    }

    private static L3VpnCidr[] ToCidrs(IReadOnlyList<InnerPrefix> prefixes)
    {
        var cidrs = new L3VpnCidr[prefixes.Count];
        for (int i = 0; i < cidrs.Length; i++) cidrs[i] = L3VpnCidr.Parse(prefixes[i].ToString());
        return cidrs;
    }
}
