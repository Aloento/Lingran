namespace TsubasaSharp.Vpn;

/// <summary>
/// Installs a peer set in a runtime that keeps its own copy of the keys, such as a transport
/// keyring. <paramref name="previous"/> is the set being replaced and <paramref name="next"/>
/// the set to install. An implementation must either install <paramref name="next"/> completely
/// or throw and leave <paramref name="previous"/> in force; reload code calls it again with the
/// two sets swapped when a later step of the reload fails.
/// </summary>
public delegate ValueTask VpnPeerSetInstaller(VpnPeerDirectory previous, VpnPeerDirectory next, CancellationToken cancellationToken);
