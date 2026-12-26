using TsubasaSharp.RelayPaths;

namespace TsubasaSharp.RelayRuntime;

/// <summary>Typed semantic result of a newly received peer declaration.</summary>
public abstract record RelayRuntimeEvent;

public sealed record PeerCarryEvent(RelayCarryDeclaration Declaration) : RelayRuntimeEvent;

public sealed record PeerPortsEvent(IReadOnlyList<ushort> Ports) : RelayRuntimeEvent;

public sealed record PeerAddressesEvent(bool IsIPv6, IReadOnlyList<RelayAddressPrefix> Addresses) : RelayRuntimeEvent;

/// <summary>Opaque Place proof: a sealed old-session datagram naming its heir. Verify with <see cref='PlaceProof.TryVerify'/> or the host's old-session table.</summary>
public sealed record PeerPlaceEvent(byte[] Proof) : RelayRuntimeEvent;

public sealed record PeerEveryEvent(long Microseconds) : RelayRuntimeEvent;

/// <summary>Declarations this runtime does not interpret itself (Fec 0x10 and Shape 0x11), preserved verbatim.</summary>
public sealed record PeerOtherDeclarationEvent(RelayFieldTag Tag, ushort Version, byte[] Payload) : RelayRuntimeEvent;

public sealed record RelayDeadPathEvent(int Path) : RelayRuntimeEvent;

public sealed record RelayRevivedPathEvent(int Path) : RelayRuntimeEvent;
