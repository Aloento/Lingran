namespace TsubasaSharp.FakeTcp;

/// <summary>
/// Public values of a completed, non-path TLS-over-fake-TCP look hybrid handshake for a latest
/// session host. The arrays are copies owned by this value: the phase-1 keys are the established
/// hybrid keys and the initial keys are the phase-0 keys of the same handshake. A path handshake
/// opens another path of an existing session and is never exposed as a session to adopt.
/// </summary>
public sealed record TlsLookNegotiatedSession(
    uint SessionId,
    bool IsClient,
    byte Version,
    ulong LocalCapabilities,
    ulong PeerCapabilities,
    ulong NegotiatedCapabilities,
    byte[] ClientEphemeralPublicKey,
    byte[] ServerEphemeralPublicKey,
    byte[] X25519SharedSecret,
    byte[] ChainKey,
    byte[] MlKemSharedSecret,
    byte[] MlKemEncapsulationKey,
    byte[] MlKemCiphertext,
    byte[] ClientToServerInitialKey,
    byte[] ServerToClientInitialKey,
    byte[] ClientToServerKey,
    byte[] ServerToClientKey)
{
    /// <summary>The initiator and client roles are the same for a look handshake.</summary>
    public bool IsInitiator => IsClient;
}
