using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Mesh;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>
/// Opt-in live mesh state for one gateway: authenticated surrounding peers exchange signed
/// map entries over the CapMesh transport seam, and the reducer decides membership.
/// This is metadata-only: it has no hole punching, discovery, data plane or route-install
/// code. All locally persisted state stays in the mesh directory loaded at startup.
/// </summary>
internal sealed class LiveMeshRuntime : IDisposable
{
    public const string PeerNamePrefix = "mesh-";
    private const int MapFramePayloadBudget = 1024;

    private readonly object _gate = new();
    private readonly string _directory;
    private readonly byte[] _ownerPublicKey;
    private readonly MeshNodeIdentity _node;
    private readonly Dictionary<uint, PeerState> _peers = new();
    private readonly HashSet<string> _configuredPeerNames = new(StringComparer.Ordinal);

    private MeshMap _map;
    private MeshReducerResult _reduced;
    private byte[] _heldDigest;
    private ushort _heldVersion = 1;
    private readonly uint _heldHalf;
    private bool _localActive;
    private LatestLayer3Gateway? _gateway;
    private ServerCredentialSet? _baseCredentials;
    private bool _disposed;

    private long _peersAuthenticated;
    private long _sessionsEnded;
    private long _framesSent;
    private long _fieldsSent;
    private long _framesReceived;
    private long _fieldsReceived;
    private long _mapMessagesSent;
    private long _mapMessagesAccepted;
    private long _mapMessagesRejected;
    private long _declarationsAccepted;
    private long _declarationsRejected;
    private long _viaForwarded;
    private long _viaDropped;
    private long _viaForLocal;
    private long _sendFailures;
    private long _persistenceFailures;
    private long _keyringFailures;
    private string? _persistenceError;
    private string? _keyringError;
    private string? _lastSendError;
    private string? _lastFrameError;
    private string? _lastFieldError;

    private LiveMeshRuntime(string directory, byte[] ownerPublicKey, MeshNodeIdentity node, MeshMap map, MeshReducerResult reduced)
    {
        _directory = directory;
        _ownerPublicKey = ownerPublicKey;
        _node = node;
        _map = map;
        _reduced = reduced;
        _heldDigest = map.ComputeHeldDigest();
        _heldHalf = BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4));
        _localActive = reduced.TryGetMember(node.NodeId, out MeshMember? local) && local is not null && !local.IsOwner;
    }

    /// <summary>Loads owner, local node and stored map and reduces them without changing files.</summary>
    public static LiveMeshRuntime Load(string directory)
    {
        ArgumentNullException.ThrowIfNull(directory);
        string full = Path.GetFullPath(directory);
        byte[] owner = MeshCli.LoadOwnerPublicKey(full);
        MeshNodeIdentity node = MeshCli.LoadNode(full);
        try
        {
            MeshMap loaded = MeshCli.LoadMap(full);
            MeshReducerResult reduced = MeshReducer.Reduce(owner, loaded.Certificates, loaded.Records, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            MeshMap held = MeshMap.FromReducerResult(reduced);
            return new LiveMeshRuntime(full, owner, node, held, reduced);
        }
        catch
        {
            node.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Builds the ephemeral credential objects for currently active non-owner members.
    /// The caller owns nothing: copies of all PSKs are held by TransportPeer. Derived
    /// temporary buffers are zeroized here and the resulting peers must be disposed of
    /// only by dropping references (the keyring owns its own copies).
    /// </summary>
    public IReadOnlyList<TransportPeer> CreateTransportPeers(IReadOnlyList<TransportPeer>? configuredPeers = null)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (configuredPeers is not null)
            {
                _configuredPeerNames.Clear();
                foreach (TransportPeer peer in configuredPeers) _configuredPeerNames.Add(peer.Name);
            }
            return BuildMeshPeersLocked();
        }
    }

    /// <summary>Subscribes to authenticated mesh events. Call before starting the gateway.</summary>
    public void Attach(LatestLayer3Gateway gateway, ServerCredentialSet baseCredentials)
    {
        ArgumentNullException.ThrowIfNull(gateway);
        ArgumentNullException.ThrowIfNull(baseCredentials);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_gateway is not null) throw new InvalidOperationException("a live mesh runtime can be attached to only one gateway");
            _gateway = gateway;
            _baseCredentials = baseCredentials;
            _configuredPeerNames.Clear();
            foreach (TransportPeer peer in baseCredentials.Keyring.Peers) _configuredPeerNames.Add(peer.Name);
            gateway.SessionChanged += OnSessionChanged;
            gateway.SessionEnded += OnSessionEnded;
            gateway.MeshFrameReceived += OnMeshFrameReceived;
            gateway.MeshFieldsReceived += OnMeshFieldsReceived;
        }
        foreach (ServerSessionInfo session in gateway.Sessions.ToArray()) OnSessionChanged(session);
    }

    /// <summary>Metadata-only live view; never includes seeds, private keys, PSKs, tokens or grant secrets.</summary>
    public string StatusJson()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            long nowSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            int activeInvitations = 0;
            foreach (MeshInvitationState invitation in _reduced.Invitations)
                if (invitation.IsActive) activeInvitations++;

            int grants = 0, revocations = 0, active = 0, pending = 0, expired = 0, revoked = 0, unknown = 0, consumed = 0;
            string? shareError = null;
            try
            {
                MeshShareFileContent content = MeshShareFile.Load(_directory);
                grants = content.Grants.Count;
                revocations = content.Revocations.Count;
                var ledger = new MeshShareLedger(_ownerPublicKey);
                foreach (MeshShareGrant grant in content.Grants) ledger.TryAddGrant(grant);
                foreach (MeshShareRevocation revocation in content.Revocations) ledger.ApplyRevocation(revocation);
                foreach (MeshShareGrant grant in content.Grants)
                {
                    switch (ledger.GetState(MeshShareGrantCodec.Id(grant), nowSeconds))
                    {
                        case MeshShareGrantState.Active: active++; break;
                        case MeshShareGrantState.Pending: pending++; break;
                        case MeshShareGrantState.Expired: expired++; break;
                        case MeshShareGrantState.Revoked: revoked++; break;
                        case MeshShareGrantState.Consumed: consumed++; break;
                        default: unknown++; break;
                    }
                }
            }
            catch (Exception ex)
            {
                shareError = ex.GetType().Name;
            }

            var buffer = new ArrayBufferWriter<byte>();
            using (var writer = new Utf8JsonWriter(buffer))
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.live-status");
                writer.WriteNumber("v", 1);
                writer.WriteBoolean("enabled", true);
                writer.WriteString("directory", _directory);
                writer.WriteString("nodeId", _node.NodeId.ToString());
                writer.WriteString("networkId", NodeId.FromEd25519PublicKey(_ownerPublicKey).ToString());
                writer.WriteString("ownerFingerprint", MeshCli.Fingerprint(_ownerPublicKey));
                writer.WriteBoolean("localActive", _localActive);
                writer.WriteBoolean("gatewayAttached", _gateway is not null);
                writer.WriteNumber("heldVersion", _heldVersion);
                writer.WriteString("heldDigest", Convert.ToHexString(_heldDigest).ToLowerInvariant());
                writer.WriteNumber("heldHalf", _heldHalf);
                writer.WriteNumber("mapCertificateCount", _map.CertificateCount);
                writer.WriteNumber("mapRecordCount", _map.RecordCount);
                writer.WriteNumber("memberCount", _reduced.MemberList.Count);
                writer.WriteNumber("invitationCount", _reduced.Invitations.Count);
                writer.WriteNumber("activeInvitationCount", activeInvitations);

                if (_reduced.TryGetMember(_node.NodeId, out MeshMember? local) && local is not null)
                {
                    writer.WriteStartObject("local");
                    writer.WriteString("nodeId", local.NodeId.ToString());
                    writer.WriteString("name", local.Name);
                    writer.WriteNumber("rank", local.Rank);
                    writer.WriteString("rights", MeshCli.FormatRights(local.Rights));
                    writer.WriteNumber("rightsBits", (int)local.Rights);
                    writer.WriteNumber("serial", local.Serial);
                    writer.WriteBoolean("isOwner", local.IsOwner);
                    writer.WriteBoolean("invitationDerived", local.IsInvitationDerived);
                    writer.WriteEndObject();
                }
                else
                {
                    writer.WriteNull("local");
                }

                writer.WriteStartArray("peers");
                foreach (PeerState peer in _peers.Values.OrderBy(static p => p.NodeId.ToString(), StringComparer.Ordinal))
                {
                    writer.WriteStartObject();
                    writer.WriteNumber("sessionId", peer.SessionId);
                    writer.WriteString("nodeId", peer.NodeId.ToString());
                    writer.WriteString("name", peer.Name);
                    writer.WriteString("remoteEndPoint", peer.RemoteEndPoint.ToString());
                    writer.WriteNumber("negotiatedCapabilities", peer.NegotiatedCapabilities);
                    writer.WriteBoolean("meshNegotiated", true);
                    writer.WriteBoolean("heldReceived", peer.HeldReceived);
                    if (peer.HeldReceived)
                    {
                        writer.WriteNumber("heldVersion", peer.HeldVersion);
                        writer.WriteString("heldDigest", Convert.ToHexString(peer.HeldDigest).ToLowerInvariant());
                        writer.WriteNumber("heldHalf", peer.HeldHalf);
                    }
                    else
                    {
                        writer.WriteNull("heldVersion");
                        writer.WriteNull("heldDigest");
                        writer.WriteNull("heldHalf");
                    }
                    writer.WriteBoolean("heldMatch", peer.HeldMatch);
                    writer.WriteBoolean("seenFromReceived", peer.SeenFrom is not null);
                    if (peer.SeenFrom is not null)
                    {
                        writer.WriteString("seenFrom", peer.SeenFrom.Address.ToString() + ":" + peer.SeenFrom.Port.ToString(CultureInfo.InvariantCulture));
                        writer.WriteNumber("seenFromVersion", peer.SeenFrom.Version);
                    }
                    writer.WriteBoolean("hasBaseline", peer.Exchange.HasBaseline);
                    writer.WriteNumber("baselineCount", peer.Exchange.BaselineCount);
                    writer.WriteNumber("framesSent", peer.FramesSent);
                    writer.WriteNumber("fieldsSent", peer.FieldsSent);
                    writer.WriteNumber("framesReceived", peer.FramesReceived);
                    writer.WriteNumber("fieldsReceived", peer.FieldsReceived);
                    writer.WriteNumber("mapMessagesSent", peer.MapMessagesSent);
                    writer.WriteNumber("mapMessagesAccepted", peer.MapMessagesAccepted);
                    writer.WriteNumber("mapMessagesRejected", peer.MapMessagesRejected);
                    writer.WriteNumber("invalidFrames", peer.InvalidFrames);
                    writer.WriteNumber("invalidFields", peer.InvalidFields);
                    writer.WriteNumber("viaForwarded", peer.ViaForwarded);
                    writer.WriteNumber("viaDropped", peer.ViaDropped);
                    WriteNullableTimestamp(writer, "lastFieldsAt", peer.LastFieldsAt);
                    WriteNullableTimestamp(writer, "lastHeldAt", peer.LastHeldAt);
                    WriteNullableTimestamp(writer, "lastMapAt", peer.LastMapAt);
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();

                writer.WriteStartObject("counters");
                writer.WriteNumber("peersAuthenticated", _peersAuthenticated);
                writer.WriteNumber("sessionsEnded", _sessionsEnded);
                writer.WriteNumber("framesSent", _framesSent);
                writer.WriteNumber("fieldsSent", _fieldsSent);
                writer.WriteNumber("framesReceived", _framesReceived);
                writer.WriteNumber("fieldsReceived", _fieldsReceived);
                writer.WriteNumber("mapMessagesSent", _mapMessagesSent);
                writer.WriteNumber("mapMessagesAccepted", _mapMessagesAccepted);
                writer.WriteNumber("mapMessagesRejected", _mapMessagesRejected);
                writer.WriteNumber("declarationsAccepted", _declarationsAccepted);
                writer.WriteNumber("declarationsRejected", _declarationsRejected);
                writer.WriteNumber("viaForwarded", _viaForwarded);
                writer.WriteNumber("viaDropped", _viaDropped);
                writer.WriteNumber("viaForLocal", _viaForLocal);
                writer.WriteNumber("sendFailures", _sendFailures);
                writer.WriteNumber("persistenceFailures", _persistenceFailures);
                writer.WriteNumber("keyringFailures", _keyringFailures);
                writer.WriteEndObject();

                writer.WriteStartObject("lastErrors");
                WriteNullableString(writer, "send", _lastSendError);
                WriteNullableString(writer, "frame", _lastFrameError);
                WriteNullableString(writer, "fields", _lastFieldError);
                WriteNullableString(writer, "persistence", _persistenceError);
                WriteNullableString(writer, "keyring", _keyringError);
                writer.WriteEndObject();

                writer.WriteStartObject("shares");
                WriteNullableString(writer, "error", shareError);
                writer.WriteNumber("grants", grants);
                writer.WriteNumber("revocations", revocations);
                writer.WriteNumber("active", active);
                writer.WriteNumber("pending", pending);
                writer.WriteNumber("expired", expired);
                writer.WriteNumber("consumed", consumed);
                writer.WriteNumber("revoked", revoked);
                writer.WriteNumber("unknown", unknown);
                writer.WriteBoolean("enforced", false);
                writer.WriteEndObject();
                writer.WriteEndObject();
            }
            return Encoding.UTF8.GetString(buffer.WrittenSpan);
        }
    }

    private static void WriteNullableTimestamp(Utf8JsonWriter writer, string name, DateTimeOffset? value)
    {
        if (value is null) writer.WriteNull(name); else writer.WriteNumber(name, value.Value.ToUnixTimeSeconds());
    }

    private static void WriteNullableString(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is null) writer.WriteNull(name); else writer.WriteString(name, value);
    }

    public void Dispose()
    {
        LatestLayer3Gateway? gateway;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            gateway = _gateway;
            _gateway = null;
            _baseCredentials = null;
            _peers.Clear();
            if (gateway is not null)
            {
                gateway.SessionChanged -= OnSessionChanged;
                gateway.SessionEnded -= OnSessionEnded;
                gateway.MeshFrameReceived -= OnMeshFrameReceived;
                gateway.MeshFieldsReceived -= OnMeshFieldsReceived;
            }
            _node.Dispose();
        }
    }

    private List<TransportPeer> BuildMeshPeersLocked()
    {
        var result = new List<TransportPeer>();
        if (!_localActive) return result;
        foreach (MeshMember member in _reduced.MemberList)
        {
            if (member.IsOwner || member.NodeId == _node.NodeId) continue;
            if (member.Ed25519PublicKey.Length != 32 || member.X25519PublicKey.Length != 32)
                throw new CliOperationException("E_MESH_LIVE_STATE", $"mesh member {member.NodeId} has no usable encryption key");
            string name = PeerNamePrefix + member.NodeId.ToString();
            if (_configuredPeerNames.Contains(name))
                throw new CliOperationException("E_MESH_LIVE_CONFLICT", $"a configured peer already uses the mesh credential name {name}");
            byte[] psk = _node.DerivePairPsk(_ownerPublicKey, member.NodeId, member.X25519PublicKey);
            try
            {
                result.Add(new TransportPeer(name, psk));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(psk);
            }
        }
        return result;
    }

    private void OnSessionChanged(ServerSessionInfo session)
    {
        if (!session.PeerName.StartsWith(PeerNamePrefix, StringComparison.Ordinal)) return;
        lock (_gate)
        {
            if (_disposed || _gateway is null) return;
            if (!session.IsEstablished || !IsMeshPeerName(session.PeerName))
            {
                RemovePeerLocked(session.SessionId);
                return;
            }
            if (_peers.TryGetValue(session.SessionId, out PeerState? existing))
            {
                if (session.RemoteEndPoint is not null)
                {
                    existing.RemoteEndPoint = session.RemoteEndPoint;
                    TransportField? changed = AdvanceLocalSeenFromLocked(existing);
                    if (changed is not null) QueueFieldsLocked(existing, new[] { changed });
                }
                return;
            }
            PeerState? peer = EnsurePeerLocked(session.SessionId, session.PeerName, session.RemoteEndPoint, session.NegotiatedCapabilities);
            if (peer is not null) InitializePeerLocked(peer);
        }
    }

    private void OnSessionEnded(uint sessionId, ulong fromClient, ulong toClient)
    {
        lock (_gate)
        {
            if (_disposed) return;
            _sessionsEnded++;
            _peers.Remove(sessionId);
        }
    }

    private void RemovePeerLocked(uint sessionId) => _peers.Remove(sessionId);

    private static bool IsMeshPeerName(string? peerName)
    {
        if (peerName is null || peerName.Length != PeerNamePrefix.Length + 16) return false;
        if (!peerName.StartsWith(PeerNamePrefix, StringComparison.Ordinal)) return false;
        foreach (char c in peerName.AsSpan(PeerNamePrefix.Length))
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f'))) return false;
        return true;
    }

    private PeerState? EnsurePeerLocked(uint sessionId, string peerName, IPEndPoint remoteEndPoint, ulong negotiatedCapabilities)
    {
        if (_disposed || _gateway is null || !_localActive) return null;
        if ((negotiatedCapabilities & LatestCapabilities.CapMesh) == 0) return null;
        if (!IsMeshPeerName(peerName)) return null;
        NodeId nodeId;
        try
        {
            byte[] raw = Convert.FromHexString(peerName.AsSpan(PeerNamePrefix.Length));
            if (raw.Length != 8) return null;
            nodeId = NodeId.FromBytes(raw);
        }
        catch (FormatException)
        {
            return null;
        }
        if (nodeId == _node.NodeId || nodeId.IsZero) return null;
        if (!_reduced.TryGetMember(nodeId, out MeshMember? member) || member is null || member.IsOwner) return null;
        if (!string.Equals(peerName, PeerNamePrefix + nodeId.ToString(), StringComparison.Ordinal)) return null;
        if (member.X25519PublicKey.Length != 32 || member.Ed25519PublicKey.Length != 32) return null;
        var peer = new PeerState
        {
            SessionId = sessionId,
            NodeId = nodeId,
            Name = peerName,
            RemoteEndPoint = remoteEndPoint,
            Exchange = new MeshExchangeState(_map),
            NegotiatedCapabilities = negotiatedCapabilities,
            HeldDigest = Array.Empty<byte>(),
        };
        _peers.Add(sessionId, peer);
        return peer;
    }

    private PeerState? EnsurePeerForEventLocked(uint sessionId, string peerName, IPEndPoint remoteEndPoint)
    {
        if (_peers.TryGetValue(sessionId, out PeerState? existing)) return existing;
        if (_disposed || _gateway is null || !IsMeshPeerName(peerName)) return null;
        if (!_gateway.IsMeshNegotiated(sessionId)) return null;
        ServerSessionInfo? info = _gateway.Sessions.FirstOrDefault(s => s.SessionId == sessionId);
        if (info is null || !info.IsEstablished) return null;
        if (!string.Equals(info.PeerName, peerName, StringComparison.Ordinal)) return null;
        PeerState? created = EnsurePeerLocked(sessionId, peerName, info.RemoteEndPoint, info.NegotiatedCapabilities);
        if (created is not null) InitializePeerLocked(created);
        return created;
    }

    private void InitializePeerLocked(PeerState peer)
    {
        _peersAuthenticated++;
        var fields = new List<TransportField> { HeldFieldLocked() };
        TransportField? seenFrom = AdvanceLocalSeenFromLocked(peer);
        if (seenFrom is not null) fields.Add(seenFrom);
        QueueFieldsLocked(peer, fields);
        CliLog.Info("mesh", $"authenticated live peer {peer.NodeId} session {peer.SessionId:x8}");
    }

    private TransportField HeldFieldLocked()
    {
        var held = new MeshHeldDeclaration(_heldVersion, _heldDigest, _heldHalf);
        return new TransportField(MeshWireConstants.HeldFieldTag, held.EncodeValue());
    }

    private static TransportField? AdvanceLocalSeenFromLocked(PeerState peer)
    {
        IPAddress address = peer.RemoteEndPoint.Address;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        int port = peer.RemoteEndPoint.Port;
        if (port <= 0 || port > ushort.MaxValue) return null;
        string key = address.ToString() + ":" + port.ToString(CultureInfo.InvariantCulture);
        if (string.Equals(peer.LastSentSeenFromKey, key, StringComparison.Ordinal)) return null;
        peer.LocalSeenFromVersion = unchecked((ushort)(peer.LocalSeenFromVersion + 1));
        if (peer.LocalSeenFromVersion == 0) peer.LocalSeenFromVersion = 1;
        peer.LastSentSeenFromKey = key;
        var declaration = new MeshSeenFromDeclaration(peer.LocalSeenFromVersion, MeshAddress.FromIPAddress(address), (ushort)port);
        return new TransportField(MeshWireConstants.SeenFromFieldTag, declaration.EncodeValue());
    }

    private void QueueFieldsLocked(PeerState peer, IReadOnlyList<TransportField> fields)
    {
        if (fields.Count == 0) return;
        TransportField[] copy = fields.ToArray();
        peer.FieldsSent += copy.Length;
        _fieldsSent += copy.Length;
        uint sessionId = peer.SessionId;
        _ = SendFieldsSafeAsync(sessionId, copy);
    }

    private async Task SendFieldsSafeAsync(uint sessionId, TransportField[] fields)
    {
        LatestLayer3Gateway? gateway = _gateway;
        if (gateway is null) return;
        try
        {
            await gateway.SendMeshFieldsAsync(sessionId, fields).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            lock (_gate)
            {
                _sendFailures++;
                _lastSendError = ex.GetType().Name;
            }
        }
    }

    private void QueueFrameLocked(PeerState peer, byte[] frame)
    {
        peer.FramesSent++;
        _framesSent++;
        uint sessionId = peer.SessionId;
        _ = SendFrameSafeAsync(sessionId, frame);
    }

    private async Task SendFrameSafeAsync(uint sessionId, byte[] frame)
    {
        LatestLayer3Gateway? gateway = _gateway;
        if (gateway is null) return;
        try
        {
            await gateway.SendMeshFrameAsync(sessionId, frame).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            lock (_gate)
            {
                _sendFailures++;
                _lastSendError = ex.GetType().Name;
            }
        }
    }

    private void OnMeshFieldsReceived(ServerFields fields)
    {
        lock (_gate)
        {
            if (_disposed) return;
            try
            {
                PeerState? peer = EnsurePeerForEventLocked(fields.SessionId, fields.PeerName, fields.RemoteEndPoint);
                if (peer is null) return;
                DateTimeOffset now = DateTimeOffset.UtcNow;
                _fieldsReceived += fields.Fields.Length;
                peer.FieldsReceived += fields.Fields.Length;
                peer.LastFieldsAt = now;
                foreach (TransportField field in fields.Fields)
                {
                    if (field.Tag == MeshWireConstants.HeldFieldTag)
                    {
                        if (!MeshHeldDeclaration.TryDecodeValue(field.Value, out MeshHeldDeclaration? held) || held is null)
                        {
                            _declarationsRejected++;
                            peer.InvalidFields++;
                            continue;
                        }
                        _declarationsAccepted++;
                        peer.HeldVersion = held.Version;
                        peer.HeldDigest = held.Digest;
                        peer.HeldHalf = held.Half;
                        peer.HeldReceived = true;
                        peer.LastHeldAt = now;
                        MeshExchangeResult result = peer.Exchange.OnPeerHeld(held);
                        peer.HeldMatch = result.DigestsAgree;
                        SendExchangeResultLocked(peer, result);
                    }
                    else if (field.Tag == MeshWireConstants.SeenFromFieldTag)
                    {
                        if (!MeshSeenFromDeclaration.TryDecodeValue(field.Value, out MeshSeenFromDeclaration? seenFrom) || seenFrom is null)
                        {
                            _declarationsRejected++;
                            peer.InvalidFields++;
                            continue;
                        }
                        _declarationsAccepted++;
                        peer.SeenFrom = seenFrom;
                    }
                }
            }
            catch (Exception ex)
            {
                _lastFieldError = ex.GetType().Name;
            }
        }
    }

    private void OnMeshFrameReceived(ServerMeshFrame frame)
    {
        lock (_gate)
        {
            if (_disposed) return;
            try
            {
                PeerState? peer = EnsurePeerForEventLocked(frame.SessionId, frame.PeerName, frame.RemoteEndPoint);
                if (peer is null) return;
                _framesReceived++;
                peer.FramesReceived++;
                if (frame.RawType == MeshWireConstants.MapFrameType)
                {
                    ProcessMapLocked(peer, frame.Frame);
                }
                else if (frame.RawType == MeshWireConstants.ViaFrameType)
                {
                    ProcessViaLocked(peer, frame.Frame);
                }
                else
                {
                    _mapMessagesRejected++;
                    peer.InvalidFrames++;
                }
            }
            catch (Exception ex)
            {
                _lastFrameError = ex.GetType().Name;
            }
        }
    }

    private void SendExchangeResultLocked(PeerState peer, MeshExchangeResult result)
    {
        if (result.HasMessages) SendMapMessagesLocked(peer, result.Messages);
    }

    private void SendMapMessagesLocked(PeerState peer, IReadOnlyList<byte[]> messages)
    {
        if (messages.Count == 0) return;
        var batch = new List<byte[]>();
        int bytes = 1;
        foreach (byte[] message in messages)
        {
            if (message is null || message.Length == 0 || message.Length > MeshWireConstants.MaxMapMessageBytes)
            {
                _sendFailures++;
                _lastSendError = nameof(ArgumentException);
                continue;
            }
            int needed = 2 + message.Length;
            if (batch.Count > 0 && bytes + needed > MapFramePayloadBudget)
            {
                SendMapBatchLocked(peer, batch);
                batch.Clear();
                bytes = 1;
            }
            batch.Add(message);
            bytes += needed;
        }
        if (batch.Count > 0) SendMapBatchLocked(peer, batch);
    }

    private void SendMapBatchLocked(PeerState peer, List<byte[]> batch)
    {
        byte[] frame;
        try
        {
            frame = MeshMapFrameCodec.Encode(batch);
        }
        catch (Exception ex)
        {
            _sendFailures++;
            _lastSendError = ex.GetType().Name;
            return;
        }
        _mapMessagesSent += batch.Count;
        peer.MapMessagesSent += batch.Count;
        QueueFrameLocked(peer, frame);
    }

    private void ProcessMapLocked(PeerState peer, byte[] frame)
    {
        if (!MeshMapFrameCodec.TryDecode(frame, out MeshMapFrame? parsed) || parsed is null || parsed.Count == 0)
        {
            _mapMessagesRejected++;
            peer.MapMessagesRejected++;
            peer.InvalidFrames++;
            return;
        }
        var certificates = new List<MeshCertificate>();
        var records = new List<MeshRecord>();
        var lists = new List<MeshList>();
        int rejected = 0;
        foreach (byte[] message in parsed.Messages)
        {
            bool decoded = false;
            try
            {
                if (message.Length == 0) continue;
                switch (message[0])
                {
                    case MeshCertificate.Kind:
                        if (MeshCertificateCodec.TryDecode(message, out MeshCertificate? certificate) && certificate is not null)
                        {
                            certificates.Add(certificate);
                            decoded = true;
                        }
                        break;
                    case MeshRecord.Kind:
                        if (MeshRecordCodec.TryDecode(message, out MeshRecord? record) && record is not null)
                        {
                            records.Add(record);
                            decoded = true;
                        }
                        break;
                    case MeshList.Kind:
                        if (MeshListCodec.TryDecode(message, out MeshList? list) && list is not null)
                        {
                            lists.Add(list);
                            decoded = true;
                        }
                        break;
                }
            }
            catch (MeshFormatException)
            {
                decoded = false;
            }
            if (!decoded) rejected++;
        }

        var trusted = new Dictionary<NodeId, byte[]>();
        foreach (MeshCertificate kept in _reduced.KeptCertificates)
        {
            if (kept.Ed25519PublicKey.Length == 32) trusted[kept.Node] = kept.Ed25519PublicKey;
        }
        var verified = new List<MeshCertificate>();
        var pending = new List<MeshCertificate>(certificates);
        bool progress = true;
        while (pending.Count > 0 && progress)
        {
            progress = false;
            for (int i = 0; i < pending.Count;)
            {
                MeshCertificate candidate = pending[i];
                bool hasKey;
                byte[]? signerKey = null;
                if (candidate.By.IsZero)
                {
                    hasKey = true;
                }
                else
                {
                    hasKey = trusted.TryGetValue(candidate.By, out signerKey);
                }
                if (!hasKey)
                {
                    i++;
                    continue;
                }
                bool valid = candidate.By.IsZero
                    ? MeshCertificateCodec.VerifyOwnerSignature(candidate, _ownerPublicKey)
                    : signerKey is not null && MeshCertificateCodec.VerifyNodeSignature(candidate, signerKey, _ownerPublicKey);
                if (valid)
                {
                    verified.Add(candidate);
                    if (candidate.Ed25519PublicKey.Length == 32) trusted[candidate.Node] = candidate.Ed25519PublicKey;
                }
                else
                {
                    rejected++;
                }
                pending.RemoveAt(i);
                progress = true;
            }
        }
        rejected += pending.Count;

        int accepted = verified.Count;
        var candidateMap = _map.Clone();
        foreach (MeshCertificate certificate in verified) candidateMap.AddCertificate(certificate);
        long nowSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        MeshReducerResult pre = MeshReducer.Reduce(_ownerPublicKey, candidateMap.Certificates, candidateMap.Records, nowSeconds);
        foreach (MeshRecord record in records)
        {
            if (pre.TryGetMember(record.Node, out MeshMember? member) && member is not null &&
                MeshRecordCodec.VerifySignature(record, member.Ed25519PublicKey, _ownerPublicKey))
            {
                candidateMap.AddRecord(record);
                accepted++;
            }
            else
            {
                rejected++;
            }
        }
        accepted += lists.Count;
        DateTimeOffset exchangeNow = DateTimeOffset.UtcNow;
        peer.MapMessagesAccepted += accepted;
        peer.MapMessagesRejected += rejected;
        _mapMessagesAccepted += accepted;
        _mapMessagesRejected += rejected;
        peer.InvalidFrames += rejected;
        if (accepted > 0) peer.LastMapAt = exchangeNow;

        MeshReducerResult final = MeshReducer.Reduce(_ownerPublicKey, candidateMap.Certificates, candidateMap.Records, nowSeconds);
        MeshMap newMap = MeshMap.FromReducerResult(final);
        byte[] newDigest = newMap.ComputeHeldDigest();
        if (!CryptographicOperations.FixedTimeEquals(newDigest, _heldDigest))
        {
            ApplyMapLocked(newMap, final, newDigest);
        }
        foreach (MeshList list in lists)
        {
            MeshExchangeResult answer = peer.Exchange.OnPeerList(list);
            SendExchangeResultLocked(peer, answer);
        }
    }

    private void ApplyMapLocked(MeshMap newMap, MeshReducerResult final, byte[] newDigest)
    {
        _map = newMap;
        _reduced = final;
        _heldDigest = newDigest;
        _heldVersion = unchecked((ushort)(_heldVersion + 1));
        if (_heldVersion == 0) _heldVersion = 1;
        _localActive = final.TryGetMember(_node.NodeId, out MeshMember? member) && member is not null && !member.IsOwner;
        foreach (PeerState existing in _peers.Values) existing.Exchange = new MeshExchangeState(newMap);

        try
        {
            MeshFileStore.SaveMap(_directory, newMap);
        }
        catch (Exception ex)
        {
            _persistenceFailures++;
            _persistenceError = ex.GetType().Name;
        }

        if (_gateway is not null && _baseCredentials is not null)
        {
            try
            {
                IReadOnlyList<TransportPeer> meshPeers = BuildMeshPeersLocked();
                using ServerCredentialSet refreshed = _baseCredentials.WithAdditionalPeers(meshPeers);
                _gateway.UpdatePeerKeyring(refreshed.Keyring);
            }
            catch (Exception ex)
            {
                _keyringFailures++;
                _keyringError = ex.GetType().Name;
            }
        }

        if (!_localActive)
        {
            CliLog.Info("mesh", "local node is no longer an active mesh member; mesh credentials withdrawn");
            return;
        }

        TransportField held = HeldFieldLocked();
        foreach (PeerState remaining in _peers.Values.ToArray())
        {
            QueueFieldsLocked(remaining, new[] { held });
        }
        CliLog.Info("mesh", $"applied mesh map certificates={_map.CertificateCount} records={_map.RecordCount} heldVersion={_heldVersion}");
    }

    private void ProcessViaLocked(PeerState peer, byte[] frame)
    {
        if (!MeshViaFrameCodec.TryDecode(frame, out MeshViaFrame? via) || via is null)
        {
            _mapMessagesRejected++;
            peer.InvalidFrames++;
            return;
        }
        if (!_localActive || !_reduced.TryGetMember(peer.NodeId, out MeshMember? sender) || sender is null || !sender.Rights.Has(MeshRights.Relay))
        {
            _viaDropped++;
            peer.ViaDropped++;
            return;
        }
        if (via.IsForwarded || via.Node == peer.NodeId)
        {
            _viaDropped++;
            peer.ViaDropped++;
            return;
        }
        if (via.Node == _node.NodeId)
        {
            // It is for this node's data plane, which this pass deliberately does not implement.
            _viaForLocal++;
            return;
        }
        PeerState? destination = null;
        foreach (PeerState candidate in _peers.Values)
        {
            if (candidate.NodeId == via.Node && candidate.SessionId != peer.SessionId)
            {
                destination = candidate;
                break;
            }
        }
        if (destination is null)
        {
            _viaDropped++;
            peer.ViaDropped++;
            return;
        }
        MeshViaFrame forwarded;
        byte[] encoded;
        try
        {
            forwarded = via.ForwardedBy(peer.NodeId);
            encoded = MeshViaFrameCodec.Encode(forwarded);
        }
        catch (Exception)
        {
            _viaDropped++;
            peer.ViaDropped++;
            return;
        }
        _viaForwarded++;
        peer.ViaForwarded++;
        QueueFrameLocked(destination, encoded);
    }

    private sealed class PeerState
    {
        public uint SessionId { get; init; }
        public NodeId NodeId { get; init; }
        public string Name { get; init; } = string.Empty;
        public IPEndPoint RemoteEndPoint { get; set; } = new(IPAddress.None, 0);
        public MeshExchangeState Exchange { get; set; } = null!;
        public ulong NegotiatedCapabilities { get; init; }
        public bool HeldReceived { get; set; }
        public ushort HeldVersion { get; set; }
        public byte[] HeldDigest { get; set; } = Array.Empty<byte>();
        public uint HeldHalf { get; set; }
        public bool HeldMatch { get; set; }
        public MeshSeenFromDeclaration? SeenFrom { get; set; }
        public ushort LocalSeenFromVersion { get; set; }
        public string? LastSentSeenFromKey { get; set; }
        public DateTimeOffset? LastFieldsAt { get; set; }
        public DateTimeOffset? LastHeldAt { get; set; }
        public DateTimeOffset? LastMapAt { get; set; }
        public long FramesSent { get; set; }
        public long FieldsSent { get; set; }
        public long FramesReceived { get; set; }
        public long FieldsReceived { get; set; }
        public long MapMessagesSent { get; set; }
        public long MapMessagesAccepted { get; set; }
        public long MapMessagesRejected { get; set; }
        public long InvalidFrames { get; set; }
        public long InvalidFields { get; set; }
        public long ViaForwarded { get; set; }
        public long ViaDropped { get; set; }
    }
}
