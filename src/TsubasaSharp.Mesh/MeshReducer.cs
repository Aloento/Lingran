using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.Mesh;

/// <summary>
/// Deterministic membership reducer over kind-1 certificates and kind-2 records
/// (PROTOCOL.md section 10, tag v313.05). It is independent of input order, duplicates
/// and replay: inputs are rebuilt into canonical signed messages, verified, and selected
/// by (serial, check) with a full-SHA-256 and lexicographic message tie-break when both
/// are equal. TsubasaSharp v1 resolves regular membership first and invitation-derived
/// membership second; see the project README for the documented ambiguity gaps.
/// </summary>
public static class MeshReducer
{
    public static MeshReducerResult Reduce(
        ReadOnlySpan<byte> ownerPublicKey,
        IEnumerable<MeshCertificate>? certificates,
        IEnumerable<MeshRecord>? records,
        long nowSeconds)
    {
        if (ownerPublicKey.Length != MeshFormat.KeySize) throw new ArgumentException("the owner public key is 32 bytes", nameof(ownerPublicKey));
        return ReduceCore(ownerPublicKey.ToArray(), certificates, records, nowSeconds);
    }

    /// <summary>Decodes raw certificate and record messages, skipping malformed ones, then reduces.</summary>
    public static MeshReducerResult ReduceMessages(
        ReadOnlySpan<byte> ownerPublicKey,
        IEnumerable<byte[]>? certificateMessages,
        IEnumerable<byte[]>? recordMessages,
        long nowSeconds)
    {
        var certificates = new List<MeshCertificate>();
        if (certificateMessages is not null)
        {
            foreach (byte[] message in certificateMessages)
            {
                if (message is null) continue;
                try { certificates.Add(MeshCertificateCodec.Decode(message)); }
                catch (MeshFormatException) { }
            }
        }
        var records = new List<MeshRecord>();
        if (recordMessages is not null)
        {
            foreach (byte[] message in recordMessages)
            {
                if (message is null) continue;
                try { records.Add(MeshRecordCodec.Decode(message)); }
                catch (MeshFormatException) { }
            }
        }
        return Reduce(ownerPublicKey, certificates, records, nowSeconds);
    }

    private static MeshReducerResult ReduceCore(byte[] owner, IEnumerable<MeshCertificate>? certificates, IEnumerable<MeshRecord>? records, long nowSeconds)
    {
        byte[] ownerPublicKey = owner;
        NodeId ownerId = NodeId.FromEd25519PublicKey(ownerPublicKey);

        var candidates = new List<CertCandidate>();
        if (certificates is not null)
        {
            foreach (var certificate in certificates)
            {
                if (certificate is null) continue;
                byte[] message;
                try
                {
                    message = MeshCertificateCodec.Encode(certificate);
                }
                catch (Exception ex) when (ex is ArgumentException or EncoderFallbackException)
                {
                    continue;
                }
                if (certificate.By.IsZero && !MeshCertificateCodec.VerifyOwnerSignature(certificate, ownerPublicKey)) continue;
                byte[] hash = SHA256.HashData(message);
                uint check = BinaryPrimitives.ReadUInt32BigEndian(hash);
                candidates.Add(new CertCandidate
                {
                    Certificate = certificate,
                    Message = message,
                    Hash = hash,
                    Check = check,
                    Target = certificate.Node,
                    By = certificate.By,
                    IsInvitation = (certificate.Rights & MeshRights.Invitation) != 0,
                    HasGone = (certificate.Rights & MeshRights.Gone) != 0,
                });
            }
        }

        var settled = new Dictionary<NodeId, Entity>();
        var ownerEntity = new Entity
        {
            Id = ownerId,
            IsOwner = true,
            Rank = 0,
            Rights = MeshRights.All,
            Ed25519PublicKey = (byte[])ownerPublicKey.Clone(),
            X25519PublicKey = [],
            Name = string.Empty,
            HeldBy = NodeId.Zero,
            Serial = 0,
        };
        settled.Add(ownerId, ownerEntity);

        var byRank = candidates.Where(c => c.Certificate.Rank > 0)
            .GroupBy(c => c.Certificate.Rank)
            .OrderBy(g => g.Key)
            .ToList();

        foreach (var rankGroup in byRank)
        {
            uint r = rankGroup.Key;
            foreach (var targetGroup in rankGroup.GroupBy(c => c.Target).OrderBy(g => g.Key))
            {
                NodeId target = targetGroup.Key;
                if (settled.ContainsKey(target)) continue;

                var eligible = new List<CertCandidate>();
                foreach (var c in targetGroup)
                {
                    if (IsEligibleAdmission(c, r, settled, ownerPublicKey)) eligible.Add(c);
                }
                if (eligible.Count == 0) continue;

                CertCandidate anchor = eligible[0];
                for (int i = 1; i < eligible.Count; i++)
                {
                    if (CompareCertOrder(eligible[i], anchor) > 0) anchor = eligible[i];
                }

                byte[] ed25519 = anchor.Certificate.Ed25519PublicKey.ToArray();
                bool isInvitation = anchor.IsInvitation;
                CertCandidate? holding = null;
                foreach (var c in candidates)
                {
                    if (c.Target != target) continue;
                    if (c.IsInvitation != isInvitation) continue;
                    if (!c.Certificate.Ed25519PublicKey.AsSpan().SequenceEqual(ed25519)) continue;
                    if (!IsCountingFor(c, r, isInvitation, settled, ownerPublicKey)) continue;
                    if (holding is null || CompareCertOrder(c, holding) > 0) holding = c;
                }
                if (holding is null) continue;

                MeshRights signerRights = holding.By.IsZero ? MeshRights.All : settled[holding.By].Rights;
                var entity = new Entity
                {
                    Id = target,
                    IsOwner = false,
                    IsInvitation = isInvitation,
                    Rank = r,
                    Ed25519PublicKey = ed25519,
                    X25519PublicKey = holding.Certificate.X25519PublicKey.ToArray(),
                    Holding = holding,
                    HeldBy = holding.By,
                    Serial = holding.Certificate.Serial,
                    Active = !holding.HasGone,
                    Rights = holding.HasGone ? MeshRights.None : MeshRightsExtensions.Attenuate(holding.Certificate.Rights & MeshRightsExtensions.OrdinaryMask, signerRights),
                    Name = holding.Certificate.Name ?? string.Empty,
                    Behind = holding.Certificate.Behind?.ToArray() ?? [],
                    Reached = holding.Certificate.Reached?.ToArray() ?? [],
                    Allow = signerRights.Has(MeshRights.Open) ? (holding.Certificate.Allow?.ToArray() ?? []) : [],
                };
                settled.Add(target, entity);
            }
        }

        // Self certificates speak only of name and reached, and only when later than the holding certificate.
        foreach (var entity in settled.Values.OrderBy(e => e.Id))
        {
            if (entity.IsInvitation) continue;
            if (!entity.IsOwner && !entity.Active) continue;
            CertCandidate? bestSelf = null;
            foreach (var c in candidates)
            {
                if (c.Target != entity.Id || c.By != entity.Id) continue;
                if (c.IsInvitation) continue;
                if (!c.Certificate.Ed25519PublicKey.AsSpan().SequenceEqual(entity.Ed25519PublicKey)) continue;
                if (!MeshCertificateCodec.VerifyNodeSignature(c.Certificate, entity.Ed25519PublicKey, ownerPublicKey)) continue;
                if (bestSelf is null || CompareCertOrder(c, bestSelf) > 0) bestSelf = c;
            }
            if (bestSelf is not null && (entity.Holding is null || CompareCertOrder(bestSelf, entity.Holding) > 0))
            {
                entity.Self = bestSelf;
                entity.Name = bestSelf.Certificate.Name ?? string.Empty;
                entity.Reached = bestSelf.Certificate.Reached?.ToArray() ?? [];
            }
        }

        var recordCandidates = new List<RecordCandidate>();
        if (records is not null)
        {
            foreach (var record in records)
            {
                if (record is null) continue;
                byte[] message;
                try
                {
                    message = MeshRecordCodec.Encode(record);
                }
                catch (ArgumentException)
                {
                    continue;
                }
                byte[] hash = SHA256.HashData(message);
                recordCandidates.Add(new RecordCandidate
                {
                    Record = record,
                    Message = message,
                    Hash = hash,
                    Check = BinaryPrimitives.ReadUInt32BigEndian(hash),
                });
            }
        }

        var regularActive = new HashSet<NodeId>(settled.Values
            .Where(e => e.IsOwner || (!e.IsInvitation && e.Active))
            .Select(e => e.Id));

        var invitationEntities = settled.Values.Where(e => e.IsInvitation).OrderBy(e => e.Id).ToList();
        var invitationStatus = new Dictionary<NodeId, InvitationLifetime>();
        var joinCandidateByInvitation = new Dictionary<NodeId, CertCandidate?>();

        foreach (var invitation in invitationEntities)
        {
            bool revoked = invitation.Holding is null || invitation.Holding.HasGone;
            bool expired = invitation.Holding is not null &&
                nowSeconds >= (long)invitation.Holding.Certificate.Serial + MeshFormat.InvitationLifetimeSeconds;
            CertCandidate? bestJoin = null;
            if (invitation.Holding is not null && !revoked)
            {
                foreach (var c in candidates)
                {
                    if (c.By != invitation.Id) continue;
                    if (c.IsInvitation || c.HasGone) continue;
                    if (c.Certificate.Rank <= invitation.Rank) continue;
                    if (settled.TryGetValue(c.Target, out var targetEntity) && targetEntity.IsInvitation) continue;
                    if (!MeshCertificateCodec.VerifyNodeSignature(c.Certificate, invitation.Ed25519PublicKey, ownerPublicKey)) continue;
                    // An invitation's certificate counts for one node: the one with the lowest serial, or check.
                    if (bestJoin is null || CompareCertOrder(c, bestJoin) < 0) bestJoin = c;
                }
            }

            bool consumed = false;
            if (bestJoin is not null && !revoked)
            {
                foreach (var rc in recordCandidates)
                {
                    if (rc.Record.Node != bestJoin.Target) continue;
                    if (MeshRecordCodec.VerifySignature(rc.Record, bestJoin.Certificate.Ed25519PublicKey, ownerPublicKey))
                    {
                        consumed = true;
                        break;
                    }
                }
            }

            bool active = !revoked && !expired && !consumed;
            invitationStatus[invitation.Id] = new InvitationLifetime(expired, consumed, revoked);
            // An invitation counts for one machine: the holder of its lowest (serial, check) join
            // certificate. If that machine already belongs by a regular certificate the invitation
            // still ends when its record is seen, but it cannot hand its rights to another node.
            joinCandidateByInvitation[invitation.Id] = active && bestJoin is not null && !regularActive.Contains(bestJoin.Target) ? bestJoin : null;
        }

        // 
        var winners = new Dictionary<NodeId, (CertCandidate Join, Entity Invitation)>();
        foreach (var invitation in invitationEntities)
        {
            var join = joinCandidateByInvitation[invitation.Id];
            if (join is null) continue;
            if (!winners.TryGetValue(join.Target, out var current) || CompareCertOrder(join, current.Join) < 0)
                winners[join.Target] = (join, invitation);
        }

        var joinedEntities = new Dictionary<NodeId, Entity>();
        var joinedByInvitation = new Dictionary<NodeId, (NodeId Node, CertCandidate Join)>();
        foreach (var pair in winners.OrderBy(p => p.Key))
        {
            NodeId target = pair.Key;
            CertCandidate join = pair.Value.Join;
            Entity invitation = pair.Value.Invitation;
            var entity = new Entity
            {
                Id = target,
                IsInvitation = false,
                IsInvitationJoined = true,
                InvitationId = invitation.Id,
                Rank = join.Certificate.Rank,
                Rights = invitation.Rights & MeshRightsExtensions.OrdinaryMask,
                Ed25519PublicKey = join.Certificate.Ed25519PublicKey.ToArray(),
                X25519PublicKey = join.Certificate.X25519PublicKey.ToArray(),
                Holding = join,
                HeldBy = join.By,
                Serial = join.Certificate.Serial,
                Active = true,
                Name = join.Certificate.Name ?? string.Empty,
                Behind = join.Certificate.Behind?.ToArray() ?? [],
                Reached = join.Certificate.Reached?.ToArray() ?? [],
                Allow = invitation.Rights.Has(MeshRights.Open) ? (join.Certificate.Allow?.ToArray() ?? []) : [],
            };

            CertCandidate? bestSelf = null;
            foreach (var c in candidates)
            {
                if (c.Target != target || c.By != target) continue;
                if (c.IsInvitation) continue;
                if (!c.Certificate.Ed25519PublicKey.AsSpan().SequenceEqual(entity.Ed25519PublicKey)) continue;
                if (!MeshCertificateCodec.VerifyNodeSignature(c.Certificate, entity.Ed25519PublicKey, ownerPublicKey)) continue;
                if (bestSelf is null || CompareCertOrder(c, bestSelf) > 0) bestSelf = c;
            }
            if (bestSelf is not null && CompareCertOrder(bestSelf, join) > 0)
            {
                entity.Self = bestSelf;
                entity.Name = bestSelf.Certificate.Name ?? string.Empty;
                entity.Reached = bestSelf.Certificate.Reached?.ToArray() ?? [];
            }

            joinedEntities.Add(target, entity);
            joinedByInvitation[invitation.Id] = (target, join);
        }

        var allMemberEntities = settled.Values
            .Where(e => e.IsOwner || (!e.IsInvitation && e.Active))
            .Concat(joinedEntities.Values)
            .OrderBy(e => e.Rank).ThenBy(e => e.Id)
            .ToList();

        var keptRecordByNode = new Dictionary<NodeId, RecordCandidate>();
        foreach (var member in allMemberEntities)
        {
            RecordCandidate? bestRecord = null;
            foreach (var rc in recordCandidates)
            {
                if (rc.Record.Node != member.Id) continue;
                if (!MeshRecordCodec.VerifySignature(rc.Record, member.Ed25519PublicKey, ownerPublicKey)) continue;
                if (bestRecord is null || CompareRecordOrder(rc, bestRecord) > 0) bestRecord = rc;
            }
            if (bestRecord is not null) keptRecordByNode[member.Id] = bestRecord;
        }

        // Duplicate names: lower rank, then lower ID keeps the plain name; later ones get -2, -3, ...
        var usedNames = new HashSet<string>(StringComparer.Ordinal);
        var members = new List<MeshMember>(allMemberEntities.Count);
        foreach (var entity in allMemberEntities)
        {
            string declared = entity.Name ?? string.Empty;
            string assigned = declared;
            if (declared.Length > 0)
            {
                if (usedNames.Contains(assigned))
                {
                    for (int suffix = 2; ; suffix++)
                    {
                        string candidateName = declared + "-" + suffix;
                        if (!usedNames.Contains(candidateName))
                        {
                            assigned = candidateName;
                            break;
                        }
                    }
                }
                usedNames.Add(assigned);
            }
            members.Add(ToMember(entity, assigned, declared));
        }

        var memberDictionary = new Dictionary<NodeId, MeshMember>(members.Count);
        foreach (var member in members) memberDictionary.Add(member.NodeId, member);

        var invitationStates = new List<MeshInvitationState>();
        foreach (var invitation in invitationEntities)
        {
            if (invitation.Holding is null) continue;
            InvitationLifetime lifetime = invitationStatus[invitation.Id];
            joinedByInvitation.TryGetValue(invitation.Id, out var joined);
            invitationStates.Add(new MeshInvitationState
            {
                InvitationId = invitation.Id,
                Certificate = invitation.Holding.Certificate,
                Rank = invitation.Rank,
                Serial = invitation.Holding.Certificate.Serial,
                DeclaredRights = invitation.Holding.Certificate.Rights,
                Rights = invitation.Rights,
                Expired = lifetime.Expired,
                Consumed = lifetime.Consumed,
                Revoked = lifetime.Revoked,
                JoinedNodeId = joined.Join is null ? null : joined.Node,
                JoinCertificate = joined.Join?.Certificate,
            });
        }

        var keptCertsByKey = new SortedDictionary<MeshListKey, MeshCertificate>();
        void AddCert(MeshCertificate? certificate)
        {
            if (certificate is null) return;
            var key = new MeshListKey(certificate.Node, certificate.By);
            if (keptCertsByKey.TryGetValue(key, out var existing))
            {
                byte[] existingMessage = MeshCertificateCodec.Encode(existing);
                byte[] newMessage = MeshCertificateCodec.Encode(certificate);
                if (compareMessage(existingMessage, newMessage) >= 0) return;
            }
            keptCertsByKey[key] = certificate;
        }
        foreach (var member in members)
        {
            if (member.HoldingCertificate is not null) AddCert(member.HoldingCertificate);
            if (member.SelfCertificate is not null) AddCert(member.SelfCertificate);
        }
        foreach (var state in invitationStates)
        {
            // Keep the latest invitation certificate in every state, including the bit-15
            // revocation, so that an ended invitation is passed on like any other holding
            // certificate. Invitation-signed join certificates themselves are kept only for
            // an active invitation (below).
            AddCert(state.Certificate);
        }
        foreach (var entity in settled.Values)
        {
            // A removed node is no member, but the bit-15 certificate that removed it is
            // its holding certificate and must stay in the held map, or the removal could
            // not be passed on and would be forgotten on the next digest exchange.
            if (!entity.IsOwner && !entity.IsInvitation && !entity.Active) AddCert(entity.Holding?.Certificate);
        }
        foreach (var pair in joinedByInvitation.OrderBy(p => p.Key))
        {
            AddCert(pair.Value.Join.Certificate);
        }

        var keptRecords = allMemberEntities
            .Where(e => keptRecordByNode.ContainsKey(e.Id))
            .OrderBy(e => e.Id)
            .Select(e => keptRecordByNode[e.Id].Record)
            .ToArray();

        var entriesByKey = new SortedDictionary<MeshListKey, MeshListEntry>();
        foreach (var certificate in keptCertsByKey.Values)
        {
            var entry = MeshListCodec.EntryFor(certificate);
            entriesByKey[entry.Key] = entry;
        }
        foreach (var record in keptRecords)
        {
            var entry = MeshListCodec.EntryFor(record);
            entriesByKey[entry.Key] = entry;
        }
        var heldEntries = entriesByKey.Values.ToArray();
        MeshListKey first = heldEntries.Length == 0 ? default : heldEntries[0].Key;
        MeshListKey last = heldEntries.Length == 0 ? default : heldEntries[^1].Key;
        var heldList = new MeshList { First = first, Last = last, Entries = heldEntries };

        return new MeshReducerResult
        {
            OwnerPublicKey = (byte[])ownerPublicKey.Clone(),
            NowSeconds = nowSeconds,
            Members = memberDictionary,
            MemberList = members,
            Invitations = invitationStates,
            KeptCertificates = keptCertsByKey.Values.ToArray(),
            KeptRecords = keptRecords,
            HeldEntries = heldEntries,
            HeldDigest = MeshHeldDigest.Compute(heldEntries),
            HeldList = heldList,
        };
    }

    private static bool IsEligibleAdmission(CertCandidate c, uint rank, Dictionary<NodeId, Entity> settled, byte[] ownerPublicKey)
    {
        if (c.By.IsZero) return true;
        if (!settled.TryGetValue(c.By, out var signer)) return false;
        if (signer.IsInvitation || signer.IsInvitationJoined) return false;
        if (!signer.Active) return false;
        if (signer.Rank >= rank) return false;
        if (signer.Rank >= c.Certificate.Rank) return false;
        if (!signer.Rights.Has(MeshRights.Admit)) return false;
        return MeshCertificateCodec.VerifyNodeSignature(c.Certificate, signer.Ed25519PublicKey, ownerPublicKey);
    }

    private static bool IsCountingFor(CertCandidate c, uint targetRank, bool targetIsInvitation, Dictionary<NodeId, Entity> settled, byte[] ownerPublicKey)
    {
        if (c.By.IsZero) return c.Certificate.Rank > 0; // owner rank 0 < certificate rank and < target rank
        if (!settled.TryGetValue(c.By, out var signer)) return false;
        if (signer.IsInvitation || signer.IsInvitationJoined) return false;
        if (!signer.Active) return false;
        if (signer.Rank >= targetRank) return false;
        if (signer.Rank >= c.Certificate.Rank) return false;
        if (c.Certificate.Rank < targetRank) return false;
        if (!signer.Rights.Has(MeshRights.Admit)) return false;
        return MeshCertificateCodec.VerifyNodeSignature(c.Certificate, signer.Ed25519PublicKey, ownerPublicKey);
    }

    private static MeshMember ToMember(Entity entity, string name, string declaredName) => new()
    {
        NodeId = entity.Id,
        IsOwner = entity.IsOwner,
        IsInvitationDerived = entity.IsInvitationJoined,
        InvitationId = entity.InvitationId,
        Rank = entity.Rank,
        Rights = entity.Rights,
        Ed25519PublicKey = (byte[])entity.Ed25519PublicKey.Clone(),
        X25519PublicKey = (byte[])entity.X25519PublicKey.Clone(),
        Name = name,
        DeclaredName = declaredName,
        Serial = entity.Serial,
        HeldBy = entity.HeldBy,
        HoldingCertificate = entity.Holding?.Certificate,
        SelfCertificate = entity.Self?.Certificate,
        Behind = entity.Behind.ToArray(),
        Reached = entity.Reached.ToArray(),
        Allow = entity.Allow.ToArray(),
    };

    private static int CompareCertOrder(CertCandidate a, CertCandidate b)
    {
        int c = a.Certificate.Serial.CompareTo(b.Certificate.Serial);
        if (c != 0) return c;
        c = a.Check.CompareTo(b.Check);
        if (c != 0) return c;
        c = a.Hash.AsSpan().SequenceCompareTo(b.Hash);
        if (c != 0) return c;
        return compareMessage(a.Message, b.Message);
    }

    private static int CompareRecordOrder(RecordCandidate a, RecordCandidate b)
    {
        if (ReferenceEquals(a, b)) return 0;
        int c = a.Record.Version.CompareTo(b.Record.Version);
        if (c != 0) return c;
        c = a.Check.CompareTo(b.Check);
        if (c != 0) return c;
        c = a.Hash.AsSpan().SequenceCompareTo(b.Hash);
        if (c != 0) return c;
        return compareMessage(a.Message, b.Message);
    }

    private static int compareMessage(byte[] a, byte[] b)
    {
        int c = a.AsSpan().SequenceCompareTo(b);
        return c != 0 ? c : a.Length.CompareTo(b.Length);
    }

    private sealed class Entity
    {
        public NodeId Id;
        public bool IsOwner;
        public bool IsInvitation;
        public bool IsInvitationJoined;
        public NodeId? InvitationId;
        public uint Rank;
        public MeshRights Rights;
        public byte[] Ed25519PublicKey = [];
        public byte[] X25519PublicKey = [];
        public bool Active = true;
        public CertCandidate? Holding;
        public CertCandidate? Self;
        public NodeId HeldBy;
        public uint Serial;
        public string Name = string.Empty;
        public MeshBehindNetwork[] Behind = [];
        public MeshReachedAddress[] Reached = [];
        public MeshAllowedAccess[] Allow = [];
    }

    private sealed class CertCandidate
    {
        public MeshCertificate Certificate = null!;
        public byte[] Message = [];
        public byte[] Hash = [];
        public uint Check;
        public NodeId Target;
        public NodeId By;
        public bool IsInvitation;
        public bool HasGone;
    }

    private sealed class RecordCandidate
    {
        public MeshRecord Record = null!;
        public byte[] Message = [];
        public byte[] Hash = [];
        public uint Check;
    }

    private readonly record struct InvitationLifetime(bool Expired, bool Consumed, bool Revoked);
}
