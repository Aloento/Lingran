using System.Security.Cryptography;

namespace TsubasaSharp.Mesh;

/// <summary>What a mesh exchange step wants to send after a peer's held declaration or list.</summary>
public enum MeshExchangeMessageKind
{
    /// <summary>Nothing to send now.</summary>
    None = 0,
    /// <summary>One kind-3 list message to send in a MAP frame.</summary>
    List = 1,
    /// <summary>Changed certificates/records, or the answer to a peer's list.</summary>
    Changes = 2,
}

/// <summary>The result of one peer-exchange step: opaque mesh messages plus a MAP frame helper.</summary>
public sealed class MeshExchangeResult
{
    public bool DigestsAgree { get; init; }
    public MeshExchangeMessageKind Kind { get; init; }
    /// <summary>Opaque kind-1/2/3 messages to put in one MAP frame; empty when nothing is sent.</summary>
    public IReadOnlyList<byte[]> Messages { get; init; } = Array.Empty<byte[]>();
    public bool HasMessages => Messages.Count != 0;

    /// <summary>Builds the complete MAP frame (type 0x11) for the messages, or null when there are none.</summary>
    public byte[]? EncodeMapFrame() => HasMessages ? MeshMapFrameCodec.Encode(Messages) : null;

    public static MeshExchangeResult Agreed { get; } = new() { DigestsAgree = true };
    public static MeshExchangeResult NothingToSend { get; } = new();
}

/// <summary>
/// Pure, transport-free v1 implementation of PROTOCOL.md section 10 'Keeping it the same'.
/// The caller feeds each peer held declaration and each peer kind-3 list; the state
/// returns opaque mesh messages for a MAP frame. On equal digests it snapshots the local
/// map as a baseline. When a peer later declares another digest, entries newer than that
/// baseline are sent as changed certificates/records; without a baseline the local list
/// is sent instead. A peer list is answered with <see cref="MeshMap.AnswerList"/>.
/// Timers, retries, session wiring, signature checks and applying received messages are
/// deliberately outside this state (the reducer validates membership afterwards).
/// </summary>
public sealed class MeshExchangeState
{
    private readonly MeshMap _local;
    private MeshMap? _baseline;

    public MeshExchangeState(MeshMap local)
    {
        ArgumentNullException.ThrowIfNull(local);
        _local = local;
    }

    /// <summary>True after at least one equal-digest declaration established an incremental baseline.</summary>
    public bool HasBaseline => _baseline is not null;
    public int BaselineCount => _baseline?.Count ?? 0;

    /// <summary>Forgets the incremental baseline so the next differing digest sends a full list.</summary>
    public void ResetBaseline() => _baseline = null;

    /// <summary>
    /// Handles a peer's held declaration. Equal digests store a local snapshot and
    /// return <see cref="MeshExchangeResult.Agreed"/>. Otherwise, if a baseline exists,
    /// returns entries changed/added since the baseline; if none exists, returns the
    /// local list. A peer that is behind or diverged while local has nothing new since
    /// the baseline yields <see cref="MeshExchangeResult.NothingToSend"/>.
    /// </summary>
    public MeshExchangeResult OnPeerHeld(MeshHeldDeclaration peerHeld)
    {
        ArgumentNullException.ThrowIfNull(peerHeld);
        byte[] localDigest = _local.ComputeHeldDigest();
        if (CryptographicOperations.FixedTimeEquals(peerHeld.DigestSpan, localDigest))
        {
            _baseline = _local.Clone();
            return MeshExchangeResult.Agreed;
        }

        if (_baseline is null)
        {
            MeshList list = _local.CreateList();
            return new MeshExchangeResult
            {
                Kind = MeshExchangeMessageKind.List,
                Messages = new[] { MeshListCodec.Encode(list) },
            };
        }

        var baselineByKey = new Dictionary<MeshListKey, MeshListEntry>(_baseline.Count);
        foreach (MeshListEntry entry in _baseline.Entries) baselineByKey.Add(entry.Key, entry);

        var changedCertificates = new List<MeshCertificate>();
        var changedRecords = new List<MeshRecord>();
        foreach (MeshListEntry entry in _local.Entries)
        {
            bool changed;
            if (!baselineByKey.TryGetValue(entry.Key, out MeshListEntry old))
            {
                changed = true;
            }
            else
            {
                int comparison = MeshMap.CompareVersion(entry.Number, entry.Check, old.Number, old.Check);
                changed = comparison > 0;
                if (comparison == 0)
                {
                    // Equal (number,check) with different bytes is only possible via our
                    // documented v1 tie-break; still treat it as a change to pass on.
                    if (entry.By != NodeId.AllOnes && _local.TryGetCertificate(entry.Node, entry.By, out MeshCertificate? currentCert)
                        && _baseline.TryGetCertificate(entry.Node, entry.By, out MeshCertificate? oldCert)
                        && currentCert is not null && oldCert is not null)
                    {
                        changed = !MeshCertificateCodec.Encode(currentCert).AsSpan().SequenceEqual(MeshCertificateCodec.Encode(oldCert));
                    }
                    else if (entry.By == NodeId.AllOnes && _local.TryGetRecord(entry.Node, out MeshRecord? currentRecord)
                        && _baseline.TryGetRecord(entry.Node, out MeshRecord? oldRecord)
                        && currentRecord is not null && oldRecord is not null)
                    {
                        changed = !MeshRecordCodec.Encode(currentRecord).AsSpan().SequenceEqual(MeshRecordCodec.Encode(oldRecord));
                    }
                }
            }
            if (!changed) continue;
            if (entry.By != NodeId.AllOnes)
            {
                if (_local.TryGetCertificate(entry.Node, entry.By, out MeshCertificate? certificate) && certificate is not null)
                    changedCertificates.Add(certificate);
            }
            else if (_local.TryGetRecord(entry.Node, out MeshRecord? record) && record is not null)
            {
                changedRecords.Add(record);
            }
        }

        var messages = new List<byte[]>(changedCertificates.Count + changedRecords.Count);
        foreach (MeshCertificate certificate in MeshMap.OrderSignerFirst(changedCertificates))
            messages.Add(MeshCertificateCodec.Encode(certificate));
        foreach (MeshRecord record in changedRecords) messages.Add(MeshRecordCodec.Encode(record));
        if (messages.Count == 0) return MeshExchangeResult.NothingToSend;
        return new MeshExchangeResult { Kind = MeshExchangeMessageKind.Changes, Messages = messages };
    }

    /// <summary>
    /// Handles a peer's kind-3 list: answers with every held certificate/record the
    /// list lacks or has an earlier version of (plus the invitation-special case),
    /// certificates signer-first. Returns no messages when the peer is up to date.
    /// </summary>
    public MeshExchangeResult OnPeerList(MeshList peerList)
    {
        ArgumentNullException.ThrowIfNull(peerList);
        MeshListAnswer answer = _local.AnswerList(peerList);
        if (answer.IsEmpty) return MeshExchangeResult.NothingToSend;
        var messages = new List<byte[]>(answer.Count);
        foreach (MeshCertificate certificate in answer.Certificates) messages.Add(MeshCertificateCodec.Encode(certificate));
        foreach (MeshRecord record in answer.Records) messages.Add(MeshRecordCodec.Encode(record));
        return new MeshExchangeResult { Kind = MeshExchangeMessageKind.Changes, Messages = messages };
    }
}
