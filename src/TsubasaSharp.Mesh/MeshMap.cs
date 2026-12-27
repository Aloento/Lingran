using System.Security.Cryptography;

namespace TsubasaSharp.Mesh;

/// <summary>
/// The certificates and records one end answers with for a peer's kind-3 list.
/// Certificates are ordered so a signer's own certificate precedes what it signed;
/// records follow, sorted by node ID.
/// </summary>
public sealed record MeshListAnswer
{
    public IReadOnlyList<MeshCertificate> Certificates { get; init; } = [];
    public IReadOnlyList<MeshRecord> Records { get; init; } = [];
    public bool IsEmpty => Certificates.Count == 0 && Records.Count == 0;
    public int Count => Certificates.Count + Records.Count;

    /// <summary>A new map holding exactly the answer's messages (same merge rules as any other map).</summary>
    public MeshMap ToMap()
    {
        var map = new MeshMap();
        foreach (var certificate in Certificates) map.AddCertificate(certificate);
        foreach (var record in Records) map.AddRecord(record);
        return map;
    }
}

/// <summary>
/// In-memory map of signed certificates and records, keyed by the 16-byte (node||by)
/// list key. For one key the message with the higher (number, check) holds. Equal
/// (number, check) with different bytes is not defined by the public protocol; v1
/// breaks that tie by SHA-256 of the message and then by the message bytes, the same
/// tie-break the reducer uses, so every node holding the same inputs keeps the same one.
/// The map is a storage/sync helper: signatures and membership are checked by
/// <see cref="MeshReducer"/>, not here.
/// </summary>
public sealed class MeshMap
{
    private readonly Dictionary<MeshListKey, MapEntry> _entries = new();

    private sealed class MapEntry
    {
        public required MeshListKey Key;
        public uint Number;
        public uint Check;
        public required byte[] Message;
        public MeshCertificate? Certificate;
        public MeshRecord? Record;
    }

    public int Count => _entries.Count;
    public int CertificateCount => CountCertificates();
    public int RecordCount => CountRecords();

    private int CountCertificates()
    {
        int count = 0;
        foreach (var entry in _entries.Values) if (entry.Certificate is not null) count++;
        return count;
    }

    private int CountRecords()
    {
        int count = 0;
        foreach (var entry in _entries.Values) if (entry.Record is not null) count++;
        return count;
    }

    /// <summary>The kind-3 list entries for everything held, in ascending key order.</summary>
    public IReadOnlyList<MeshListEntry> Entries
    {
        get
        {
            var result = new List<MeshListEntry>(_entries.Count);
            foreach (var entry in SortedEntries()) result.Add(new MeshListEntry(entry.Key.Node, entry.Key.By, entry.Number, entry.Check));
            return result;
        }
    }

    /// <summary>Held certificates sorted by list key.</summary>
    public IReadOnlyList<MeshCertificate> Certificates
    {
        get
        {
            var result = new List<MeshCertificate>();
            foreach (var entry in SortedEntries()) if (entry.Certificate is not null) result.Add(entry.Certificate);
            return result;
        }
    }

    /// <summary>Held records sorted by node ID (their list key).</summary>
    public IReadOnlyList<MeshRecord> Records
    {
        get
        {
            var result = new List<MeshRecord>();
            foreach (var entry in SortedEntries()) if (entry.Record is not null) result.Add(entry.Record);
            return result;
        }
    }

    private List<MapEntry> SortedEntries()
    {
        var sorted = new List<MapEntry>(_entries.Values);
        sorted.Sort(static (a, b) => a.Key.CompareTo(b.Key));
        return sorted;
    }

    /// <summary>The list message describing everything currently held, or First=Last=zero when empty.</summary>
    /// <exception cref="InvalidOperationException">More than 255 messages are held; kind-3 lists carry an 8-bit count.</exception>
    public MeshList CreateList()
    {
        var entries = Entries;
        if (entries.Count > MeshFormat.MaxCollectionCount)
            throw new InvalidOperationException("a kind-3 list holds at most 255 entries; the public protocol defines no chunking");
        return new MeshList
        {
            First = entries.Count == 0 ? default : entries[0].Key,
            Last = entries.Count == 0 ? default : entries[^1].Key,
            Entries = entries,
        };
    }

    /// <summary>TsubasaSharp held digest v1 (first 8 bytes of SHA-256 over the sorted 24-byte entries).</summary>
    public byte[] ComputeHeldDigest() => MeshHeldDigest.Compute(Entries);

    /// <summary>Adds a signed certificate. Returns true when it was added or replaced the held one.</summary>
    /// <exception cref="ArgumentException">The certificate cannot be encoded (bad key lengths, counts or signature length).</exception>
    public bool AddCertificate(MeshCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        byte[] message = MeshCertificateCodec.Encode(certificate);
        if (message.Length > MeshFormat.MaxMessageBytes) throw new ArgumentException("certificate message exceeds the format limit", nameof(certificate));
        MeshListKey key = MeshListKey.ForCertificate(certificate.Node, certificate.By);
        return Add(new MapEntry
        {
            Key = key,
            Number = certificate.Serial,
            Check = MeshSigning.Check(message),
            Message = message,
            Certificate = certificate,
        });
    }

    /// <summary>Adds a signed record. Returns true when it was added or replaced the held one.</summary>
    /// <exception cref="ArgumentException">The record cannot be encoded.</exception>
    public bool AddRecord(MeshRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        byte[] message = MeshRecordCodec.Encode(record);
        if (message.Length > MeshFormat.MaxMessageBytes) throw new ArgumentException("record message exceeds the format limit", nameof(record));
        MeshListKey key = MeshListKey.ForRecord(record.Node);
        return Add(new MapEntry
        {
            Key = key,
            Number = record.Version,
            Check = MeshSigning.Check(message),
            Message = message,
            Record = record,
        });
    }

    /// <summary>Adds a raw kind-1 certificate or kind-2 record message. Other kinds throw <see cref="MeshFormatException"/>.</summary>
    public bool AddMessage(ReadOnlySpan<byte> message)
    {
        if (message.Length == 0) throw new MeshFormatException("empty message");
        // Certificate and record kinds are both wire version 1; the list/record shapes are
        // distinguished by their own decoders only after the kind byte.
        if (message[0] == MeshRecord.Kind) return AddRecord(MeshRecordCodec.Decode(message));
        if (message[0] == MeshCertificate.Kind) return AddCertificate(MeshCertificateCodec.Decode(message));
        throw new MeshFormatException("a map message must be a version-1 certificate or record");
    }

    /// <summary>Merges all certificates and records of another map using the same hold rule.</summary>
    public void Merge(MeshMap other)
    {
        ArgumentNullException.ThrowIfNull(other);
        if (ReferenceEquals(this, other)) return;
        foreach (var entry in other.SortedEntries())
        {
            if (entry.Certificate is not null) AddCertificate(entry.Certificate);
            else if (entry.Record is not null) AddRecord(entry.Record);
        }
    }

    /// <summary>A copy holding the same entries.</summary>
    public MeshMap Clone()
    {
        var copy = new MeshMap();
        foreach (var entry in SortedEntries())
        {
            byte[] message = (byte[])entry.Message.Clone();
            copy._entries[entry.Key] = new MapEntry
            {
                Key = entry.Key,
                Number = entry.Number,
                Check = entry.Check,
                Message = message,
                Certificate = entry.Certificate,
                Record = entry.Record,
            };
        }
        return copy;
    }

    /// <summary>A map holding what the reducer keeps (effective certificates and valid records).</summary>
    public static MeshMap FromReducerResult(MeshReducerResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var map = new MeshMap();
        foreach (var certificate in result.KeptCertificates) map.AddCertificate(certificate);
        foreach (var record in result.KeptRecords) map.AddRecord(record);
        return map;
    }

    public bool TryGetCertificate(NodeId node, NodeId by, out MeshCertificate? certificate)
    {
        if (_entries.TryGetValue(MeshListKey.ForCertificate(node, by), out var entry) && entry.Certificate is not null)
        {
            certificate = entry.Certificate;
            return true;
        }
        certificate = null;
        return false;
    }

    public bool TryGetRecord(NodeId node, out MeshRecord? record)
    {
        if (_entries.TryGetValue(MeshListKey.ForRecord(node), out var entry) && entry.Record is not null)
        {
            record = entry.Record;
            return true;
        }
        record = null;
        return false;
    }

    /// <summary>
    /// Builds the answer to a peer's list: every held entry the list lacks, or that the
    /// list has an earlier one of. For a certificate signed by an invitation identity the
    /// answer also carries a held entry when the list has a later one, mirroring the
    /// public rule phrase "(of an invitation's, a later)". Whether the invitation identity
    /// is known is decided from held certificates carrying bit 14.
    /// Peers' lists with more than 255 entries or duplicate keys are rejected.
    /// </summary>
    public MeshListAnswer AnswerList(MeshList remoteList)
    {
        ArgumentNullException.ThrowIfNull(remoteList);
        var remoteEntries = remoteList.Entries ?? [];
        if (remoteEntries.Count > MeshFormat.MaxCollectionCount) throw new ArgumentException("a list holds at most 255 entries", nameof(remoteList));
        var remoteByKey = new Dictionary<MeshListKey, MeshListEntry>(remoteEntries.Count);
        MeshListKey prior = default;
        for (int i = 0; i < remoteEntries.Count; i++)
        {
            MeshListEntry entry = remoteEntries[i];
            if (i > 0 && entry.Key <= prior) throw new ArgumentException("list entries must be strictly ascending by node||by", nameof(remoteList));
            remoteByKey.Add(entry.Key, entry);
            prior = entry.Key;
        }

        var invitationIds = new HashSet<NodeId>();
        foreach (var entry in _entries.Values)
        {
            if (entry.Certificate is not null && entry.Certificate.IsInvitation) invitationIds.Add(entry.Certificate.Node);
        }

        var certificates = new List<MeshCertificate>();
        var records = new List<MeshRecord>();
        foreach (var entry in SortedEntries())
        {
            bool send;
            if (!remoteByKey.TryGetValue(entry.Key, out MeshListEntry remote))
            {
                send = true;
            }
            else
            {
                int comparison = CompareVersion(entry.Number, entry.Check, remote.Number, remote.Check);
                send = comparison > 0 || (comparison < 0 && invitationIds.Contains(entry.Key.By));
            }
            if (!send) continue;
            if (entry.Certificate is not null) certificates.Add(entry.Certificate);
            else if (entry.Record is not null) records.Add(entry.Record);
        }

        return new MeshListAnswer
        {
            Certificates = OrderSignerFirst(certificates),
            Records = records,
        };
    }

    /// <summary>
    /// Orders certificates so a certificate whose signer has a certificate in the set
    /// comes after that signer's certificate, using list-key order whenever there is a
    /// choice. Independent certificates (owner-signed, or signed by a node without a
    /// certificate in the set) come first; an unavoidable signing cycle is appended in
    /// list-key order. Duplicate list keys are collapsed to the first in sort order.
    /// </summary>
    public static IReadOnlyList<MeshCertificate> OrderSignerFirst(IEnumerable<MeshCertificate> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        var byKey = new SortedDictionary<MeshListKey, MeshCertificate>();
        foreach (var certificate in certificates)
        {
            ArgumentNullException.ThrowIfNull(certificate);
            MeshListKey key = MeshListKey.ForCertificate(certificate.Node, certificate.By);
            if (!byKey.ContainsKey(key)) byKey.Add(key, certificate);
        }
        var items = byKey.Values.ToList();
        int n = items.Count;
        if (n <= 1) return items;

        var indexOfKey = new Dictionary<MeshListKey, int>(n);
        var byNode = new Dictionary<NodeId, List<int>>();
        for (int i = 0; i < n; i++)
        {
            indexOfKey[MeshListKey.ForCertificate(items[i].Node, items[i].By)] = i;
            if (!byNode.TryGetValue(items[i].Node, out var list)) byNode[items[i].Node] = list = [];
            list.Add(i);
        }

        var dependents = new List<int>[n];
        for (int i = 0; i < n; i++) dependents[i] = [];
        var indegree = new int[n];
        for (int i = 0; i < n; i++)
        {
            NodeId signer = items[i].By;
            if (signer.IsZero) continue;
            if (!byNode.TryGetValue(signer, out var signerCertificates)) continue;
            foreach (int prereq in signerCertificates)
            {
                if (prereq == i) continue;
                dependents[prereq].Add(i);
                indegree[i]++;
            }
        }

        var ready = new PriorityQueue<int, int>();
        for (int i = 0; i < n; i++) if (indegree[i] == 0) ready.Enqueue(i, i);
        var ordered = new List<MeshCertificate>(n);
        var emitted = new bool[n];
        while (ready.TryDequeue(out int current, out _))
        {
            emitted[current] = true;
            ordered.Add(items[current]);
            foreach (int next in dependents[current])
            {
                if (--indegree[next] == 0) ready.Enqueue(next, next);
            }
        }
        for (int i = 0; i < n; i++) if (!emitted[i]) ordered.Add(items[i]);
        return ordered;
    }

    /// <summary>Compares two (number, check) pairs the way "higher holds" orders them.</summary>
    public static int CompareVersion(uint numberA, uint checkA, uint numberB, uint checkB)
    {
        int byNumber = numberA.CompareTo(numberB);
        return byNumber != 0 ? byNumber : checkA.CompareTo(checkB);
    }

    private bool Add(MapEntry candidate)
    {
        if (_entries.TryGetValue(candidate.Key, out var existing))
        {
            int comparison = CompareVersion(candidate.Number, candidate.Check, existing.Number, existing.Check);
            if (comparison == 0) comparison = CompareTieBreak(candidate.Message, existing.Message);
            if (comparison <= 0) return false;
        }
        _entries[candidate.Key] = candidate;
        return true;
    }

    /// <summary>
    /// The public protocol stops at number then check. v1 additionally compares the
    /// SHA-256 digest of the whole message and then the message bytes, big-endian style,
    /// so equal (number, check) with different bytes is still deterministic.
    /// </summary>
    private static int CompareTieBreak(byte[] candidate, byte[] existing)
    {
        byte[] candidateHash = SHA256.HashData(candidate);
        byte[] existingHash = SHA256.HashData(existing);
        int byHash = candidateHash.AsSpan().SequenceCompareTo(existingHash);
        if (byHash != 0) return byHash;
        return candidate.AsSpan().SequenceCompareTo(existing);
    }
}
