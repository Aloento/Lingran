using System.Net;

namespace TsubasaSharp.L3;

public enum L3ReassemblyStatus
{
    Completed,
    Accepted,
    Duplicate,
    Tombstoned,
    Conflict,
    Malformed,
    TooLarge,
    SlotLimit,
    MemoryLimit,
    InvalidInnerPacket,
}

public sealed class L3ReassemblyOptions
{
    public int Mtu { get; init; } = L3Protocol.DefaultMtu;

    public int MaxSlots { get; init; } = 8;

    public int MemoryBudgetBytes { get; init; } = 32 * 1024;

    public TimeSpan Timeout { get; init; } = L3Protocol.DefaultReassemblyTimeout;

    public int MaxTombstones { get; init; } = 8;

    public bool ValidateInnerPacket { get; init; } = true;

    public byte EnabledFamilies { get; init; } = L3AddressFamilies.All;
}

public sealed class L3ReassemblyCounters
{
    public long Delivered { get; internal set; }
    public long BufferedFragments { get; internal set; }
    public long DuplicateFragments { get; internal set; }
    public long DroppedMalformed { get; internal set; }
    public long DroppedTooLarge { get; internal set; }
    public long DroppedSlotLimit { get; internal set; }
    public long DroppedMemoryLimit { get; internal set; }
    public long DroppedConflict { get; internal set; }
    public long DroppedTombstoned { get; internal set; }
    public long DroppedInvalidInnerPacket { get; internal set; }
    public long TimedOutSlots { get; internal set; }
}

/// <summary>
/// Bounded, deterministic, single-threaded reassembler for QUIC-L3/1 tunnel fragments. It never allocates from
/// an untrusted total_length before Mtu, slot, and memory admission checks. It is not thread-safe: one instance
/// belongs to one direction of one session. Time is supplied by the caller (monotonic, non-negative).
/// </summary>
public sealed class L3Reassembler
{
    /// <summary>Conservative per-slot metadata and spare-buffer charge included in the memory budget.</summary>
    public const int SlotMetadataChargeBytes = 512;

    public const int TombstoneChargeBytes = 64;

    private readonly L3ReassemblyOptions _options;
    private readonly List<Slot> _slots = [];
    private readonly List<Tombstone> _tombstones = [];

    public L3Reassembler(L3ReassemblyOptions? options = null)
    {
        _options = options ?? new L3ReassemblyOptions();
        if (_options.Mtu < L3Protocol.MinMtu || _options.Mtu > L3Protocol.MaxMtu)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Mtu must be in 1280..1500.");
        }

        if (_options.MaxSlots < 1 || _options.MaxSlots > 8)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxSlots must be in 1..8.");
        }

        if (_options.MemoryBudgetBytes < SlotMetadataChargeBytes + TombstoneChargeBytes || _options.MemoryBudgetBytes > 32768)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MemoryBudgetBytes must be in 576..32768.");
        }

        if (_options.Timeout < TimeSpan.FromMilliseconds(100) || _options.Timeout > TimeSpan.FromMilliseconds(2000))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Timeout must be in 100..2000 ms.");
        }

        if (_options.MaxTombstones < 0 || _options.MaxTombstones > 8)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxTombstones must be in 0..8.");
        }

        if (!L3AddressFamilies.IsValidMask(_options.EnabledFamilies))
        {
            throw new ArgumentException("EnabledFamilies must be a non-empty subset of IPv4|IPv6.", nameof(options));
        }
    }

    public L3ReassemblyCounters Counters { get; } = new();

    public int ActiveSlots => _slots.Count;

    public int TombstoneCount => _tombstones.Count;

    public int ChargedBytes
    {
        get
        {
            int charged = _tombstones.Count * TombstoneChargeBytes;
            foreach (Slot slot in _slots)
            {
                charged += SlotCharge(slot.TotalLength);
            }

            return charged;
        }
    }

    /// <summary>Adds one received DATA datagram. The returned packet, if any, is a new owned byte array.</summary>
    public L3ReassemblyStatus Add(ReadOnlySpan<byte> datagram, TimeSpan now, out byte[]? packet)
    {
        if (now < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(now));
        }

        packet = null;
        ExpireSlots(now);
        PruneTombstones(now);

        bool parsed = L3DatagramCodec.TryParse(datagram, out L3DatagramHeader header, out ReadOnlySpan<byte> fragment, out L3ProtocolError parseError);
        bool hasHeader = datagram.Length >= L3DatagramCodec.HeaderLength;
        ulong packetId = hasHeader ? header.PacketId : 0;
        Slot? slot = hasHeader && packetId != 0 ? FindSlot(packetId) : null;

        if (!parsed)
        {
            if (hasHeader && packetId != 0 && IsTombstoned(packetId, now))
            {
                Counters.DroppedTombstoned++;
                return L3ReassemblyStatus.Tombstoned;
            }

            if (slot is not null)
            {
                return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
            }

            if (parseError == L3ProtocolError.PacketTooLarge)
            {
                Counters.DroppedTooLarge++;
                return L3ReassemblyStatus.TooLarge;
            }

            Counters.DroppedMalformed++;
            return L3ReassemblyStatus.Malformed;
        }

        if (IsTombstoned(packetId, now))
        {
            Counters.DroppedTombstoned++;
            return L3ReassemblyStatus.Tombstoned;
        }

        if (header.TotalLength > _options.Mtu)
        {
            if (slot is not null)
            {
                return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
            }

            Counters.DroppedTooLarge++;
            return L3ReassemblyStatus.TooLarge;
        }

        if (slot is not null && slot.TotalLength != header.TotalLength)
        {
            return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
        }

        int offset = header.FragmentOffset;
        int length = fragment.Length;
        bool more = header.MoreFragments;

        // A non-fragmented packet is delivered directly and never consumes a reassembly slot.
        if (!more && offset == 0)
        {
            if (slot is not null)
            {
                return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
            }

            if (!TryValidateInner(fragment))
            {
                Counters.DroppedInvalidInnerPacket++;
                return L3ReassemblyStatus.InvalidInnerPacket;
            }

            packet = fragment.ToArray();
            Counters.Delivered++;
            return L3ReassemblyStatus.Completed;
        }

        if (slot is null)
        {
            if (_slots.Count >= _options.MaxSlots)
            {
                Counters.DroppedSlotLimit++;
                return L3ReassemblyStatus.SlotLimit;
            }

            int charge = SlotCharge(header.TotalLength);
            if (!TryMakeRoomForSlot(charge))
            {
                Counters.DroppedMemoryLimit++;
                return L3ReassemblyStatus.MemoryLimit;
            }

            slot = new Slot(packetId, header.TotalLength, now);
            _slots.Add(slot);
        }

        if (more)
        {
            if (slot.ChunkLength == 0)
            {
                slot.ChunkLength = length;
                if (!ValidateTemplate(slot))
                {
                    return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
                }
            }
            else if (slot.ChunkLength != length)
            {
                return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
            }

            if (!ValidateFragmentAgainstTemplate(slot, offset, length, more))
            {
                return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
            }
        }
        else
        {
            if (slot.HasLast && (slot.LastOffset != offset || slot.LastLength != length))
            {
                return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
            }

            if (slot.ChunkLength != 0 && !ValidateFragmentAgainstTemplate(slot, offset, length, more))
            {
                return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
            }
        }

        int end = offset + length;
        for (int i = 0; i < slot.RangeCount; i++)
        {
            int existingOffset = slot.Offsets[i];
            int existingLength = slot.Lengths[i];
            int overlapStart = Math.Max(offset, existingOffset);
            int overlapEnd = Math.Min(end, existingOffset + existingLength);
            if (overlapStart < overlapEnd)
            {
                if (existingOffset == offset && existingLength == length)
                {
                    if (slot.Buffer.AsSpan(existingOffset, existingLength).SequenceEqual(fragment))
                    {
                        Counters.DuplicateFragments++;
                        return L3ReassemblyStatus.Duplicate;
                    }

                    // Same bounds but different bytes is a poisoned/ambiguous packet, never an idempotent duplicate.
                    return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
                }

                return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
            }
        }

        if (slot.RangeCount >= L3Protocol.MaxFragments)
        {
            return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
        }

        slot.Offsets[slot.RangeCount] = offset;
        slot.Lengths[slot.RangeCount] = length;
        slot.RangeCount++;
        fragment.CopyTo(slot.Buffer.AsSpan(offset, length));
        slot.CoveredLength += length;

        if (!more)
        {
            slot.HasLast = true;
            slot.LastOffset = offset;
            slot.LastLength = length;
        }

        if (slot.HasLast && slot.CoveredLength == slot.TotalLength)
        {
            if (!IsCoverageContiguous(slot))
            {
                return KillSlot(slot, now, L3ReassemblyStatus.Conflict);
            }

            byte[] completed = slot.Buffer;
            _slots.Remove(slot);
            if (!TryValidateInner(completed))
            {
                Counters.DroppedInvalidInnerPacket++;
                return L3ReassemblyStatus.InvalidInnerPacket;
            }

            packet = completed;
            Counters.Delivered++;
            return L3ReassemblyStatus.Completed;
        }

        Counters.BufferedFragments++;
        return L3ReassemblyStatus.Accepted;
    }

    /// <summary>Drops incomplete packets older than the configuration timeout and prunes expired tombstones.</summary>
    public int Expire(TimeSpan now)
    {
        if (now < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(now));
        }

        int expired = ExpireSlots(now);
        PruneTombstones(now);
        return expired;
    }

    private static int SlotCharge(int totalLength) => totalLength + SlotMetadataChargeBytes;

    private int ExpireSlots(TimeSpan now)
    {
        int expired = 0;
        for (int i = _slots.Count - 1; i >= 0; i--)
        {
            if (now >= _slots[i].FirstArrival + _options.Timeout)
            {
                _slots.RemoveAt(i);
                Counters.TimedOutSlots++;
                expired++;
            }
        }

        return expired;
    }

    private void PruneTombstones(TimeSpan now)
    {
        for (int i = _tombstones.Count - 1; i >= 0; i--)
        {
            if (now >= _tombstones[i].ExpiresAt)
            {
                _tombstones.RemoveAt(i);
            }
        }
    }

    private bool TryMakeRoomForSlot(int charge)
    {
        while (_tombstones.Count > 0 && ChargedBytes + charge > _options.MemoryBudgetBytes)
        {
            _tombstones.RemoveAt(0);
        }

        return ChargedBytes + charge <= _options.MemoryBudgetBytes;
    }

    private Slot? FindSlot(ulong packetId)
    {
        foreach (Slot slot in _slots)
        {
            if (slot.PacketId == packetId)
            {
                return slot;
            }
        }

        return null;
    }

    private bool IsTombstoned(ulong packetId, TimeSpan now)
    {
        PruneTombstones(now);
        foreach (Tombstone tombstone in _tombstones)
        {
            if (tombstone.PacketId == packetId)
            {
                return true;
            }
        }

        return false;
    }

    private L3ReassemblyStatus KillSlot(Slot slot, TimeSpan now, L3ReassemblyStatus status)
    {
        _slots.Remove(slot);
        AddTombstone(slot.PacketId, now);
        Counters.DroppedConflict++;
        return status;
    }

    private void AddTombstone(ulong packetId, TimeSpan now)
    {
        PruneTombstones(now);
        if (_options.MaxTombstones == 0)
        {
            return;
        }

        foreach (Tombstone existing in _tombstones)
        {
            if (existing.PacketId == packetId)
            {
                return;
            }
        }

        while (_tombstones.Count >= _options.MaxTombstones)
        {
            _tombstones.RemoveAt(0);
        }

        while (_tombstones.Count > 0 && ChargedBytes + TombstoneChargeBytes > _options.MemoryBudgetBytes)
        {
            _tombstones.RemoveAt(0);
        }

        if (ChargedBytes + TombstoneChargeBytes <= _options.MemoryBudgetBytes)
        {
            _tombstones.Add(new Tombstone(packetId, now + _options.Timeout));
        }
    }

    private static bool ValidateTemplate(Slot slot)
    {
        int chunk = slot.ChunkLength;
        if (chunk < L3Protocol.MinChunkLength || chunk > L3Protocol.MaxChunkLength)
        {
            return false;
        }

        int fragmentCount = (slot.TotalLength + chunk - 1) / chunk;
        if (fragmentCount > L3Protocol.MaxFragments)
        {
            return false;
        }

        if (slot.HasLast)
        {
            if (slot.LastOffset % chunk != 0 || slot.LastOffset / chunk != fragmentCount - 1)
            {
                return false;
            }

            if (slot.LastLength != slot.TotalLength - slot.LastOffset || slot.LastLength > chunk)
            {
                return false;
            }
        }

        return true;
    }

    private static bool ValidateFragmentAgainstTemplate(Slot slot, int offset, int length, bool more)
    {
        int chunk = slot.ChunkLength;
        if (chunk <= 0)
        {
            return false;
        }

        int fragmentCount = (slot.TotalLength + chunk - 1) / chunk;
        if (fragmentCount > L3Protocol.MaxFragments || offset % chunk != 0)
        {
            return false;
        }

        int index = offset / chunk;
        if (more)
        {
            return length == chunk && index < fragmentCount - 1;
        }

        return index == fragmentCount - 1 && length == slot.TotalLength - offset && length <= chunk;
    }

    private static bool IsCoverageContiguous(Slot slot)
    {
        int cursor = 0;
        for (int step = 0; step < slot.RangeCount; step++)
        {
            bool advanced = false;
            for (int i = 0; i < slot.RangeCount; i++)
            {
                if (slot.Offsets[i] == cursor)
                {
                    cursor += slot.Lengths[i];
                    advanced = true;
                    break;
                }
            }

            if (!advanced)
            {
                return false;
            }
        }

        return cursor == slot.TotalLength;
    }

    private bool TryValidateInner(ReadOnlySpan<byte> inner)
    {
        if (!_options.ValidateInnerPacket)
        {
            return true;
        }

        L3IpValidationContext context = new(_options.Mtu, _options.EnabledFamilies);
        return L3IpPacket.TryValidate(inner, context, out _, out _);
    }

    private readonly record struct Tombstone(ulong PacketId, TimeSpan ExpiresAt);

    private sealed class Slot
    {
        public Slot(ulong packetId, int totalLength, TimeSpan firstArrival)
        {
            PacketId = packetId;
            TotalLength = totalLength;
            FirstArrival = firstArrival;
            Buffer = new byte[totalLength];
        }

        public ulong PacketId { get; }
        public int TotalLength { get; }
        public TimeSpan FirstArrival { get; }
        public byte[] Buffer { get; }
        public int[] Offsets { get; } = new int[L3Protocol.MaxFragments];
        public int[] Lengths { get; } = new int[L3Protocol.MaxFragments];
        public int RangeCount { get; set; }
        public int CoveredLength { get; set; }
        public int ChunkLength { get; set; }
        public bool HasLast { get; set; }
        public int LastOffset { get; set; }
        public int LastLength { get; set; }
    }
}
