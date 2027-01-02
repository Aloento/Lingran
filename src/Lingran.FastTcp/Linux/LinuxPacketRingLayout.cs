using System.Buffers.Binary;
using System.Text;

namespace Lingran.FastTcp.Linux;

/// <summary>
/// Host-independent TPACKET_V3 layout constants, validation and span parsers for the experimental Linux AF_PACKET
/// ring. The native ring uses these offsets for its mmap blocks; unit tests cover the parsers on every host.
/// LP64 (Linux x64/arm64) layout; this prototype does not support 32-bit Linux.
/// </summary>
public static class LinuxPacketRingLayout
{
    public const int DefaultBlockSize = 1 << 20;
    public const int DefaultBlockCount = 8;
    public const int DefaultFrameSize = 2048;
    public const int DefaultRetireBlockTimeoutMs = 100;
    public const int MaxBlockCount = 1024;
    public const int MaxRingBytes = 256 * 1024 * 1024;
    public const int MinFrameSize = 2048;
    public const int MaxBatchSize = 256;

    // linux/if_packet.h tpacket_req3 = 7 x __u32 on LP64 (28 bytes).
    public const int TpacketReq3Bytes = 28;
    // struct tpacket_block_desc: version(4)+offset_to_priv(4)+tpacket_hdr_v1(32) = 40 bytes.
    public const int TpacketBlockDescBytes = 40;
    public const int TpacketBlockStatusOffset = 8;
    public const int TpacketBlockNumPacketsOffset = 12;
    public const int TpacketBlockFirstPacketOffset = 16;
    public const int TpacketBlockLengthOffset = 20;
    public const int TpacketBlockSequenceNumberOffset = 24;
    public const int TpacketBlockFirstPacketTimestampSecOffset = 32;
    public const int TpacketBlockFirstPacketTimestampNsecOffset = 36;
    // struct tpacket3_hdr: 6 x __u32 + 2 x __u16 = 28 bytes.
    public const int Tpacket3HeaderBytes = 28;
    public const int Tpacket3NextOffsetOffset = 0;
    public const int Tpacket3TimestampSecOffset = 4;
    public const int Tpacket3TimestampNsecOffset = 8;
    public const int Tpacket3SnapLengthOffset = 12;
    public const int Tpacket3OriginalLengthOffset = 16;
    public const int Tpacket3StatusOffset = 20;
    public const int Tpacket3MacOffsetOffset = 24;
    public const int Tpacket3NetOffsetOffset = 26;

    public const uint TpStatusKernel = 0;
    public const uint TpStatusUser = 1;

    public static void ValidateInterfaceName(string interfaceName)
    {
        ArgumentNullException.ThrowIfNull(interfaceName);
        if (interfaceName is "." or "..")
        {
            throw new ArgumentException("The interface name must not be '.' or '..'.", nameof(interfaceName));
        }

        int byteLength = Encoding.UTF8.GetByteCount(interfaceName);
        if (byteLength is < 1 or > LinuxTunPreflight.MaxInterfaceNameBytes)
        {
            throw new ArgumentException($"A Linux interface name must be 1..{LinuxTunPreflight.MaxInterfaceNameBytes} UTF-8 bytes.", nameof(interfaceName));
        }

        foreach (char character in interfaceName)
        {
            if (!(char.IsAsciiLetterOrDigit(character) || character is '_' or '-' or '.'))
            {
                throw new ArgumentException("The interface name may contain only ASCII letters, digits, '_', '-' and '.' so printed runbook commands stay unambiguous.", nameof(interfaceName));
            }
        }
    }

    public static void ValidateConfiguration(string interfaceName, int blockSize, int blockCount, int frameSize, int retireBlockTimeoutMs)
    {
        ValidateInterfaceName(interfaceName);
        if (blockSize < 4096 || blockSize % 4096 != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(blockSize), blockSize, "TPACKET_V3 tp_block_size must be a positive multiple of the Linux page size (this prototype requires a multiple of 4096).");
        }

        if (blockCount is < 1 or > MaxBlockCount)
        {
            throw new ArgumentOutOfRangeException(nameof(blockCount), blockCount, $"tp_block_nr must be between 1 and {MaxBlockCount}.");
        }

        ulong totalBytes = (ulong)blockSize * (ulong)blockCount;
        if (totalBytes > MaxRingBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(blockCount), blockCount, $"The mmap ring would be {totalBytes} bytes; the prototype caps it at {MaxRingBytes} bytes.");
        }

        if (frameSize < MinFrameSize || frameSize % 16 != 0 || frameSize > blockSize)
        {
            throw new ArgumentOutOfRangeException(nameof(frameSize), frameSize, $"tp_frame_size must be a multiple of 16, at least {MinFrameSize} and no larger than tp_block_size for this prepared ring.");
        }

        if (retireBlockTimeoutMs is < 1 or > 60_000)
        {
            throw new ArgumentOutOfRangeException(nameof(retireBlockTimeoutMs), retireBlockTimeoutMs, "tp_retire_blk_tov must be between 1 and 60000 ms.");
        }
    }

    public static void ValidateBatchSize(int batchSize)
    {
        if (batchSize is < 1 or > MaxBatchSize)
        {
            throw new ArgumentOutOfRangeException(nameof(batchSize), batchSize, $"Batch size must be between 1 and {MaxBatchSize}.");
        }
    }

    public static ulong ComputeRingBytes(int blockSize, int blockCount)
    {
        if (blockSize <= 0 || blockCount <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(blockCount), "blockSize and blockCount must be positive.");
        }

        return checked((ulong)blockSize * (ulong)blockCount);
    }

    public static bool IsBlockUserOwned(uint blockStatus) => (blockStatus & TpStatusUser) != 0;

    public static bool TryReadBlockSummary(ReadOnlySpan<byte> block, out LinuxPacketBlockSummary summary)
    {
        summary = default;
        if (block.Length < TpacketBlockDescBytes)
        {
            return false;
        }

        summary = new LinuxPacketBlockSummary(
            BlockStatus: BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(TpacketBlockStatusOffset, 4)),
            NumPackets: BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(TpacketBlockNumPacketsOffset, 4)),
            OffsetToFirstPacket: BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(TpacketBlockFirstPacketOffset, 4)),
            BlockLength: BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(TpacketBlockLengthOffset, 4)),
            SequenceNumber: BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(TpacketBlockSequenceNumberOffset, 8)),
            FirstPacketTimestampSec: BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(TpacketBlockFirstPacketTimestampSecOffset, 4)),
            FirstPacketTimestampNsec: BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(TpacketBlockFirstPacketTimestampNsecOffset, 4)));
        return true;
    }

    public static bool TryReadPacketHeader(ReadOnlySpan<byte> header, out LinuxPacketHeaderInfo info)
    {
        info = default;
        if (header.Length < Tpacket3HeaderBytes)
        {
            return false;
        }

        info = new LinuxPacketHeaderInfo(
            NextOffset: BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(Tpacket3NextOffsetOffset, 4)),
            TimestampSec: BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(Tpacket3TimestampSecOffset, 4)),
            TimestampNsec: BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(Tpacket3TimestampNsecOffset, 4)),
            SnapLength: BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(Tpacket3SnapLengthOffset, 4)),
            OriginalLength: BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(Tpacket3OriginalLengthOffset, 4)),
            Status: BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(Tpacket3StatusOffset, 4)),
            MacOffset: BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(Tpacket3MacOffsetOffset, 2)),
            NetworkOffset: BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(Tpacket3NetOffsetOffset, 2)));
        return true;
    }
}

/// <summary>Managed view of struct tpacket_hdr_v1 fields inside a tpacket_block_desc.</summary>
public readonly record struct LinuxPacketBlockSummary(
    uint BlockStatus,
    uint NumPackets,
    uint OffsetToFirstPacket,
    uint BlockLength,
    ulong SequenceNumber,
    uint FirstPacketTimestampSec,
    uint FirstPacketTimestampNsec);

/// <summary>Managed view of struct tpacket3_hdr.</summary>
public readonly record struct LinuxPacketHeaderInfo(
    uint NextOffset,
    uint TimestampSec,
    uint TimestampNsec,
    uint SnapLength,
    uint OriginalLength,
    uint Status,
    ushort MacOffset,
    ushort NetworkOffset);
