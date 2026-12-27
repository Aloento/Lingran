using TsubasaSharp.TS1;

namespace TsubasaSharp.TS1.Wire;

/// <summary>Stateless body rules shared by the decoder and the outgoing encoder.</summary>
internal static class RecordRules
{
    public const int MaxDataReliableData = ushort.MaxValue - DataReliableRecord.BaseBodySize;
    public const int MaxDataMessageData = ushort.MaxValue - DataMessageRecord.BaseBodySize;

    public static Ts1ErrorCode ValidateFlowReport(FlowReportRecord r)
    {
        if (r.Ranges.Length > Ts1Limits.MaxReportRanges)
        {
            return Ts1ErrorCode.ReportError;
        }

        if (r.CreditUnit > r.AckUnit)
        {
            return Ts1ErrorCode.ReportError;
        }

        ulong previousEnd = 0;
        for (int i = 0; i < r.Ranges.Length; i++)
        {
            UnitRange range = r.Ranges[i];
            if (range.StartUnit >= range.EndUnit)
            {
                return Ts1ErrorCode.ReportError;
            }

            if (range.StartUnit <= r.AckUnit)
            {
                return Ts1ErrorCode.ReportError;
            }

            if (i > 0 && range.StartUnit < previousEnd)
            {
                return Ts1ErrorCode.ReportError;
            }

            previousEnd = range.EndUnit;
        }

        return Ts1ErrorCode.NoError;
    }

    public static Ts1ErrorCode ValidateRepair(RepairReliableRecord r)
    {
        // K is a byte; 1..255 is encoded in the type. Non-tail vs tail K is flow-state validation.
        if (r.K < 1)
        {
            return Ts1ErrorCode.FrameError;
        }

        if (r.Codec != Ts1Limits.RepairCodecGf256Explicit)
        {
            return Ts1ErrorCode.FrameError;
        }

        // L must be 1..C and C <= 4096, so values above 4096 are statically invalid.
        if (r.PadLen < 1 || r.PadLen > Ts1Limits.MaxSymbolSize)
        {
            return Ts1ErrorCode.FrameError;
        }

        if (r.Lens.Length != r.K || r.Coefficients.Length != r.K || r.Payload.Length != r.PadLen)
        {
            return Ts1ErrorCode.FrameError;
        }

        bool anyNonZero = false;
        for (int i = 0; i < r.K; i++)
        {
            if (r.Lens[i] < 1 || r.Lens[i] > r.PadLen)
            {
                return Ts1ErrorCode.FrameError;
            }

            if (r.Coefficients[i] != 0)
            {
                anyNonZero = true;
            }
        }

        return anyNonZero ? Ts1ErrorCode.NoError : Ts1ErrorCode.FrameError;
    }

    public static Ts1ErrorCode ValidateDataMessage(DataMessageRecord r)
    {
        int dataLength = r.Data.Length;
        if (r.TotalLen == 0)
        {
            return r.Offset == 0 && dataLength == 0 ? Ts1ErrorCode.NoError : Ts1ErrorCode.FrameError;
        }

        if (dataLength == 0)
        {
            return Ts1ErrorCode.FrameError;
        }

        if ((ulong)r.Offset + (ulong)dataLength > r.TotalLen)
        {
            return Ts1ErrorCode.FrameError;
        }

        return Ts1ErrorCode.NoError;
    }

    public static Ts1ErrorCode ValidateDataReliable(DataReliableRecord r)
    {
        return r.Data.Length is < 1 or > MaxDataReliableData ? Ts1ErrorCode.FrameError : Ts1ErrorCode.NoError;
    }
}
