namespace TsubasaSharp.TS1.Wire;

/// <summary>Stateless validation of FLOW_OPEN / FLOW_ACCEPT receive parameters (spec §5.1.1).</summary>
public static class FlowParameters
{
    public static FlowParameterValidation Validate(FlowKind kind, in FlowReceiveParameters p, int mps)
    {
        if (mps < Ts1Limits.MinMps)
        {
            throw new ArgumentOutOfRangeException(nameof(mps));
        }

        return kind switch
        {
            FlowKind.ReliableIpPackets or FlowKind.ReliableBytes => ValidateReliable(p, mps),
            FlowKind.UnreliableMessages => ValidateUnreliable(p),
            _ => FlowParameterValidation.UnsupportedFlowType,
        };
    }

    private static FlowParameterValidation ValidateReliable(in FlowReceiveParameters p, int mps)
    {
        if (p.SymbolSize < Ts1Limits.MinSymbolSize || p.SymbolSize > Ts1Limits.MaxSymbolSize)
        {
            return FlowParameterValidation.Invalid;
        }

        if (p.BlockSymbols < Ts1Limits.MinBlockSymbols || p.BlockSymbols > Ts1Limits.MaxBlockSymbols)
        {
            return FlowParameterValidation.Invalid;
        }

        if (p.WindowBytes < p.SymbolSize || p.WindowBytes > Ts1Limits.MaxWindowBytes)
        {
            return FlowParameterValidation.Invalid;
        }

        if (p.WindowUnits < 1 || p.WindowUnits > Ts1Limits.MaxWindowUnits)
        {
            return FlowParameterValidation.Invalid;
        }

        // Packet header (8) + Record header (4) + REPAIR body fixed part (16) + 3K + C <= MPS.
        if ((int)p.SymbolSize + 3 * p.BlockSymbols + 28 > mps)
        {
            return FlowParameterValidation.Invalid;
        }

        if (p.MaxMessageSize != 0 || p.MessageTtlMs != 0)
        {
            return FlowParameterValidation.Invalid;
        }

        return FlowParameterValidation.Ok;
    }

    private static FlowParameterValidation ValidateUnreliable(in FlowReceiveParameters p)
    {
        if (p.WindowBytes != 0 || p.WindowUnits != 0 || p.SymbolSize != 0 || p.BlockSymbols != 0)
        {
            return FlowParameterValidation.Invalid;
        }

        if (p.MaxMessageSize < Ts1Limits.MinMaxMessageSize || p.MaxMessageSize > Ts1Limits.MaxMessageSize)
        {
            return FlowParameterValidation.Invalid;
        }

        if (p.MessageTtlMs < Ts1Limits.MinMessageTtlMs || p.MessageTtlMs > Ts1Limits.MaxMessageTtlMs)
        {
            return FlowParameterValidation.Invalid;
        }

        return FlowParameterValidation.Ok;
    }

    /// <summary>Validates a received FLOW_OPEN. Unknown flow types are NOT_SUPPORTED, not PARAMETER_ERROR.</summary>
    public static FlowParameterValidation ValidateOpen(FlowOpenRecord record, int mps)
    {
        if (record.Kind is not { } kind)
        {
            return FlowParameterValidation.UnsupportedFlowType;
        }

        if (record.Priority > Ts1Limits.MaxPriority)
        {
            return FlowParameterValidation.Invalid;
        }

        return Validate(kind, record.Rx, mps);
    }

    /// <summary>Validates a received FLOW_ACCEPT against the flow kind and requested priority.</summary>
    public static FlowParameterValidation ValidateAccept(
        FlowAcceptRecord record,
        FlowKind kind,
        byte requestedPriority,
        int mps)
    {
        if (record.PriorityGranted > Ts1Limits.MaxPriority || record.PriorityGranted < requestedPriority)
        {
            return FlowParameterValidation.Invalid;
        }

        return Validate(kind, record.Rx, mps);
    }

    /// <summary>Validates the window fields of a received FLOW_REPORT (bounds only; edge monotonicity is stateful).</summary>
    public static bool AreReportWindowFieldsInRange(uint windowBytes, uint windowUnits)
        => windowBytes <= Ts1Limits.MaxWindowBytes && windowUnits >= 1 && windowUnits <= Ts1Limits.MaxWindowUnits;

    /// <summary>True when parameters are valid for at least one reliable or unreliable flow kind.</summary>
    public static bool MatchesAnyKnownKind(in FlowReceiveParameters p, int mps)
    {
        return Validate(FlowKind.ReliableIpPackets, p, mps) == FlowParameterValidation.Ok
            || Validate(FlowKind.UnreliableMessages, p, mps) == FlowParameterValidation.Ok;
    }
}
