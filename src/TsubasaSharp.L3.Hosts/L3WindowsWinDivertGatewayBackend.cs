namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Phase-2 production Windows gateway backend using the WinDivert data plane behind IL3GatewayBackend. Outbound
/// pool-sourced forwarded packets are captured at NETWORK_FORWARD; returns to the external egress address are captured
/// at NETWORK inbound before local delivery and forward-injected toward the TUN; unmatched inbound traffic is
/// re-injected unchanged for host services. No WinNAT instance is created. Static WFP deny filters are installed at
/// a lower WFP sublayer weight than WinDivert's fixed UINT16_MAX sublayer so they act as a fail-closed backstop when
/// the WinDivert engine or process is gone. WinDivert binaries are supplied by the operator directory and verified
/// against pinned hashes and the driver Authenticode signature at startup; nothing is vendored.
/// </summary>
public sealed class L3WindowsWinDivertGatewayBackend : L3WindowsGatewayBackend
{
    public L3WindowsWinDivertGatewayBackend(L3WindowsGatewayOptions options)
        : base(Prepare(options), useWinDivert: true) { }

    private static L3WindowsGatewayOptions Prepare(L3WindowsGatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.WinDivertDllDirectory))
            throw new ArgumentException("WinDivertDllDirectory is required for the WinDivert gateway backend.", nameof(options));
        // WinDivert's WFP sublayer weight is fixed at UINT16_MAX; our static deny plan must sit below it.
        return options with { WfpSublayerWeight = options.WinDivertWfpSublayerWeight };
    }
}
