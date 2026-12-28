using System.Net;

namespace TsubasaSharp.V1.Tun.Platform;

/// <summary>Routing table and policy-rule priorities owned by one LinuxTunPlatformBackend transaction.</summary>
public sealed record LinuxPlatformOptions
{
    public int CaptureTable { get; init; } = 51820;
    public int BypassRuleBasePriority { get; init; } = 16000;
    public int DispatchRulePriority { get; init; } = 17000;

    internal void Validate()
    {
        if (CaptureTable is < 1 or 253 or 254 or 255)
        {
            throw new ArgumentOutOfRangeException(nameof(CaptureTable), CaptureTable, "CaptureTable must identify a dedicated numeric routing table and must not be 0, 253, 254 or 255.");
        }
        if (BypassRuleBasePriority is < 1 or >= 32766)
        {
            throw new ArgumentOutOfRangeException(nameof(BypassRuleBasePriority), BypassRuleBasePriority, "Policy-rule priorities must be between 1 and 32765 so they precede the kernel main rule at 32766.");
        }
        if (DispatchRulePriority is < 1 or >= 32766)
        {
            throw new ArgumentOutOfRangeException(nameof(DispatchRulePriority), DispatchRulePriority, "Policy-rule priorities must be between 1 and 32765 so they precede the kernel main rule at 32766.");
        }
        if (BypassRuleBasePriority >= DispatchRulePriority)
        {
            throw new ArgumentOutOfRangeException(nameof(DispatchRulePriority), "The dispatch rule must have a lower precedence (numerically greater priority) than every bypass rule.");
        }
    }
}
