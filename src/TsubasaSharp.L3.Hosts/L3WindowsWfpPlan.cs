using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.L3.Hosts;

internal enum L3WindowsWfpLayer
{
    IpForwardV4,
    IpForwardV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
    InboundTransportV4,
    InboundTransportV6,
    InboundIcmpErrorV4,
    InboundIcmpErrorV6,
}

internal enum L3WindowsWfpFilterAction
{
    Block,
    Permit,
}

internal enum L3WindowsWfpValueType
{
    UInt8,
    UInt16,
    UInt32,
    UInt64,
    V4AddrMask,
    V6AddrMask,
}

/// <summary>One WFP condition: a condition GUID, the FWP data type and its value (integer or IP prefix).</summary>
internal sealed record L3WindowsWfpCondition(Guid FieldKey, L3WindowsWfpValueType ValueType, ulong Integer, L3IpPrefix? Prefix);

/// <summary>Platform-neutral filter description; the native bridge serializes this into FWPM_FILTER0.</summary>
internal sealed record L3WindowsWfpFilterSpec(string Tag, L3WindowsWfpLayer Layer, L3WindowsWfpFilterAction Action, ulong Weight, IReadOnlyList<L3WindowsWfpCondition> Conditions);

internal sealed record L3WindowsWfpFilterPlan(
    IReadOnlyList<L3WindowsWfpFilterSpec> Filters,
    int MandatoryBlockCount,
    int TunDenyCount);

/// <summary>Stable GUIDs for the WFP layers and conditions used by the plan (taken verbatim from fwpmu.h).</summary>
internal static class L3WindowsWfpFields
{
    public static readonly Guid LayerIpForwardV4 = new("a82acc24-4ee1-4ee1-b465-fd1d25cb10a4");
    public static readonly Guid LayerIpForwardV6 = new("7b964818-19c7-493a-b71f-832c3684d28c");
    public static readonly Guid LayerAleAuthRecvAcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid LayerAleAuthRecvAcceptV6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");
    public static readonly Guid LayerInboundTransportV4 = new("5926dfc8-e3cf-4426-a283-dc393f5d0f9d");
    public static readonly Guid LayerInboundTransportV6 = new("634a869f-fc23-4b90-b0c1-bf620a36ae6f");
    public static readonly Guid LayerInboundIcmpErrorV4 = new("61499990-3cb6-4e84-b950-53b94b6964f3");
    public static readonly Guid LayerInboundIcmpErrorV6 = new("65f9bdff-3b2d-4e5d-b8c6-c720651fe898");

    public static readonly Guid ConditionIpDestinationAddress = new("2d79133b-b390-45c6-8699-acaceaafed33");
    public static readonly Guid ConditionSourceInterfaceIndex = new("2311334d-c92d-45bf-9496-edf447820e2d");
    public static readonly Guid ConditionDestinationInterfaceIndex = new("35cf6522-4139-45ee-a0d5-67b80949d879");
    public static readonly Guid ConditionIpArrivalInterface = new("618a9b6d-386b-4136-ad6e-b51587cfb1cd");
    public static readonly Guid ConditionIpLocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    public static readonly Guid ConditionIpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");

    public static Guid Layer(L3WindowsWfpLayer layer) => layer switch
    {
        L3WindowsWfpLayer.IpForwardV4 => LayerIpForwardV4,
        L3WindowsWfpLayer.IpForwardV6 => LayerIpForwardV6,
        L3WindowsWfpLayer.AleAuthRecvAcceptV4 => LayerAleAuthRecvAcceptV4,
        L3WindowsWfpLayer.AleAuthRecvAcceptV6 => LayerAleAuthRecvAcceptV6,
        L3WindowsWfpLayer.InboundTransportV4 => LayerInboundTransportV4,
        L3WindowsWfpLayer.InboundTransportV6 => LayerInboundTransportV6,
        L3WindowsWfpLayer.InboundIcmpErrorV4 => LayerInboundIcmpErrorV4,
        L3WindowsWfpLayer.InboundIcmpErrorV6 => LayerInboundIcmpErrorV6,
        _ => throw new ArgumentOutOfRangeException(nameof(layer)),
    };
}

/// <summary>
/// Fail-closed policy gate. Windows user-mode WFP filters at FWPM_LAYER_IPFORWARD_V4/V6 can only match IP addresses
/// and interface indices (protocol/port conditions are not available at that layer), and static WFP has no
/// stateful/related match for forwarded return traffic. A non-empty L3 allowlist with per-protocol/per-port rules
/// cannot be enforced without a kernel-mode WFP callout or another approved kernel mechanism. Rather than installing
/// weaker filters, the backend refuses to start when any allow rule exists. An empty policy (deny-all) is fully
/// enforceable with static WFP blocks and is what the real lifecycle gates exercise.
/// </summary>
internal static class L3WindowsPolicyGate
{
    public const string UnsupportedMessage =
        "Windows gateway fail-closed: WFP static user-mode filters at FWPM_LAYER_IPFORWARD_V4/V6 support only IP address and interface conditions; L4 protocol/port allowlist rules and stateful return cannot be enforced in the kernel without a kernel-mode WFP callout. Refusing to apply a weaker filter.";

    public static void EnsureEnforceable(L3PolicyTable policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (policy.Rules.Count == 0) return;
        L3PolicyRule first = policy.Rules[0];
        string ports = first.Ports is { } range ? range.From + "-" + range.To : "n/a";
        throw new L3GatewayException(UnsupportedMessage + $" Unenforceable rules: {policy.Rules.Count}; first rule: {first.Destination} protocols={first.Protocols} ports={ports}.");
    }
}

/// <summary>
/// Builds the owned WFP provider filter manifest for the Windows gateway. Every filter is a block: there is no
/// permit filter at all. Mandatory blocks cover traffic arriving from the TUN, traffic forwarded into the TUN from
/// any interface, host-delivered TUN traffic (ALE), local ICMP/ICMPv6 from the TUN, and inbound ICMP errors from the
/// TUN. Because allow rules are rejected by L3WindowsPolicyGate until a kernel callout exists, no
/// return permit is installed; egress-to-TUN traffic stays blocked rather than opening an unauthenticated hole.
/// </summary>
internal static class L3WindowsWfpPlan
{
    internal const ulong MandatoryBlockBaseWeight = 0x4000_0000_0000_0000;
    internal const ulong InboundBlockWeight = 0x3000_0000_0000_0000;
    internal const ulong TunDefaultDenyWeight = 0x2000_0000_0000_0000;

    internal static L3WindowsWfpFilterPlan Build(
        L3WindowsGatewayOptions options,
        uint tunInterfaceIndex,
        uint egressInterfaceIndex,
        ulong tunLuid,
        IEnumerable<IPAddress> localAddresses,
        bool policyEnforcedByEngine = false)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(localAddresses);
        // In WinDivert phase-2 mode the allowlist is enforced in the kernel-bound callout data plane; the static WFP
        // filters remain a deny-only backstop for when the engine dies, so the static-only policy gate is skipped.
        if (!policyEnforcedByEngine) L3WindowsPolicyGate.EnsureEnforceable(options.Policy);
        if (tunInterfaceIndex == 0) throw new ArgumentOutOfRangeException(nameof(tunInterfaceIndex));
        if (egressInterfaceIndex == 0) throw new ArgumentOutOfRangeException(nameof(egressInterfaceIndex));
        if (tunInterfaceIndex == egressInterfaceIndex) throw new ArgumentException("The TUN and egress interface indices must differ.");
        if (tunLuid == 0) throw new ArgumentOutOfRangeException(nameof(tunLuid));
        IPAddress[] locals = localAddresses.ToArray();
        var filters = new List<L3WindowsWfpFilterSpec>();
        int mandatoryBlocks = 0;
        int denyFilters = 0;

        AddFamily(ipv6: false, options.HasIpv4);
        AddFamily(ipv6: true, options.HasIpv6);

        return new L3WindowsWfpFilterPlan(filters.AsReadOnly(), mandatoryBlocks, denyFilters);

        void AddFamily(bool ipv6, bool enabled)
        {
            L3WindowsWfpLayer forwardLayer = ipv6 ? L3WindowsWfpLayer.IpForwardV6 : L3WindowsWfpLayer.IpForwardV4;
            L3WindowsWfpLayer aleLayer = ipv6 ? L3WindowsWfpLayer.AleAuthRecvAcceptV6 : L3WindowsWfpLayer.AleAuthRecvAcceptV4;
            L3WindowsWfpLayer transportLayer = ipv6 ? L3WindowsWfpLayer.InboundTransportV6 : L3WindowsWfpLayer.InboundTransportV4;
            L3WindowsWfpLayer icmpErrorLayer = ipv6 ? L3WindowsWfpLayer.InboundIcmpErrorV6 : L3WindowsWfpLayer.InboundIcmpErrorV4;
            string label = ipv6 ? "v6" : "v4";

            // Default deny for every packet arriving on the TUN at the forwarding layer.
            filters.Add(new L3WindowsWfpFilterSpec(
                "tsl3w:v1:ipforward-" + label + ":deny-tun",
                forwardLayer,
                L3WindowsWfpFilterAction.Block,
                TunDefaultDenyWeight,
                [new L3WindowsWfpCondition(L3WindowsWfpFields.ConditionSourceInterfaceIndex, L3WindowsWfpValueType.UInt32, tunInterfaceIndex, null)]));
            denyFilters++;

            // No packet is ever forwarded into the TUN: blocks client-to-client traffic, host-originated traffic to
            // the pool and unsolicited egress-to-pool traffic (there is no permit filter to override this block).
            filters.Add(new L3WindowsWfpFilterSpec(
                "tsl3w:v1:ipforward-" + label + ":block-dest-tun",
                forwardLayer,
                L3WindowsWfpFilterAction.Block,
                InboundBlockWeight,
                [new L3WindowsWfpCondition(L3WindowsWfpFields.ConditionDestinationInterfaceIndex, L3WindowsWfpValueType.UInt32, tunInterfaceIndex, null)]));
            denyFilters++;

            // Any traffic from the TUN delivered to the host (loopback, management services, DNS, metadata) is
            // blocked at the ALE accept-authorization layer before host services ever see it.
            filters.Add(new L3WindowsWfpFilterSpec(
                "tsl3w:v1:ale-recv-" + label + ":block-tun",
                aleLayer,
                L3WindowsWfpFilterAction.Block,
                InboundBlockWeight,
                [new L3WindowsWfpCondition(L3WindowsWfpFields.ConditionIpArrivalInterface, L3WindowsWfpValueType.UInt64, tunLuid, null)]));
            denyFilters++;

            // ICMP/ICMPv6 arriving from the TUN and delivered locally is dropped at the transport layer. This also
            // covers ICMPv6 redirect (type 137) which is not an ICMP error-layer message.
            filters.Add(new L3WindowsWfpFilterSpec(
                "tsl3w:v1:inbound-transport-" + label + ":block-icmp-tun",
                transportLayer,
                L3WindowsWfpFilterAction.Block,
                InboundBlockWeight,
                [
                    new L3WindowsWfpCondition(L3WindowsWfpFields.ConditionIpLocalInterface, L3WindowsWfpValueType.UInt64, tunLuid, null),
                    new L3WindowsWfpCondition(L3WindowsWfpFields.ConditionIpProtocol, L3WindowsWfpValueType.UInt8, ipv6 ? 58UL : 1UL, null),
                ]));
            denyFilters++;

            // Inbound ICMP error messages (IPv4 redirect type 5, unreachable, time exceeded, ...) arriving on TUN
            // are never legitimate return errors and are blocked before the IP stack can act on them.
            filters.Add(new L3WindowsWfpFilterSpec(
                "tsl3w:v1:inbound-icmp-error-" + label + ":block-tun",
                icmpErrorLayer,
                L3WindowsWfpFilterAction.Block,
                InboundBlockWeight,
                [new L3WindowsWfpCondition(L3WindowsWfpFields.ConditionIpArrivalInterface, L3WindowsWfpValueType.UInt64, tunLuid, null)]));
            denyFilters++;

            if (!enabled) return;

            List<L3IpPrefix> mandatory = BuildMandatoryPrefixes(options, ipv6, locals);
            for (int i = 0; i < mandatory.Count; i++)
            {
                L3IpPrefix prefix = mandatory[i];
                filters.Add(new L3WindowsWfpFilterSpec(
                    "tsl3w:v1:ipforward-" + label + ":block-" + i.ToString("D3", System.Globalization.CultureInfo.InvariantCulture),
                    forwardLayer,
                    L3WindowsWfpFilterAction.Block,
                    MandatoryBlockBaseWeight + (ulong)i,
                    [
                        new L3WindowsWfpCondition(L3WindowsWfpFields.ConditionSourceInterfaceIndex, L3WindowsWfpValueType.UInt32, tunInterfaceIndex, null),
                        new L3WindowsWfpCondition(L3WindowsWfpFields.ConditionIpDestinationAddress, ipv6 ? L3WindowsWfpValueType.V6AddrMask : L3WindowsWfpValueType.V4AddrMask, 0, prefix),
                    ]));
                mandatoryBlocks++;
            }
        }
    }

    private static List<L3IpPrefix> BuildMandatoryPrefixes(L3WindowsGatewayOptions options, bool ipv6, IPAddress[] localAddresses)
    {
        AddressFamily family = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var list = new List<L3IpPrefix>();
        void AddPrefix(L3IpPrefix prefix)
        {
            if (prefix.Network.AddressFamily != family) return;
            if (prefix.PrefixLength == 0) return;
            if (seen.Add(prefix.ToString())) list.Add(prefix);
        }
        foreach (L3IpPrefix prefix in L3SpecialAddresses.GetSpecialPrefixes()) AddPrefix(prefix);
        L3IpPrefix pool = ipv6 ? options.LeaseOptions.Ipv6Pool! : options.LeaseOptions.Ipv4Pool!;
        IPAddress gateway = ipv6 ? options.LeaseOptions.Ipv6Gateway! : options.LeaseOptions.Ipv4Gateway!;
        AddPrefix(pool);
        AddPrefix(new L3IpPrefix(gateway, ipv6 ? 128 : 32));
        foreach (IPAddress address in localAddresses)
        {
            if (address.AddressFamily == family) AddPrefix(new L3IpPrefix(address, ipv6 ? 128 : 32));
        }
        return list;
    }

    /// <summary>Deterministic WFP filter key derived from the deployment provider key and the stable tag.</summary>
    internal static Guid ComputeFilterKey(Guid providerKey, string tag)
    {
        ArgumentException.ThrowIfNullOrEmpty(tag);
        byte[] keyBytes = providerKey.ToByteArray();
        byte[] tagBytes = Encoding.UTF8.GetBytes(tag);
        byte[] input = new byte[keyBytes.Length + tagBytes.Length];
        keyBytes.CopyTo(input, 0);
        tagBytes.CopyTo(input, keyBytes.Length);
        byte[] hash = SHA256.HashData(input);
        var guid = new Guid(hash.AsSpan(0, 16));
        return guid == Guid.Empty ? new Guid("00000000-0000-0000-0000-000000000001") : guid;
    }
}