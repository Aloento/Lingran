using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.FakeIp;
using TsubasaSharp.V1.SplitTun.Protection;

namespace TsubasaSharp.V1.SplitTun.Routing;

/// <summary>
/// Platform-neutral decision core. It composes capture configuration, mandatory protection rules, optional IPv4 Fake-IP
/// mappings and an optional policy matcher. It only plans and explains decisions; it never touches an operating system's
/// routes, DNS, interfaces or packet path.
/// </summary>
public sealed class CapturePlan
{
    private CapturePlan(PlannedCapture capture, FakeIpConfiguration fakeIp)
    {
        Capture = capture;
        FakeIp = fakeIp;
    }

    public PlannedCapture Capture { get; }
    public ProtectionPolicy Protections => Capture.Protections;
    public FakeIpConfiguration FakeIp { get; }

    public ImmutableArray<IpPrefix> EffectiveRoutes => Capture.EffectiveRoutes;
    public PrivateOptInPreview PrivateOptInPreview => Protections.PrivateOptInPreview;

    /// <summary>
    /// Creates a plan. Fake-IP prefixes are caller-selected and must be fully covered by effective capture routes,
    /// which already exclude every never-proxy prefix and every non-opted-in private prefix.
    /// </summary>
    public static CapturePlan Create(
        CaptureConfiguration configuration,
        ProtectionPolicy? protections = null,
        FakeIpConfiguration? fakeIp = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        protections ??= ProtectionPolicy.Default;
        fakeIp ??= FakeIpConfiguration.Disabled;

        PlannedCapture capture = PlannedCapture.Create(configuration, protections);
        if (fakeIp.IsEnabled)
        {
            ImmutableArray<IpPrefix> uncovered = IpPrefixMath.Subtract(fakeIp.Prefixes, capture.EffectiveRoutes);
            if (uncovered.Length != 0)
            {
                throw new SplitTunConfigurationException(
                    "Fake-IP prefix(es) " + string.Join(", ", uncovered) +
                    " are not fully covered by the effective TUN capture routes. Virtual addresses must never reach the physical network " +
                    "or be silently treated as a plain unprotected prefix; capture them, or choose a Fake-IP prefix that is captured.");
            }
        }

        return new CapturePlan(capture, fakeIp);
    }

    /// <summary>
    /// Assesses one flow in this order: normalize ingress, invert Fake-IP (or match protections), test capture scope,
    /// then invoke policy only for captured flows. Supplying no matcher still yields a complete capture decision.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The query has no destination, or the FakeIpTable configuration differs from this plan's Fake-IP prefixes.
    /// </exception>
    public RouteAssessment Assess(FlowQuery query, FakeIpTable? fakeIpTable = null, IFlowPolicyMatcher? policyMatcher = null)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (query.Destination is null)
        {
            throw new ArgumentException("FlowQuery.Destination is required.", nameof(query));
        }
        if (query.DestinationPort is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(query), query.DestinationPort, "DestinationPort must be between 0 and 65535.");
        }
        if (fakeIpTable is not null && !fakeIpTable.Configuration.HasSamePrefixes(FakeIp))
        {
            throw new ArgumentException(
                "The FakeIpTable configuration does not match this capture plan's Fake-IP prefixes. Create the table for this plan's FakeIp configuration.",
                nameof(fakeIpTable));
        }

        IPAddress originalDestination = query.Destination;
        IPAddress destination = IpAddressNormalizer.Normalize(originalDestination);
        IPAddress? source = query.Source is null ? null : IpAddressNormalizer.Normalize(query.Source);

        ImmutableArray<TraceStep>.Builder trace = ImmutableArray.CreateBuilder<TraceStep>();
        string ingressMessage = originalDestination.AddressFamily == AddressFamily.InterNetworkV6
            && destination.AddressFamily == AddressFamily.InterNetwork
            ? $"IPv4-mapped IPv6 destination {originalDestination} normalized to IPv4 {destination} before Fake-IP, protection or capture lookup."
            : $"Destination {destination} normalized before Fake-IP, protection or capture lookup.";
        trace.Add(new TraceStep
        {
            Stage = TraceStage.Ingress,
            Code = "ingress.normalized",
            Message = ingressMessage,
        });

        string? domain;
        DomainOrigin domainOrigin;
        bool isFakeIp = false;
        IPAddress? fakeIpVirtualAddress = null;
        IpPrefix? appliedOptIn = null;

        if (FakeIp.Contains(destination))
        {
            isFakeIp = true;
            fakeIpVirtualAddress = destination;
            FakeIpMapping? mapping = fakeIpTable?.Lookup(destination);
            if (mapping is null)
            {
                string missingReason =
                    $"Fake-IP destination {destination} is inside a configured virtual-address prefix but has no live mapping. " +
                    "This is an explicit mapping error: it is not private, is not a protection bypass, is not a policy direct verdict, " +
                    "and must never be emitted to a physical network or evaluated as a captured flow.";
                trace.Add(new TraceStep
                {
                    Stage = TraceStage.FakeIp,
                    Code = "fakeip.mapping-missing",
                    Message = missingReason,
                    Matched = false,
                });
                return new RouteAssessment
                {
                    Disposition = RouteDisposition.FakeIpMappingMissing,
                    Destination = destination,
                    Domain = null,
                    DomainOrigin = DomainOrigin.None,
                    IsFakeIp = true,
                    FakeIpVirtualAddress = destination,
                    Reason = missingReason,
                    Trace = trace.ToImmutable(),
                };
            }

            domain = mapping.Domain;
            domainOrigin = DomainOrigin.FakeIpMapping;
            trace.Add(new TraceStep
            {
                Stage = TraceStage.FakeIp,
                Code = "fakeip.restored",
                Message = $"Restored domain '{mapping.Domain}' from Fake-IP virtual address {destination} before policy routing. " +
                          $"The virtual address {destination} is retained as the IP fact and is not a physical destination.",
                Reference = mapping.Domain,
                Matched = true,
            });
            trace.Add(new TraceStep
            {
                Stage = TraceStage.Protection,
                Code = "protection.fakeip-not-real",
                Message = "A recognized Fake-IP virtual address is not a real destination and is exempt from real-destination protection matching. " +
                          "Plan creation already required every Fake-IP prefix to be inside effective capture and outside never-proxy protections.",
                Matched = true,
            });
        }
        else
        {
            domain = query.Domain is null ? null : DomainName.Normalize(query.Domain);
            domainOrigin = domain is null ? DomainOrigin.None : DomainOrigin.ExplicitFact;

            ProtectionRule? protection = Protections.Match(destination);
            if (protection is not null)
            {
                if (protection.Kind == ProtectionKind.PrivateNetwork)
                {
                    IpPrefix? optIn = Protections.FindEffectiveOptIn(destination);
                    if (optIn is not null)
                    {
                        appliedOptIn = optIn;
                        trace.Add(new TraceStep
                        {
                            Stage = TraceStage.Protection,
                            Code = "protection.private-opt-in",
                            Message = $"Private destination {destination} may enter TUN only because of explicit remote-private opt-in {optIn}. " +
                                      $"Protected sub-prefixes of {protection.Id} remain excluded and are never proxied.",
                            Reference = optIn.ToString(),
                            Matched = true,
                        });
                    }
                    else
                    {
                        string bypassReason =
                            $"Destination {destination} is private scope protected by {protection.Id} ({protection.Name}, {protection.Prefix}); " +
                            "no explicit remote-private opt-in covers it. It bypasses TUN and policy was not evaluated.";
                        trace.Add(new TraceStep
                        {
                            Stage = TraceStage.Protection,
                            Code = "protection.bypass",
                            Message = bypassReason,
                            Reference = protection.Id,
                            Matched = true,
                        });
                        return new RouteAssessment
                        {
                            Disposition = RouteDisposition.ProtectionBypass,
                            Destination = destination,
                            Domain = domain,
                            DomainOrigin = domainOrigin,
                            MatchedProtection = protection,
                            Reason = bypassReason,
                            Trace = trace.ToImmutable(),
                        };
                    }
                }
                else
                {
                    string bypassReason =
                        $"Destination {destination} is protected by {protection.Id} ({protection.Name}, {protection.Prefix}); " +
                        "it bypasses TUN, is never proxied, and policy was not evaluated.";
                    trace.Add(new TraceStep
                    {
                        Stage = TraceStage.Protection,
                        Code = "protection.bypass",
                        Message = bypassReason,
                        Reference = protection.Id,
                        Matched = true,
                    });
                    return new RouteAssessment
                    {
                        Disposition = RouteDisposition.ProtectionBypass,
                        Destination = destination,
                        Domain = domain,
                        DomainOrigin = domainOrigin,
                        MatchedProtection = protection,
                        Reason = bypassReason,
                        Trace = trace.ToImmutable(),
                    };
                }
            }
            else
            {
                trace.Add(new TraceStep
                {
                    Stage = TraceStage.Protection,
                    Code = "protection.none",
                    Message = $"No protection rule matches {destination}.",
                    Matched = false,
                });
            }
        }

        if (!Capture.CapturesDestination(destination))
        {
            string scopeReason = isFakeIp
                ? $"Fake-IP destination {destination} was restored to '{domain}' but is not in the effective TUN capture routes. " +
                  "Policy was not evaluated and no packet may be emitted to a physical network."
                : $"Destination {destination} is not included in the effective TUN capture routes. The flow did not enter TUN; " +
                  "policy was not evaluated and this is not a policy Direct verdict.";
            trace.Add(new TraceStep
            {
                Stage = TraceStage.Capture,
                Code = "capture.not-included",
                Message = scopeReason,
                Matched = false,
            });
            return new RouteAssessment
            {
                Disposition = RouteDisposition.NotCapturedByScope,
                Destination = destination,
                Domain = domain,
                DomainOrigin = domainOrigin,
                IsFakeIp = isFakeIp,
                FakeIpVirtualAddress = fakeIpVirtualAddress,
                AppliedPrivateOptIn = appliedOptIn,
                Reason = scopeReason,
                Trace = trace.ToImmutable(),
            };
        }

        CaptureRouteRule? captureRule = Capture.MatchCapturedRule(destination);
        if (captureRule is null)
        {
            throw new InvalidOperationException(
                $"Destination {destination} is covered by effective capture routes but no capture rule includes it.");
        }
        trace.Add(new TraceStep
        {
            Stage = TraceStage.Capture,
            Code = "capture.included",
            Message = $"Destination {destination} is captured by rule {captureRule.Id} ({captureRule.Source}, {captureRule.Prefix}); " +
                      "the flow is now eligible for policy evaluation.",
            Reference = captureRule.Id,
            Matched = true,
        });

        string capturedReason = isFakeIp
            ? $"Fake-IP virtual address {destination} was restored to domain '{domain}' and captured by {captureRule.Id}. " +
              "Policy receives both the restored domain and the retained virtual IP; the virtual address must never be emitted to the physical network."
            : appliedOptIn is not null
                ? $"Destination {destination} is captured by {captureRule.Id} under explicit remote-private opt-in {appliedOptIn}; " +
                  "the flow is eligible for policy evaluation."
                : $"Destination {destination} is captured by {captureRule.Id} ({captureRule.Source}, {captureRule.Prefix}); " +
                  "the flow is eligible for policy evaluation.";

        if (policyMatcher is null)
        {
            trace.Add(new TraceStep
            {
                Stage = TraceStage.Policy,
                Code = "policy.not-evaluated",
                Message = "No policy matcher was supplied for this assessment; the flow is captured but has no policy attribution.",
            });
            return new RouteAssessment
            {
                Disposition = RouteDisposition.Captured,
                Destination = destination,
                Domain = domain,
                DomainOrigin = domainOrigin,
                IsFakeIp = isFakeIp,
                FakeIpVirtualAddress = fakeIpVirtualAddress,
                MatchedCaptureRule = captureRule,
                AppliedPrivateOptIn = appliedOptIn,
                Reason = capturedReason,
                Trace = trace.ToImmutable(),
            };
        }

        CapturedFlowFacts facts = new()
        {
            Destination = destination,
            Source = source,
            DestinationPort = query.DestinationPort,
            Protocol = query.Protocol,
            Domain = domain,
            DomainOrigin = domainOrigin,
            IsFakeIp = isFakeIp,
            FakeIpVirtualAddress = fakeIpVirtualAddress,
            MatchedCaptureRule = captureRule,
            AppliedPrivateOptIn = appliedOptIn,
        };
        PolicyAttribution attribution = policyMatcher.Match(facts)
            ?? throw new InvalidOperationException("The policy matcher returned null; a PolicyAttribution is required for every captured flow.");
        string policyDetail = $"action {attribution.Action}" +
                             (attribution.RuleId is null ? string.Empty : $" by rule {attribution.RuleId}") +
                             (attribution.Policy is null ? string.Empty : $" in policy {attribution.Policy}") +
                             (attribution.Reason is null ? string.Empty : $": {attribution.Reason}");
        trace.Add(new TraceStep
        {
            Stage = TraceStage.Policy,
            Code = "policy.attributed",
            Message = $"Policy matcher returned {policyDetail}.",
            Reference = attribution.RuleId,
            Matched = true,
        });

        return new RouteAssessment
        {
            Disposition = RouteDisposition.Captured,
            Destination = destination,
            Domain = domain,
            DomainOrigin = domainOrigin,
            IsFakeIp = isFakeIp,
            FakeIpVirtualAddress = fakeIpVirtualAddress,
            MatchedCaptureRule = captureRule,
            AppliedPrivateOptIn = appliedOptIn,
            Policy = attribution,
            Reason = capturedReason + $" Policy attribution: {policyDetail}.",
            Trace = trace.ToImmutable(),
        };
    }
}
