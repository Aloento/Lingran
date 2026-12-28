namespace TsubasaSharp.V1.Diagnostics.Tests;

public sealed class StrictLeakPreventionPolicyTests
{
    private static readonly DirectKeepInternetConsent FullConsent = new(true, true, true);

    private static LeakPreventionRequest Tunnel(TrafficCategory category, bool verified = true, bool unsupported = false) =>
        new()
        {
            Category = category,
            Path = EgressPath.Tunnel,
            PolicySnapshotVerified = verified,
            HasUnsupportedRuleFacts = unsupported,
        };

    private static LeakPreventionRequest Direct(
        TrafficCategory category,
        DirectKeepInternetConsent? consent = null,
        bool verified = true,
        bool unsupported = false) =>
        new()
        {
            Category = category,
            Path = EgressPath.Direct,
            PolicySnapshotVerified = verified,
            HasUnsupportedRuleFacts = unsupported,
            DirectKeepInternet = consent,
        };

    [Fact]
    public void Policy_IsAPureDecisionModule_NotAKernelEnforcementPoint()
    {
        Assert.False(StrictLeakPreventionPolicy.IsKernelEnforcement);
        Assert.Equal("platform-egress-adapter", StrictLeakPreventionPolicy.EnforcementSeam);
    }

    [Fact]
    public void DefaultRequest_FailsClosedAsUnknownInput()
    {
        var decision = StrictLeakPreventionPolicy.Evaluate(new LeakPreventionRequest());

        Assert.Equal(LeakDecisionKind.Blocked, decision.Kind);
        Assert.False(decision.Allowed);
        Assert.True(decision.IsFailClosed);
        Assert.Equal("leak.block.unknown-input", decision.ReasonKey);
        Assert.False(decision.RequiresOngoingWarning);
        Assert.Null(decision.LogKey);
        Assert.Equal(TrafficCategory.Unknown, decision.Category);
        Assert.Equal(EgressPath.Unknown, decision.Path);
    }

    [Theory]
    [InlineData(TrafficCategory.General)]
    [InlineData(TrafficCategory.Dns)]
    [InlineData(TrafficCategory.Ipv6)]
    [InlineData(TrafficCategory.WebRtc)]
    [InlineData(TrafficCategory.Stun)]
    public void VerifiedTunnel_AllowsGeneralAndStrictCategories(TrafficCategory category)
    {
        var decision = StrictLeakPreventionPolicy.Evaluate(Tunnel(category));

        Assert.Equal(LeakDecisionKind.AllowedTunnel, decision.Kind);
        Assert.True(decision.Allowed);
        Assert.False(decision.IsFailClosed);
        Assert.Equal("leak.allow.tunnel", decision.ReasonKey);
        Assert.False(decision.RequiresOngoingWarning);
        Assert.Null(decision.LogKey);
        Assert.Equal(category, decision.Category);
        Assert.Equal(EgressPath.Tunnel, decision.Path);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public void Tunnel_FailsClosedWhenThePolicySnapshotIsUnverifiedOrUnsupportedFactsExist(bool verified, bool unsupported)
    {
        var decision = StrictLeakPreventionPolicy.Evaluate(Tunnel(TrafficCategory.General, verified, unsupported));

        Assert.Equal(LeakDecisionKind.Blocked, decision.Kind);
        Assert.True(decision.IsFailClosed);
        Assert.False(decision.Allowed);
        Assert.Equal("leak.block.policy-unverified", decision.ReasonKey);
        Assert.False(decision.RequiresOngoingWarning);
        Assert.Null(decision.LogKey);
    }

    [Fact]
    public void ProtectedLocal_AllowsOnlyItsDedicatedBypassPath()
    {
        var decision = StrictLeakPreventionPolicy.Evaluate(new LeakPreventionRequest
        {
            Category = TrafficCategory.ProtectedLocal,
            Path = EgressPath.ProtectedLocalBypass,
            PolicySnapshotVerified = false,
            HasUnsupportedRuleFacts = true,
        });

        Assert.Equal(LeakDecisionKind.AllowedProtectedLocalBypass, decision.Kind);
        Assert.True(decision.Allowed);
        Assert.False(decision.IsFailClosed);
        Assert.Equal("leak.allow.protected-local", decision.ReasonKey);
        Assert.False(decision.RequiresOngoingWarning);
        Assert.Null(decision.LogKey);
    }

    [Theory]
    [InlineData(EgressPath.Tunnel)]
    [InlineData(EgressPath.Direct)]
    public void ProtectedLocal_WithAnotherEgressPath_IsBlocked(EgressPath path)
    {
        var decision = StrictLeakPreventionPolicy.Evaluate(new LeakPreventionRequest
        {
            Category = TrafficCategory.ProtectedLocal,
            Path = path,
            PolicySnapshotVerified = true,
            DirectKeepInternet = FullConsent,
        });

        Assert.Equal(LeakDecisionKind.Blocked, decision.Kind);
        Assert.True(decision.IsFailClosed);
        Assert.Equal("leak.block.protected-local-mismatch", decision.ReasonKey);
        Assert.False(decision.RequiresOngoingWarning);
        Assert.Null(decision.LogKey);
    }

    [Theory]
    [InlineData(TrafficCategory.General)]
    [InlineData(TrafficCategory.Dns)]
    [InlineData(TrafficCategory.Ipv6)]
    [InlineData(TrafficCategory.WebRtc)]
    [InlineData(TrafficCategory.Stun)]
    public void ProtectedLocalBypass_CannotCarryOtherTraffic(TrafficCategory category)
    {
        var decision = StrictLeakPreventionPolicy.Evaluate(new LeakPreventionRequest
        {
            Category = category,
            Path = EgressPath.ProtectedLocalBypass,
            PolicySnapshotVerified = true,
            DirectKeepInternet = FullConsent,
        });

        Assert.Equal(LeakDecisionKind.Blocked, decision.Kind);
        Assert.True(decision.IsFailClosed);
        Assert.Equal("leak.block.local-bypass-not-protected", decision.ReasonKey);
        Assert.Null(decision.LogKey);
    }

    [Theory]
    [InlineData(TrafficCategory.Dns)]
    [InlineData(TrafficCategory.Ipv6)]
    [InlineData(TrafficCategory.WebRtc)]
    [InlineData(TrafficCategory.Stun)]
    public void StrictCategories_CannotUseDirectEvenWithCompleteConsent(TrafficCategory category)
    {
        var decision = StrictLeakPreventionPolicy.Evaluate(Direct(category, FullConsent));

        Assert.Equal(LeakDecisionKind.Blocked, decision.Kind);
        Assert.True(decision.IsFailClosed);
        Assert.False(decision.Allowed);
        Assert.Equal("leak.block.strict-category", decision.ReasonKey);
        Assert.False(decision.RequiresOngoingWarning);
        Assert.Null(decision.LogKey);
    }

    [Fact]
    public void DirectGeneral_WithoutConsent_IsBlocked()
    {
        var decision = StrictLeakPreventionPolicy.Evaluate(Direct(TrafficCategory.General));

        Assert.Equal(LeakDecisionKind.Blocked, decision.Kind);
        Assert.True(decision.IsFailClosed);
        Assert.Equal("leak.block.direct-not-allowed", decision.ReasonKey);
        Assert.False(decision.RequiresOngoingWarning);
        Assert.Null(decision.LogKey);
    }

    [Theory]
    [InlineData(false, true, true, "leak.block.direct-not-allowed")]
    [InlineData(true, false, true, "leak.block.consent-incomplete")]
    [InlineData(true, true, false, "leak.block.consent-incomplete")]
    [InlineData(true, false, false, "leak.block.consent-incomplete")]
    public void DirectGeneral_WithPartialConsent_IsBlocked(
        bool enabled,
        bool acknowledged,
        bool warningActive,
        string expectedReasonKey)
    {
        var consent = new DirectKeepInternetConsent(enabled, acknowledged, warningActive);

        var decision = StrictLeakPreventionPolicy.Evaluate(Direct(TrafficCategory.General, consent));

        Assert.Equal(LeakDecisionKind.Blocked, decision.Kind);
        Assert.True(decision.IsFailClosed);
        Assert.Equal(expectedReasonKey, decision.ReasonKey);
        Assert.False(decision.RequiresOngoingWarning);
        Assert.Null(decision.LogKey);
    }

    [Fact]
    public void DirectGeneral_WithCompleteOngoingConsent_IsAllowedWithWarningAndLog()
    {
        var decision = StrictLeakPreventionPolicy.Evaluate(Direct(TrafficCategory.General, FullConsent));

        Assert.Equal(LeakDecisionKind.AllowedDirectKeepInternet, decision.Kind);
        Assert.True(decision.Allowed);
        Assert.False(decision.IsFailClosed);
        Assert.Equal("leak.allow.direct-keep-internet", decision.ReasonKey);
        Assert.True(decision.RequiresOngoingWarning);
        Assert.Equal("leak.log.direct-keep-internet", decision.LogKey);
        Assert.Equal(TrafficCategory.General, decision.Category);
        Assert.Equal(EgressPath.Direct, decision.Path);
    }

    [Fact]
    public void Consent_IsEffectiveOnlyWhenAllThreeConditionsHold()
    {
        for (var bits = 0; bits < 8; bits++)
        {
            var enabled = (bits & 1) != 0;
            var acknowledged = (bits & 2) != 0;
            var warningActive = (bits & 4) != 0;
            var consent = new DirectKeepInternetConsent(enabled, acknowledged, warningActive);

            Assert.Equal(enabled && acknowledged && warningActive, consent.IsEffective);
        }
    }

    [Fact]
    public void UnknownOrUndefinedInputs_AreAlwaysBlocked()
    {
        var requests = new[]
        {
            new LeakPreventionRequest { Category = TrafficCategory.Unknown, Path = EgressPath.Tunnel, PolicySnapshotVerified = true },
            new LeakPreventionRequest { Category = TrafficCategory.General, Path = EgressPath.Unknown, PolicySnapshotVerified = true },
            new LeakPreventionRequest { Category = (TrafficCategory)999, Path = EgressPath.Tunnel, PolicySnapshotVerified = true },
            new LeakPreventionRequest
            {
                Category = TrafficCategory.General,
                Path = (EgressPath)999,
                PolicySnapshotVerified = true,
                DirectKeepInternet = FullConsent,
            },
            new LeakPreventionRequest
            {
                Category = (TrafficCategory)(-1),
                Path = (EgressPath)(-1),
                PolicySnapshotVerified = true,
                DirectKeepInternet = FullConsent,
            },
        };

        foreach (var request in requests)
        {
            var decision = StrictLeakPreventionPolicy.Evaluate(request);
            Assert.Equal(LeakDecisionKind.Blocked, decision.Kind);
            Assert.True(decision.IsFailClosed);
            Assert.False(decision.Allowed);
            Assert.Equal("leak.block.unknown-input", decision.ReasonKey);
            Assert.False(decision.RequiresOngoingWarning);
            Assert.Null(decision.LogKey);
        }
    }

    [Fact]
    public void AllDecisionReasonAndLogKeys_AreLocalizedInBothLanguages()
    {
        var judgements = new[]
        {
            StrictLeakPreventionPolicy.Evaluate(Tunnel(TrafficCategory.General)),
            StrictLeakPreventionPolicy.Evaluate(new LeakPreventionRequest
            {
                Category = TrafficCategory.ProtectedLocal,
                Path = EgressPath.ProtectedLocalBypass,
            }),
            StrictLeakPreventionPolicy.Evaluate(Direct(TrafficCategory.General, FullConsent)),
            StrictLeakPreventionPolicy.Evaluate(new LeakPreventionRequest()),
            StrictLeakPreventionPolicy.Evaluate(new LeakPreventionRequest
            {
                Category = TrafficCategory.ProtectedLocal,
                Path = EgressPath.Tunnel,
            }),
            StrictLeakPreventionPolicy.Evaluate(Tunnel(TrafficCategory.Dns, verified: false)),
            StrictLeakPreventionPolicy.Evaluate(Direct(TrafficCategory.Dns, FullConsent)),
            StrictLeakPreventionPolicy.Evaluate(Direct(TrafficCategory.General)),
            StrictLeakPreventionPolicy.Evaluate(Direct(
                TrafficCategory.General,
                new DirectKeepInternetConsent(true, false, true))),
            StrictLeakPreventionPolicy.Evaluate(new LeakPreventionRequest
            {
                Category = TrafficCategory.Dns,
                Path = EgressPath.ProtectedLocalBypass,
                PolicySnapshotVerified = true,
            }),
        };

        var keys = judgements.Select(static decision => decision.ReasonKey)
            .Concat(judgements.Where(static decision => decision.LogKey is not null).Select(static decision => decision.LogKey!))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(11, keys.Length);
        var messages = DiagnosticMessageCatalog.CreateDefault();
        foreach (var key in keys)
        {
            Assert.True(messages.Contains(key), $"Missing message key: {key}");
            Assert.NotEqual(key, messages.Get("en", key));
            Assert.NotEqual(key, messages.Get("zh-CN", key));
            Assert.NotEqual(messages.Get("en", key), messages.Get("zh-CN", key));
        }
    }
}
