using Xunit;

namespace TsubasaSharp.KernelGateway.Tests;

public sealed class KernelGatewayActivationTests
{
    private sealed class StubRuntime : IKernelGatewayRuntime
    {
        public bool Disposed { get; private set; }
        public string InterfaceName => "tsubasa0";
        public string NftTableName => "tsubasa_gw_tsubasa0";
        public KernelGatewayPlan? ActivePlan => null;
        public KernelGatewayRecoveryReport? Recovery => null;
        public Task<Exception> RuntimeFailure { get; } = new TaskCompletionSource<Exception>().Task;
        public long PacketsWritten => 0;
        public long PacketsRead => 0;
        public Task StartAsync(Func<ReadOnlyMemory<byte>, ValueTask> onPacket, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }

    private static KernelGatewayCapability Available() => new(true, true, true, true, true, true, null, true, true);

    public static TheoryData<KernelGatewayProbeInput, string> MissingCapabilities => new()
    {
        { new KernelGatewayProbeInput(true, false, true, true, true, true, true), "/dev/net/tun is not available" },
        { new KernelGatewayProbeInput(true, true, false, true, true, true, true), "nft executable was not found" },
        { new KernelGatewayProbeInput(true, true, true, false, true, true, true), "ip executable was not found" },
        { new KernelGatewayProbeInput(true, true, true, true, false, true, true), "CAP_NET_ADMIN is not effective" },
        { new KernelGatewayProbeInput(true, true, true, true, true, false, true), "iptables executable was not found" },
        { new KernelGatewayProbeInput(true, true, true, true, true, true, false), "ip6tables executable was not found" },
    };

    [Fact]
    public void Capabilities_AvailableOnlyWhenEveryLinuxRequirementIsPresent()
    {
        KernelGatewayCapability capability = KernelGatewayCapabilities.Evaluate(new KernelGatewayProbeInput(true, true, true, true, true, true, true));
        Assert.True(capability.Available);
        Assert.True(capability.IsLinux);
        Assert.True(capability.TunDevicePresent);
        Assert.True(capability.NftPresent);
        Assert.True(capability.IpPresent);
        Assert.True(capability.HasNetAdmin);
        Assert.True(capability.IptablesPresent);
        Assert.True(capability.Ip6tablesPresent);
        Assert.Null(capability.UnavailableReason);
    }

    [Theory]
    [MemberData(nameof(MissingCapabilities))]
    public void Capabilities_ReportsEveryMissingRequirement(KernelGatewayProbeInput input, string expectedReason)
    {
        KernelGatewayCapability capability = KernelGatewayCapabilities.Evaluate(input);
        Assert.False(capability.Available);
        Assert.Contains(expectedReason, capability.UnavailableReason);
    }

    [Fact]
    public void Capabilities_NonLinuxIsUnavailableEvenWithAllFlagsSet()
    {
        KernelGatewayCapability capability = KernelGatewayCapabilities.Evaluate(new KernelGatewayProbeInput(false, true, true, true, true, true, true));
        Assert.False(capability.Available);
        Assert.False(capability.IsLinux);
        Assert.Contains("requires Linux", capability.UnavailableReason);
    }

    [Fact]
    public void Capabilities_EvaluateRejectsNullInput()
    {
        Assert.Throws<ArgumentNullException>(() => KernelGatewayCapabilities.Evaluate(null!));
    }

    [Theory]
    [InlineData("Name:\ttest\nCapEff:\t0000000000001000\n", true)]
    [InlineData("CapEff:\t0000000000003000", true)]
    [InlineData("CapEff:\t0000000000000000", false)]
    [InlineData("CapEff:\t0000000000000fff", false)]
    [InlineData("CapEff:\t0000000000200000", false)]
    [InlineData("CapEff:\tnot-hex", false)]
    [InlineData("CapEff:\t", false)]
    [InlineData("Uid:\t1000\t1000\t1000\t1000", false)]
    [InlineData("", false)]
    public void Capabilities_ParseEffectiveNetAdminReadsBitTwelve(string procStatus, bool expected)
    {
        Assert.Equal(expected, KernelGatewayCapabilities.ParseEffectiveNetAdmin(procStatus));
    }

    [Fact]
    public void Capabilities_ParseEffectiveNetAdminRejectsNull()
    {
        Assert.Throws<ArgumentNullException>(() => KernelGatewayCapabilities.ParseEffectiveNetAdmin(null!));
    }

    [Theory]
    [InlineData("userspace", KernelGatewayMode.Userspace, "userspace")]
    [InlineData("kernel", KernelGatewayMode.Kernel, "kernel")]
    [InlineData(" AUTO ", KernelGatewayMode.Auto, "auto")]
    [InlineData("Kernel", KernelGatewayMode.Kernel, "kernel")]
    public void Modes_RoundTripCaseInsensitively(string text, KernelGatewayMode expected, string formatted)
    {
        Assert.True(KernelGatewayModes.TryParse(text, out KernelGatewayMode mode));
        Assert.Equal(expected, mode);
        Assert.Equal(formatted, KernelGatewayModes.Format(mode));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("tun")]
    [InlineData("eBPF")]
    public void Modes_RejectUnknownValues(string? text)
    {
        Assert.False(KernelGatewayModes.TryParse(text, out KernelGatewayMode mode));
        Assert.Equal(KernelGatewayMode.Userspace, mode);
    }

    [Fact]
    public void Modes_FormatRejectsUnknownEnum()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => KernelGatewayModes.Format((KernelGatewayMode)42));
    }

    [Fact]
    public void Select_Userspace_NeverCallsFactoryEvenWhenKernelCouldRun()
    {
        var runtime = new StubRuntime();
        bool called = false;
        KernelGatewayActivation activation = KernelGatewayActivationSelector.Select(KernelGatewayMode.Userspace, Available(), () =>
        {
            called = true;
            return runtime;
        });
        Assert.False(called);
        Assert.Equal(KernelGatewayMode.Userspace, activation.RequestedMode);
        Assert.Equal(KernelGatewayBackend.Userspace, activation.Backend);
        Assert.Null(activation.Runtime);
        Assert.Null(activation.FallbackReason);
        Assert.True(activation.Capability.Available);
    }

    [Theory]
    [InlineData(KernelGatewayMode.Kernel)]
    [InlineData(KernelGatewayMode.Auto)]
    public void Select_Available_CreatesKernelRuntimeAndPreservesRequestedMode(KernelGatewayMode requested)
    {
        var runtime = new StubRuntime();
        int calls = 0;
        KernelGatewayCapability capability = Available();
        KernelGatewayActivation activation = KernelGatewayActivationSelector.Select(requested, capability, () =>
        {
            calls++;
            return runtime;
        });
        Assert.Equal(1, calls);
        Assert.Same(runtime, activation.Runtime);
        Assert.Equal(requested, activation.RequestedMode);
        Assert.Equal(KernelGatewayBackend.Kernel, activation.Backend);
        Assert.Same(capability, activation.Capability);
        Assert.Null(activation.FallbackReason);
    }

    [Fact]
    public void Select_ExplicitKernelOnLinuxUnavailable_ThrowsInsteadOfSilentlyFallingBack()
    {
        KernelGatewayCapability capability = KernelGatewayCapabilities.Evaluate(new KernelGatewayProbeInput(true, true, false, true, true, true, true));
        bool called = false;
        KernelGatewayException error = Assert.Throws<KernelGatewayException>(() => KernelGatewayActivationSelector.Select(
            KernelGatewayMode.Kernel, capability, () => { called = true; return new StubRuntime(); }));
        Assert.False(called);
        Assert.Contains("Kernel gateway was selected but is unavailable", error.Message);
        Assert.Contains(capability.UnavailableReason!, error.Message);
    }

    [Fact]
    public void Select_ExplicitKernelOffLinux_FallsBackWithExplicitNonLinuxReason()
    {
        KernelGatewayCapability capability = KernelGatewayCapabilities.Evaluate(new KernelGatewayProbeInput(false, true, true, true, true, true, true));
        bool called = false;
        KernelGatewayActivation activation = KernelGatewayActivationSelector.Select(KernelGatewayMode.Kernel, capability,
            () => { called = true; return new StubRuntime(); });
        Assert.False(called);
        Assert.Null(activation.Runtime);
        Assert.Equal(KernelGatewayMode.Kernel, activation.RequestedMode);
        Assert.Equal(KernelGatewayBackend.Userspace, activation.Backend);
        Assert.Contains("non-Linux host", activation.FallbackReason);
        Assert.Contains("requires Linux", activation.FallbackReason);
    }

    [Fact]
    public void Select_AutoUnavailable_FallsBackAndKeepsCapabilityReason()
    {
        KernelGatewayCapability capability = KernelGatewayCapabilities.Evaluate(new KernelGatewayProbeInput(true, true, true, true, false, true, true));
        bool called = false;
        KernelGatewayActivation activation = KernelGatewayActivationSelector.Select(KernelGatewayMode.Auto, capability,
            () => { called = true; return new StubRuntime(); });
        Assert.False(called);
        Assert.Null(activation.Runtime);
        Assert.Equal(KernelGatewayMode.Auto, activation.RequestedMode);
        Assert.Equal(KernelGatewayBackend.Userspace, activation.Backend);
        Assert.Contains("kernel gateway is unavailable; using the userspace gateway", activation.FallbackReason);
        Assert.Contains("CAP_NET_ADMIN", activation.FallbackReason);
    }

    [Fact]
    public void Select_RejectsUnknownModeAndNullFactory()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => KernelGatewayActivationSelector.Select((KernelGatewayMode)42, Available(), () => new StubRuntime()));
        Assert.Throws<ArgumentNullException>(() => KernelGatewayActivationSelector.Select(KernelGatewayMode.Kernel, Available(), null!));
        Assert.Throws<ArgumentNullException>(() => KernelGatewayActivationSelector.Select(KernelGatewayMode.Kernel, null!, () => new StubRuntime()));
    }

    [Fact]
    public async Task KernelRuntime_StubDisposeIsIdempotent()
    {
        var runtime = new StubRuntime();
        await runtime.DisposeAsync();
        await runtime.DisposeAsync();
        Assert.True(runtime.Disposed);
    }
}
