using System.Net;
using System.Text;
using Lingran.L3;
using Lingran.Mobile.Core.Tun;
using Xunit;

namespace Lingran.Mobile.Core.Tests;

public sealed class MobileDataPlaneConfigTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("ts-mobile-dp-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (Exception) { }
    }

    private string Write(string content)
    {
        string path = Path.Combine(_root, MobileDataPlaneConfigLoader.FileName);
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return path;
    }

    [Fact]
    public async Task Missing_switch_file_defaults_to_existing_l3_quic_path()
    {
        string path = Path.Combine(_root, "missing", MobileDataPlaneConfigLoader.FileName);
        MobileDataPlaneLoadResult result = await MobileDataPlaneConfigLoader.LoadAsync(path);
        Assert.True(result.IsValid);
        Assert.NotNull(result.Settings);
        Assert.Equal(MobileDataPlaneKind.L3Quic, result.Settings!.Kind);
        Assert.Null(result.Code);
    }

    [Theory]
    [InlineData("{\"schema\":1,\"dataPlane\":\"l3-quic\"}", MobileDataPlaneKind.L3Quic)]
    [InlineData("{\"schema\":1,\"dataPlane\":\"clienthost-tun\"}", MobileDataPlaneKind.ClientHostTun)]
    [InlineData(" \n { \"dataPlane\" : \"clienthost-tun\", \"schema\" : 1 } \n", MobileDataPlaneKind.ClientHostTun)]
    public async Task Explicit_switch_values_are_parsed_strictly(string json, MobileDataPlaneKind expected)
    {
        string path = Write(json);
        MobileDataPlaneLoadResult result = await MobileDataPlaneConfigLoader.LoadAsync(path);
        Assert.True(result.IsValid);
        Assert.Equal(expected, result.Settings!.Kind);
    }

    [Fact]
    public async Task Utf8_bom_is_accepted()
    {
        string path = Path.Combine(_root, MobileDataPlaneConfigLoader.FileName);
        byte[] payload = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes("{\"schema\":1,\"dataPlane\":\"clienthost-tun\"}")).ToArray();
        await File.WriteAllBytesAsync(path, payload);
        MobileDataPlaneLoadResult result = await MobileDataPlaneConfigLoader.LoadAsync(path);
        Assert.True(result.IsValid);
        Assert.Equal(MobileDataPlaneKind.ClientHostTun, result.Settings!.Kind);
    }

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("{")]
    [InlineData("{\"schema\":1}")]
    [InlineData("{\"dataPlane\":\"l3-quic\"}")]
    [InlineData("{\"schema\":2,\"dataPlane\":\"l3-quic\"}")]
    [InlineData("{\"schema\":0,\"dataPlane\":\"l3-quic\"}")]
    [InlineData("{\"schema\":\"1\",\"dataPlane\":\"l3-quic\"}")]
    [InlineData("{\"schema\":1,\"dataPlane\":\"direct\"}")]
    [InlineData("{\"schema\":1,\"dataPlane\":\"CLIENTHOST-TUN\"}")]
    [InlineData("{\"schema\":1,\"dataPlane\":\"l3-quic\",\"extra\":true}")]
    [InlineData("{\"schema\":1,\"schema\":1,\"dataPlane\":\"l3-quic\"}")]
    [InlineData("{\"schema\":1,\"dataPlane\":null}")]
    [InlineData("{\"schema\":1,\"dataPlane\":\"l3-quic\",}")]
    [InlineData("{\"schema\":1,\"dataPlane\":\"l3-quic\"} junk")]
    public async Task Malformed_or_unknown_switch_values_fail_closed(string json)
    {
        string path = Write(json);
        MobileDataPlaneLoadResult result = await MobileDataPlaneConfigLoader.LoadAsync(path);
        Assert.False(result.IsValid);
        Assert.Null(result.Settings);
        Assert.Equal("mobile.data_plane.config_invalid", result.Code);
        Assert.False(string.IsNullOrWhiteSpace(result.Message));
    }

    [Fact]
    public async Task Invalid_utf8_and_oversized_switch_fail_closed()
    {
        string invalidUtf8 = Path.Combine(_root, "invalid-utf8.json");
        await File.WriteAllBytesAsync(invalidUtf8, [0x7B, 0xFF, 0x7D]);
        MobileDataPlaneLoadResult bad = await MobileDataPlaneConfigLoader.LoadAsync(invalidUtf8);
        Assert.False(bad.IsValid);
        Assert.Equal("mobile.data_plane.config_invalid", bad.Code);

        string oversized = Path.Combine(_root, "oversized.json");
        await File.WriteAllBytesAsync(oversized, new byte[MobileDataPlaneConfigLoader.MaxFileBytes + 1]);
        MobileDataPlaneLoadResult large = await MobileDataPlaneConfigLoader.LoadAsync(oversized);
        Assert.False(large.IsValid);
        Assert.Equal("mobile.data_plane.config_too_large", large.Code);
    }

    [Fact]
    public async Task Empty_path_is_rejected_without_throwing()
    {
        MobileDataPlaneLoadResult result = MobileDataPlaneConfigLoader.Parse(Encoding.UTF8.GetBytes("{\"schema\":1,\"dataPlane\":\"clienthost-tun\"}"));
        Assert.True(result.IsValid);
        MobileDataPlaneLoadResult empty = await MobileDataPlaneConfigLoader.LoadAsync(" ");
        Assert.False(empty.IsValid);
        Assert.Equal("mobile.data_plane.config_unreadable", empty.Code);
    }

    [Fact]
    public void Resolver_uses_clienthost_only_when_explicit_factory_supplies_a_dispatcher()
    {
        MobileGlobalTunPlan plan = MobileGlobalTunPlan.Create(1400);
        var dispatcher = new TestDispatcher();
        var explicitSelection = new MobileDataPlaneSettings(MobileDataPlaneKind.ClientHostTun);

        MobileDataPlaneResolution supplied = MobileDataPlaneResolver.Resolve(explicitSelection, plan, _ => dispatcher);
        Assert.Equal(MobileDataPlaneKind.ClientHostTun, supplied.Effective);
        Assert.Same(dispatcher, supplied.Dispatcher);
        Assert.False(supplied.UsedFallback);
        Assert.Null(supplied.FallbackNotice);

        MobileDataPlaneResolution missing = MobileDataPlaneResolver.Resolve(explicitSelection, plan, null);
        Assert.Equal(MobileDataPlaneKind.L3Quic, missing.Effective);
        Assert.Null(missing.Dispatcher);
        Assert.True(missing.UsedFallback);
        Assert.Equal(MobileDataPlaneResolver.ClientHostFallbackNotice, missing.FallbackNotice);
        Assert.Contains("configured L3 path", missing.FallbackNotice!, StringComparison.Ordinal);

        MobileDataPlaneResolution failed = MobileDataPlaneResolver.Resolve(explicitSelection, plan, _ => throw new InvalidOperationException("host unavailable"));
        Assert.Equal(MobileDataPlaneKind.L3Quic, failed.Effective);
        Assert.True(failed.UsedFallback);
        Assert.DoesNotContain("host unavailable", failed.FallbackNotice!, StringComparison.Ordinal);

        MobileDataPlaneResolution legacy = MobileDataPlaneResolver.Resolve(MobileDataPlaneSettings.Default, plan, _ => dispatcher);
        Assert.Equal(MobileDataPlaneKind.L3Quic, legacy.Effective);
        Assert.Null(legacy.Dispatcher);
        Assert.False(legacy.UsedFallback);
    }

    [Fact]
    public void Global_plan_contains_validated_dual_stack_interface_routes_dns_and_mtu()
    {
        MobileGlobalTunPlan plan = MobileGlobalTunPlan.Create(1400);
        Assert.Equal(1400, plan.Mtu);
        Assert.True(plan.CaptureIpv4);
        Assert.True(plan.CaptureIpv6);
        Assert.Equal(2, plan.Routes.Count);
        Assert.Contains(plan.Routes, route => route.Cidr == "0.0.0.0/0");
        Assert.Contains(plan.Routes, route => route.Cidr == "::/0");
        Assert.Equal(IPAddress.Parse("192.0.2.2"), plan.TunnelIPv4Address);
        Assert.Equal(32, plan.IPv4PrefixLength);
        Assert.Equal(IPAddress.Parse("fd7a:5ba5:0:1::1"), plan.TunnelIPv6Address);
        Assert.Equal(128, plan.IPv6PrefixLength);
        Assert.Equal(IPAddress.Parse("192.0.2.53"), plan.DnsServer);
        Assert.NotEqual(plan.DnsServer, plan.TunnelIPv4Address);
        Assert.False(plan.DnsProxyImplemented);
        Assert.Equal("Lingran", plan.SessionName);
        ClientHostTunEngineOptions options = plan.ToEngineOptions();
        Assert.Equal(1400, options.Mtu);
        Assert.True(options.CaptureIpv4);
        Assert.True(options.CaptureIpv6);
        Assert.Equal(VpnCaptureMode.Full, plan.ToCapturePlan().Mode);
    }

    [Fact]
    public void Global_plan_rejects_out_of_range_or_inconsistent_settings()
    {
        Assert.Throws<ArgumentException>(() => MobileGlobalTunPlan.Create(1279));
        Assert.Throws<ArgumentException>(() => MobileGlobalTunPlan.Create(1501));
        Assert.Throws<ArgumentException>(() => new MobileGlobalTunPlan { CaptureIpv6 = false }.Validate());
        Assert.Throws<ArgumentException>(() => new MobileGlobalTunPlan { DnsServer = IPAddress.Parse("198.51.100.53") }.Validate());
        Assert.Throws<ArgumentException>(() => new MobileGlobalTunPlan { DnsServer = MobileGlobalTunPlan.DefaultTunnelIPv4Address }.Validate());
        Assert.Throws<ArgumentException>(() => new MobileGlobalTunPlan { Routes = [VpnRoute.IPv4Default] }.Validate());
        Assert.Throws<ArgumentException>(() => new MobileGlobalTunPlan { SessionName = " " }.Validate());
        Assert.Throws<ArgumentException>(() => new MobileGlobalTunPlan { TunnelIPv4Address = IPAddress.Any }.Validate());
        Assert.Throws<ArgumentException>(() => new MobileGlobalTunPlan { TunnelIPv6Address = IPAddress.IPv6Any }.Validate());
        Assert.Throws<ArgumentException>(() => new MobileGlobalTunPlan { IPv4PrefixLength = 0 }.Validate());
        Assert.Throws<ArgumentException>(() => new MobileGlobalTunPlan { IPv6PrefixLength = 129 }.Validate());
    }
}
