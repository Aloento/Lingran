using System.Globalization;
using TsubasaSharp.V1.Entry.SystemProxy;
using TsubasaSharp.V1.SystemProxy.Host;

namespace TsubasaSharp.V1.SystemProxy.Host.Tests;

public sealed class PlanValidationTests
{
    private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private static readonly SystemProxyEndpoint Endpoint = new("127.0.0.1", 7890);
    private static readonly SystemProxyEndpoint EndpointV6 = new("::1", 7890);

    [Fact]
    public void Planner_plans_validate_for_every_platform_and_preserve_notes()
    {
        SystemProxyPlan[] plans =
        [
            SystemProxyPlanner.Windows(Endpoint),
            SystemProxyPlanner.LinuxEnvironment(Endpoint),
            SystemProxyPlanner.LinuxGnome(Endpoint),
            SystemProxyPlanner.MacOs(Endpoint, "Wi-Fi"),
        ];

        foreach (SystemProxyPlan plan in plans)
        {
            SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);
            Assert.True(validation.IsValid, plan.Platform + ": " + string.Join("; ", validation.Issues.Select(i => i.Code + ": " + i.Message)));
            Assert.Equal(plan.Platform, validation.Platform);
            Assert.Equal(plan.Endpoint, validation.Endpoint);
            Assert.Equal(plan.Notes, validation.Notes);
            Assert.NotSame(plan.Notes, validation.Notes);
        }

        Assert.Equal(SystemProxyPlanIntent.Enable, SystemProxyPlanValidator.Validate(plans[0]).Intent);
        Assert.Equal(SystemProxyPlanIntent.EnvironmentOnly, SystemProxyPlanValidator.Validate(plans[1]).Intent);
        Assert.Equal("Wi-Fi", SystemProxyPlanValidator.Validate(plans[3]).NetworkService);
    }

    [Fact]
    public void All_planner_plans_validate_for_ipv6_loopback()
    {
        SystemProxyPlan[] plans =
        [
            SystemProxyPlanner.Windows(EndpointV6),
            SystemProxyPlanner.LinuxEnvironment(EndpointV6),
            SystemProxyPlanner.LinuxGnome(EndpointV6),
            SystemProxyPlanner.MacOs(EndpointV6, "USB LAN"),
        ];

        foreach (SystemProxyPlan plan in plans)
            Assert.True(SystemProxyPlanValidator.Validate(plan).IsValid, plan.Platform.ToString());

        var windows = (SystemProxyRegistrySet)SystemProxyPlanner.Windows(EndpointV6).Steps[0];
        Assert.Equal("http=[::1]:7890;https=[::1]:7890;socks=[::1]:7890", windows.StringValue);
        var environment = (SystemProxyEnvironmentSet)SystemProxyPlanner.LinuxEnvironment(EndpointV6).Steps[2];
        Assert.Equal("socks5h://[::1]:7890", environment.Value);
    }

    [Fact]
    public void Endpoint_type_rejects_hostnames_non_loopback_and_invalid_port()
    {
        Assert.ThrowsAny<ArgumentException>(() => new SystemProxyEndpoint("localhost", 7890));
        Assert.ThrowsAny<ArgumentException>(() => new SystemProxyEndpoint("192.0.2.10", 7890));
        Assert.ThrowsAny<ArgumentException>(() => new SystemProxyEndpoint("127.0.0.1", 0));
        Assert.ThrowsAny<ArgumentException>(() => new SystemProxyEndpoint("127.0.0.1", 65536));
        Assert.Equal("127.0.0.1", new SystemProxyEndpoint("127.000.000.001", 7890).Host);
    }

    [Fact]
    public void Windows_enable_value_must_be_exactly_one()
    {
        string hostPort = Endpoint.HostPort;
        var steps = new SystemProxyPlanStep[]
        {
            SystemProxyRegistrySet.ForStringValue(InternetSettingsKey, "ProxyServer", "http=" + hostPort + ";https=" + hostPort + ";socks=" + hostPort),
            SystemProxyRegistrySet.ForStringValue(InternetSettingsKey, "ProxyOverride", "<local>;localhost;127.0.0.1;::1"),
            SystemProxyRegistrySet.ForDWordValue(InternetSettingsKey, "ProxyEnable", 0),
        };
        var plan = new SystemProxyPlan(SystemProxyPlatform.Windows, Endpoint, steps);

        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);

        Assert.False(validation.IsValid);
        Assert.Contains(validation.Issues, issue => issue.Code == SystemProxyPlanIssueCode.EnableRequired);
    }

    [Fact]
    public void Windows_endpoint_mismatch_is_rejected()
    {
        var steps = new SystemProxyPlanStep[]
        {
            SystemProxyRegistrySet.ForStringValue(InternetSettingsKey, "ProxyServer", "http=127.0.0.1:9;https=127.0.0.1:9;socks=127.0.0.1:9"),
            SystemProxyRegistrySet.ForStringValue(InternetSettingsKey, "ProxyOverride", "<local>;localhost;127.0.0.1;::1"),
            SystemProxyRegistrySet.ForDWordValue(InternetSettingsKey, "ProxyEnable", 1),
        };
        var plan = new SystemProxyPlan(SystemProxyPlatform.Windows, Endpoint, steps);

        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);

        Assert.False(validation.IsValid);
        Assert.Contains(validation.Issues, issue => issue.Code == SystemProxyPlanIssueCode.EndpointMismatch);
    }

    [Fact]
    public void Windows_rejects_another_hive_subkey_or_value_name()
    {
        var steps = new SystemProxyPlanStep[]
        {
            SystemProxyRegistrySet.ForStringValue(InternetSettingsKey, "ProxyServer", "http=" + Endpoint.HostPort + ";https=" + Endpoint.HostPort + ";socks=" + Endpoint.HostPort),
            SystemProxyRegistrySet.ForStringValue(InternetSettingsKey, "ProxyOverride", "<local>;localhost;127.0.0.1;::1"),
            SystemProxyRegistrySet.ForDWordValue(InternetSettingsKey, "ProxyEnable", 1),
            SystemProxyRegistrySet.ForStringValue(InternetSettingsKey, "AutoConfigURL", "http://192.0.2.10/proxy.pac"),
        };
        var plan = new SystemProxyPlan(SystemProxyPlatform.Windows, Endpoint, steps);

        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);

        Assert.False(validation.IsValid);
        Assert.Contains(validation.Issues, issue => issue.Code == SystemProxyPlanIssueCode.MissingRequiredSetting
            || issue.Code == SystemProxyPlanIssueCode.EnableMustBeLast
            || issue.Code == SystemProxyPlanIssueCode.UnsupportedSetting
            || issue.Code == SystemProxyPlanIssueCode.InvalidSettingValue);
    }

    [Fact]
    public void Gnome_plan_with_extra_argument_is_rejected()
    {
        SystemProxyPlan good = SystemProxyPlanner.LinuxGnome(Endpoint);
        var steps = good.Steps.ToArray();
        steps[0] = new SystemProxyCommand("gsettings", ["set", "org.gnome.system.proxy", "use-same-proxy", "false", "--evil"]);
        var plan = new SystemProxyPlan(SystemProxyPlatform.LinuxGnome, Endpoint, steps, good.Notes);

        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);

        Assert.False(validation.IsValid);
        Assert.Contains(validation.Issues, issue => issue.Code == SystemProxyPlanIssueCode.InvalidStep);
    }

    [Fact]
    public void Mac_plan_with_dash_service_or_wrong_executable_is_rejected()
    {
        SystemProxyPlan good = SystemProxyPlanner.MacOs(Endpoint, "Wi-Fi");
        var steps = good.Steps.ToArray();
        steps[0] = new SystemProxyCommand("networksetup", ["-setwebproxy", "-Wi-Fi", Endpoint.Host, Endpoint.Port.ToString(CultureInfo.InvariantCulture)]);
        var badService = new SystemProxyPlan(SystemProxyPlatform.MacOs, Endpoint, steps, good.Notes);

        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(badService);
        Assert.False(validation.IsValid);
        Assert.Contains(validation.Issues, issue => issue.Code == SystemProxyPlanIssueCode.InvalidServiceName);

        var badFile = good.Steps.ToArray();
        badFile[0] = new SystemProxyCommand("sh", ["-c", "networksetup -setwebproxy Wi-Fi 127.0.0.1 7890"]);
        SystemProxyPlanValidation fileValidation = SystemProxyPlanValidator.Validate(
            new SystemProxyPlan(SystemProxyPlatform.MacOs, Endpoint, badFile, good.Notes));
        Assert.False(fileValidation.IsValid);
        Assert.Contains(fileValidation.Issues, issue => issue.Code == SystemProxyPlanIssueCode.InvalidStep);
    }

    [Fact]
    public void Environment_plan_must_match_the_loopback_urls()
    {
        SystemProxyPlan good = SystemProxyPlanner.LinuxEnvironment(Endpoint);
        var steps = good.Steps.ToArray();
        steps[0] = new SystemProxyEnvironmentSet("http_proxy", "http://203.0.113.10:7890");
        var plan = new SystemProxyPlan(SystemProxyPlatform.LinuxEnvironment, Endpoint, steps, good.Notes);

        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);

        Assert.False(validation.IsValid);
        Assert.Contains(validation.Issues, issue => issue.Code == SystemProxyPlanIssueCode.EndpointMismatch);
    }
}
