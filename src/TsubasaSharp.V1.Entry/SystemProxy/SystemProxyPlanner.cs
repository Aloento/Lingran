using System.Globalization;

namespace TsubasaSharp.V1.Entry.SystemProxy;

/// <summary>
/// Creates platform-specific system-proxy plans. Every method is pure: it performs no registry,
/// environment, process or network access and returns data for the host to review and apply.
/// </summary>
public static class SystemProxyPlanner
{
    private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string LoopbackBypass = "<local>;localhost;127.0.0.1;::1";
    private const string EnvironmentBypass = "localhost,127.0.0.1,::1";

    /// <summary>Plans per-user Windows Internet Settings values (HKCU) for the mixed entry.</summary>
    public static SystemProxyPlan Windows(SystemProxyEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        string hostPort = endpoint.HostPort;
        string proxyServer = "http=" + hostPort + ";https=" + hostPort + ";socks=" + hostPort;
        var steps = new SystemProxyPlanStep[]
        {
            SystemProxyRegistrySet.ForStringValue(InternetSettingsKey, "ProxyServer", proxyServer),
            SystemProxyRegistrySet.ForStringValue(InternetSettingsKey, "ProxyOverride", LoopbackBypass),
            SystemProxyRegistrySet.ForDWordValue(InternetSettingsKey, "ProxyEnable", 1),
        };

        string[] notes =
        [
            "Applies to the current user's WinINet/WinHTTP settings; policy-managed installations can override them.",
            "Restart affected applications or refresh WinINet settings after applying the registry values.",
            "The http and https entries use HTTP CONNECT only; plain absolute-form HTTP requests are rejected by the entry, not sent directly.",
        ];
        return new SystemProxyPlan(SystemProxyPlatform.Windows, endpoint, steps, notes);
    }

    /// <summary>Plans proxy environment variables for a Linux user session or its child processes.</summary>
    public static SystemProxyPlan LinuxEnvironment(SystemProxyEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        var steps = new SystemProxyPlanStep[]
        {
            new SystemProxyEnvironmentSet("http_proxy", endpoint.HttpProxyUrl),
            new SystemProxyEnvironmentSet("https_proxy", endpoint.HttpProxyUrl),
            new SystemProxyEnvironmentSet("all_proxy", endpoint.Socks5ProxyUrl),
            new SystemProxyEnvironmentSet("no_proxy", EnvironmentBypass),
        };

        string[] notes =
        [
            "These values affect only processes started with this environment; the plan does not mutate the current process.",
            "all_proxy uses socks5h so destination names are resolved through the SOCKS5 entry, not locally.",
            "Applications that read http_proxy use HTTP CONNECT; the entry rejects plain absolute-form HTTP proxy requests instead of falling back to a direct connection.",
        ];
        return new SystemProxyPlan(SystemProxyPlatform.LinuxEnvironment, endpoint, steps, notes);
    }

    /// <summary>Plans GNOME desktop proxy settings as gsettings command steps.</summary>
    public static SystemProxyPlan LinuxGnome(SystemProxyEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        string port = endpoint.Port.ToString(CultureInfo.InvariantCulture);
        var steps = new List<SystemProxyPlanStep>();

        void Add(params string[] arguments) => steps.Add(new SystemProxyCommand("gsettings", arguments));

        Add("set", "org.gnome.system.proxy", "use-same-proxy", "false");
        Add("set", "org.gnome.system.proxy.http", "host", endpoint.Host);
        Add("set", "org.gnome.system.proxy.http", "port", port);
        Add("set", "org.gnome.system.proxy.https", "host", endpoint.Host);
        Add("set", "org.gnome.system.proxy.https", "port", port);
        Add("set", "org.gnome.system.proxy.socks", "host", endpoint.Host);
        Add("set", "org.gnome.system.proxy.socks", "port", port);
        Add("set", "org.gnome.system.proxy", "ignore-hosts", "['localhost', '127.0.0.0/8', '::1']");
        Add("set", "org.gnome.system.proxy", "mode", "manual");

        string[] notes =
        [
            "Applies to GNOME sessions that store proxy configuration in dconf; other desktops need their own integration or the environment plan.",
            "The gsettings host and port values configure HTTP, HTTPS and SOCKS to use the same local mixed entry; SOCKS sides resolve names through the entry.",
            "The HTTP entries use CONNECT only; plain absolute-form HTTP requests are rejected by the entry, not sent directly.",
        ];
        return new SystemProxyPlan(SystemProxyPlatform.LinuxGnome, endpoint, steps, notes);
    }

    /// <summary>Plans macOS network service proxy settings as networksetup command steps.</summary>
    /// <param name="endpoint">The local loopback entry endpoint.</param>
    /// <param name="networkService">The exact network service name shown by networksetup, for example Wi-Fi.</param>
    public static SystemProxyPlan MacOs(SystemProxyEndpoint endpoint, string networkService)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(networkService);
        if (networkService.Any(char.IsControl))
            throw new ArgumentException("A network service name cannot contain control characters.", nameof(networkService));

        string port = endpoint.Port.ToString(CultureInfo.InvariantCulture);
        var steps = new List<SystemProxyPlanStep>();

        void Add(params string[] arguments) => steps.Add(new SystemProxyCommand("networksetup", arguments));

        Add("-setwebproxy", networkService, endpoint.Host, port);
        Add("-setsecurewebproxy", networkService, endpoint.Host, port);
        Add("-setsocksfirewallproxy", networkService, endpoint.Host, port);
        Add("-setproxybypassdomains", networkService, "localhost", "127.0.0.1", "::1");
        Add("-setwebproxystate", networkService, "on");
        Add("-setsecurewebproxystate", networkService, "on");
        Add("-setsocksfirewallproxystate", networkService, "on");

        string[] notes =
        [
            "Requires macOS and typically administrator privileges. networkService must match one of the services listed by networksetup -listallnetworkservices.",
            "The HTTP and HTTPS proxies use CONNECT only; plain absolute-form HTTP requests are rejected by the entry, not sent directly.",
            "The plan does not capture the previous settings; save them before applying if you need a rollback path.",
        ];
        return new SystemProxyPlan(SystemProxyPlatform.MacOs, endpoint, steps, notes);
    }
}
