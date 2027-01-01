using System.Xml.Linq;
using Xunit;

namespace Lingran.Mobile.Core.Tests;

public sealed class MobileBrandIdentityTests
{
    private static readonly string Root = FindRepoRoot();

    [Fact]
    public void Project_metadata_matches_the_lingran_brand()
    {
        AssertProject("Lingran.Mobile.Core", "Lingran.Mobile.Core", applicationId: null, applicationTitle: null);
        AssertProject("Lingran.Mobile.iOS.Core", "Lingran.Mobile.iOS.Core", applicationId: null, applicationTitle: null);
        AssertProject("Lingran.Mobile.Android", "Lingran.Mobile.Android", "to.aloen.lingran", "Lingran");
        AssertProject("Lingran.Mobile.iOS", "Lingran.Mobile.iOS", "to.aloen.lingran", "Lingran");
        AssertProject("Lingran.Mobile.iOS.Tunnel", "Lingran.Mobile.iOS.Tunnel", "to.aloen.lingran.tunnel", applicationTitle: null);

        string solution = Read("Lingran.Mobile.slnx");
        foreach (string project in new[]
        {
            "src/Lingran.Mobile.Core/Lingran.Mobile.Core.csproj",
            "src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj",
            "src/Lingran.Mobile.iOS.Core/Lingran.Mobile.iOS.Core.csproj",
            "src/Lingran.Mobile.iOS.Tunnel/Lingran.Mobile.iOS.Tunnel.csproj",
            "src/Lingran.Mobile.iOS/Lingran.Mobile.iOS.csproj",
            "tests/Lingran.Mobile.Core.Tests/Lingran.Mobile.Core.Tests.csproj",
            "tests/Lingran.Mobile.iOS.Tests/Lingran.Mobile.iOS.Tests.csproj",
        })
        {
            Assert.Contains($"<Project Path=\"{project}\" />", solution);
        }
    }

    [Fact]
    public void Android_manifest_service_and_notification_use_lingran_identities()
    {
        XDocument manifest = Xml("src/Lingran.Mobile.Android/Properties/AndroidManifest.xml");
        XNamespace android = "http://schemas.android.com/apk/res/android";
        XElement application = manifest.Root!.Element("application")!;
        Assert.Equal("Lingran", application.Attribute(android + "label")?.Value);

        // Android 14+ requires the specialUse subtype as a <property> child; a <meta-data>
        // element is not accepted. The hand-written service replaces the [Service]-generated
        // element, so every VPN/FGS attribute and the VpnService action must stay explicit.
        XElement serviceElement = Assert.IsType<XElement>(application.Element("service"));
        Assert.Equal("to.aloen.lingran.LingranVpnService", serviceElement.Attribute(android + "name")?.Value);
        Assert.Equal("false", serviceElement.Attribute(android + "exported")?.Value);
        Assert.Equal("android.permission.BIND_VPN_SERVICE", serviceElement.Attribute(android + "permission")?.Value);
        Assert.Equal("specialUse", serviceElement.Attribute(android + "foregroundServiceType")?.Value);
        XElement action = Assert.IsType<XElement>(serviceElement.Element("intent-filter")?.Element("action"));
        Assert.Equal("android.net.VpnService", action.Attribute(android + "name")?.Value);
        XElement property = Assert.IsType<XElement>(serviceElement.Element("property"));
        Assert.Equal("android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE", property.Attribute(android + "name")?.Value);
        Assert.StartsWith("Lingran ", property.Attribute(android + "value")?.Value, StringComparison.Ordinal);
        Assert.Null(serviceElement.Element("meta-data"));

        string service = Read("src/Lingran.Mobile.Android/Platforms/Android/LingranVpnService.cs");
        Assert.DoesNotContain("[MetaData(", service, StringComparison.Ordinal);
        Assert.Contains("Name = \"to.aloen.lingran.LingranVpnService\"", service);
        Assert.Contains("public sealed class LingranVpnService : VpnService", service);
        Assert.Contains("ActionStart = \"to.aloen.lingran.action.START_VPN\"", service);
        Assert.Contains("ActionStop = \"to.aloen.lingran.action.STOP_VPN\"", service);
        Assert.Contains("NotificationChannelId = \"lingran.vpn\"", service);
        Assert.Contains("LingranVpnHost.Client", service);
        Assert.Contains("\"Lingran VPN\"", service);
        Assert.Contains("SetContentTitle(\"Lingran\")", service);

        string activity = Read("src/Lingran.Mobile.Android/MainActivity.cs");
        Assert.Contains("Label = \"Lingran\"", activity);
        Assert.Contains("typeof(LingranVpnService)", activity);
        Assert.Contains("LingranVpnService.ActionStart", activity);
        Assert.Contains("public static class LingranVpnHost", Read("src/Lingran.Mobile.Android/Platforms/Android/LingranVpnHost.cs"));

        string appXaml = Read("src/Lingran.Mobile.Android/App.axaml");
        Assert.Contains("x:Class=\"Lingran.Mobile.Android.App\"", appXaml);
        Assert.Contains("avares://Lingran.Mobile.Android/Styles/MobileStyles.axaml", appXaml);
        string view = Read("src/Lingran.Mobile.Android/Views/MobileShellView.axaml");
        Assert.Contains("xmlns:app=\"using:Lingran.Mobile.Android\"", view);
        Assert.Contains("x:Class=\"Lingran.Mobile.Android.Views.MobileShellView\"", view);
    }

    [Fact]
    public void Ios_plists_entitlements_and_provider_classes_agree()
    {
        XDocument appInfo = Xml("src/Lingran.Mobile.iOS/Info.plist");
        Assert.Equal("Lingran", PlistString(appInfo, "CFBundleDisplayName"));
        Assert.Equal("Lingran", PlistString(appInfo, "CFBundleName"));
        Assert.Equal("to.aloen.lingran", PlistString(appInfo, "CFBundleIdentifier"));
        // CompileAppManifest only fills CFBundleExecutable when the source plist omits it;
        // shipping a literal $(Executable) placeholder makes simctl reject the app bundle.
        Assert.DoesNotContain("CFBundleExecutable", Read("src/Lingran.Mobile.iOS/Info.plist"), StringComparison.Ordinal);

        XDocument tunnelInfo = Xml("src/Lingran.Mobile.iOS.Tunnel/Info.plist");
        Assert.Equal("Lingran Tunnel", PlistString(tunnelInfo, "CFBundleDisplayName"));
        Assert.Equal("LingranTunnel", PlistString(tunnelInfo, "CFBundleName"));
        Assert.Equal("to.aloen.lingran.tunnel", PlistString(tunnelInfo, "CFBundleIdentifier"));
        Assert.Equal("com.apple.networkextension.packet-tunnel", PlistString(tunnelInfo, "NSExtensionPointIdentifier", "NSExtension"));
        Assert.Equal("LingranTunnelProvider", PlistString(tunnelInfo, "NSExtensionPrincipalClass", "NSExtension"));
        Assert.DoesNotContain("CFBundleExecutable", Read("src/Lingran.Mobile.iOS.Tunnel/Info.plist"), StringComparison.Ordinal);

        foreach (string path in new[] { "src/Lingran.Mobile.iOS/Entitlements.plist", "src/Lingran.Mobile.iOS.Tunnel/Entitlements.plist" })
        {
            XDocument entitlements = Xml(path);
            string[] extensions = PlistArray(entitlements, "com.apple.developer.networking.networkextension");
            Assert.Single(extensions);
            Assert.Equal("packet-tunnel-provider", extensions[0]);
            string[] groups = PlistArray(entitlements, "com.apple.security.application-groups");
            Assert.Single(groups);
            Assert.Equal("group.to.aloen.lingran", groups[0]);
        }

        Assert.Contains("public const string Identifier = \"group.to.aloen.lingran\"", Read("src/Lingran.Mobile.iOS.Core/IosL3AppGroup.cs"));
        string controller = Read("src/Lingran.Mobile.iOS/Platforms/Ios/IosVpnProviderController.cs");
        Assert.Contains("ProviderBundleIdentifier = \"to.aloen.lingran.tunnel\"", controller);
        Assert.Contains("IosTunnelBypassGuard.ForCapture(capture)", controller);
        Assert.Contains("protocol.IncludeAllNetworks = bypassGuard.IncludeAllNetworks", controller);
        Assert.Contains("public static class LingranVpnHost", Read("src/Lingran.Mobile.iOS/Platforms/Ios/LingranVpnHost.cs"));

        string provider = Read("src/Lingran.Mobile.iOS.Tunnel/LingranTunnelProvider.cs");
        Assert.Contains("[Register(\"LingranTunnelProvider\")]", provider);
        Assert.Contains("public sealed class LingranTunnelProvider : NEPacketTunnelProvider", provider);
        Assert.Contains("ErrorDomain = \"to.aloen.lingran.tunnel\"", provider);

        string appDelegate = Read("src/Lingran.Mobile.iOS/AppDelegate.cs");
        Assert.Contains("[Register(\"AppDelegate\")]", appDelegate);
        Assert.Contains("AvaloniaAppDelegate<App>", appDelegate);
        string appXaml = Read("src/Lingran.Mobile.iOS/App.axaml");
        Assert.Contains("x:Class=\"Lingran.Mobile.iOS.App\"", appXaml);
        Assert.Contains("avares://Lingran.Mobile.iOS/Styles/MobileStyles.axaml", appXaml);
        string view = Read("src/Lingran.Mobile.iOS/Views/IosShellView.axaml");
        Assert.Contains("xmlns:app=\"using:Lingran.Mobile.iOS\"", view);
        Assert.Contains("x:Class=\"Lingran.Mobile.iOS.Views.IosShellView\"", view);

        string ci = Read(".github/workflows/ci.yml");
        Assert.Contains("to.aloen.lingran-Signed.apk", ci);
        Assert.Contains("to.aloen.lingran.tunnel", ci);
        Assert.Contains("LingranTunnelProvider", ci);
        Assert.Contains("test \"$app_exec\" = \"Lingran.Mobile.iOS\"", ci);
        Assert.Contains("test \"$appex_exec\" = \"Lingran.Mobile.iOS.Tunnel\"", ci);
        string packaging = Read("packaging/release/package_mobile.py");
        Assert.Contains("Lingran.Mobile.iOS.Tunnel.appex", packaging);
    }

    [Fact]
    public void Mobile_brand_scope_contains_no_legacy_project_name()
    {
        const string LegacyBrand = "tsubasa";
        foreach (string file in MobileBrandFiles())
        {
            string relative = Path.GetRelativePath(Root, file);
            Assert.DoesNotContain(LegacyBrand, relative, StringComparison.OrdinalIgnoreCase);
            string text = File.ReadAllText(file);
            Assert.DoesNotContain(LegacyBrand, text, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static void AssertProject(string directory, string name, string? applicationId, string? applicationTitle)
    {
        XDocument project = Xml($"src/{directory}/{directory}.csproj");
        Assert.Equal(name, Property(project, "RootNamespace"));
        Assert.Equal(name, Property(project, "AssemblyName"));
        if (applicationId is not null) Assert.Equal(applicationId, Property(project, "ApplicationId"));
        if (applicationTitle is not null) Assert.Equal(applicationTitle, Property(project, "ApplicationTitle"));
    }

    private static string FindRepoRoot()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);
        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "Lingran.Mobile.slnx"))) return directory.FullName;
            directory = directory.Parent;
        }
        throw new DirectoryNotFoundException("Repository root (Lingran.Mobile.slnx) was not found above the test output directory.");
    }

    private static string Read(string relativePath) =>
        File.ReadAllText(Path.Combine(Root, relativePath.Replace('/', Path.DirectorySeparatorChar)));

    private static XDocument Xml(string relativePath) => XDocument.Parse(Read(relativePath));

    private static string Property(XDocument project, string name) =>
        project.Root!.Elements("PropertyGroup").Elements(name).Single().Value.Trim();

    private static string PlistString(XDocument plist, string key, string? scopeKey = null)
    {
        XElement dict = plist.Root!.Element("dict")!;
        XElement element = scopeKey is null ? PlistElement(dict, key) : PlistElement(PlistElement(dict, scopeKey), key);
        return element.Value;
    }

    private static string[] PlistArray(XDocument plist, string key) =>
        [.. PlistElement(plist.Root!.Element("dict")!, key).Elements("string").Select(static element => element.Value)];

    private static XElement PlistElement(XElement dict, string key)
    {
        bool matchedKey = false;
        foreach (XElement element in dict.Elements())
        {
            if (!matchedKey)
            {
                if (element.Name.LocalName == "key" && element.Value == key) matchedKey = true;
                continue;
            }
            return element;
        }
        throw new InvalidOperationException($"Plist key '{key}' was not found.");
    }

    private static IEnumerable<string> MobileBrandFiles()
    {
        string[] directories =
        [
            "src/Lingran.Mobile.Core", "src/Lingran.Mobile.Android", "src/Lingran.Mobile.iOS",
            "src/Lingran.Mobile.iOS.Core", "src/Lingran.Mobile.iOS.Tunnel",
            "tests/Lingran.Mobile.Core.Tests", "tests/Lingran.Mobile.iOS.Tests",
        ];
        foreach (string directory in directories)
        {
            foreach (string file in Directory.EnumerateFiles(Path.Combine(Root, directory), "*", SearchOption.AllDirectories))
            {
                string relative = Path.GetRelativePath(Root, file);
                string[] segments = relative.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
                if (segments.Any(static segment => segment is "bin" or "obj")) continue;
                if (Path.GetFileName(file) == "MobileBrandIdentityTests.cs") continue;
                yield return file;
            }
        }
        foreach (string file in new[]
        {
            "Lingran.Mobile.slnx",
            "docs/en/android-client.md", "docs/en/ios-client.md",
            "docs/zh-CN/android-client.md", "docs/zh-CN/ios-client.md",
            "packaging/release/package_mobile.py", "packaging/release/test_release.py",
            ".github/workflows/ci.yml",
        })
        {
            yield return Path.Combine(Root, file.Replace('/', Path.DirectorySeparatorChar));
        }
    }
}
