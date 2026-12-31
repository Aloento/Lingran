using System.Text;
using System.Xml;
using System.Xml.Linq;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class MacOsLaunchDaemonDefinitionTests
{
    private static XDocument ParseWithoutDtd(string plist)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null };
        using var reader = XmlReader.Create(new StringReader(plist), settings);
        return XDocument.Load(reader);
    }

    private static string StringValueFor(XDocument document, string key)
    {
        XElement dict = document.Root!.Element("dict")!;
        var elements = dict.Elements().ToArray();
        for (int index = 0; index < elements.Length; index += 2)
        {
            if (elements[index].Name.LocalName == "key" && elements[index].Value == key)
            {
                XElement value = elements[index + 1];
                return value.Name.LocalName switch
                {
                    "string" => value.Value,
                    "integer" => value.Value,
                    "true" => "true",
                    _ => value.ToString(SaveOptions.DisableFormatting),
                };
            }
        }
        throw new Xunit.Sdk.XunitException("Missing plist key " + key);
    }

    [Fact]
    public void ForL3Gateway_renders_a_deterministic_root_launchdaemon_plist_with_validated_arguments()
    {
        const string executable = "/usr/local/libexec/tsubasa/TsubasaSharp.ServerHost";
        const string config = "/Library/Application Support/Tsubasa & Co/server.json";
        const string rootDirectory = "/Library/Application Support/Tsubasa & Co/keys";
        var definition = L3MacOsLaunchDaemonDefinition.ForL3Gateway(
            executable, config, allowExternalCertificateFiles: true, secretFileRoot: rootDirectory);

        byte[] first = definition.RenderPlistBytes();
        byte[] second = definition.RenderPlistBytes();
        Assert.Equal(first, second);
        Assert.NotEqual((byte)0xEF, first[0]);
        string plist = Encoding.UTF8.GetString(first);
        Assert.StartsWith("<?xml version=\"1.0\" encoding=\"utf-8\"?>", plist, StringComparison.Ordinal);
        Assert.Contains("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">", plist, StringComparison.Ordinal);
        Assert.DoesNotContain("\r\n", plist, StringComparison.Ordinal);
        Assert.EndsWith("\n", plist);
        Assert.Equal(L3MacOsLaunchDaemonDefinition.Sha256Hex(first), L3MacOsLaunchDaemonDefinition.Sha256Hex(second));

        XDocument document = ParseWithoutDtd(plist);
        Assert.Equal("plist", document.Root!.Name.LocalName);
        Assert.Equal("com.tsubasasharp.l3-gateway", StringValueFor(document, "Label"));
        XElement array = document.Root!.Element("dict")!.Elements().ToArray()
            .Where((element, index) => index > 0 && element.Name.LocalName == "array").First();
        Assert.Equal(new[] { executable, "serve", "--config", config, "--allow-external-certificate-files", "--secret-file-root", rootDirectory },
            array.Elements("string").Select(static element => element.Value).ToArray());
        Assert.Equal("true", StringValueFor(document, "RunAtLoad"));
        Assert.Equal("true", StringValueFor(document, "KeepAlive"));
        Assert.Equal("System", StringValueFor(document, "LimitLoadToSessionType"));
        Assert.Equal("Standard", StringValueFor(document, "ProcessType"));
        Assert.Equal("10", StringValueFor(document, "ThrottleInterval"));
        Assert.Equal("root", StringValueFor(document, "UserName"));
        Assert.Equal("wheel", StringValueFor(document, "GroupName"));
        Assert.Equal("63", StringValueFor(document, "Umask"));
        Assert.Equal("/Library/Application Support/Tsubasa & Co", StringValueFor(document, "WorkingDirectory"));
        Assert.Equal("/Library/Logs/TsubasaSharp/com.tsubasasharp.l3-gateway.out.log", StringValueFor(document, "StandardOutPath"));
        Assert.Equal("/Library/Logs/TsubasaSharp/com.tsubasasharp.l3-gateway.err.log", StringValueFor(document, "StandardErrorPath"));
        Assert.Contains("DOTNET_EnableDiagnostics", plist, StringComparison.Ordinal);
        Assert.Contains("<string>0</string>", plist, StringComparison.Ordinal);
        Assert.DoesNotContain("<string>&lt;server&gt;</string>", plist, StringComparison.Ordinal);
    }

    [Fact]
    public void ForL3Gateway_xml_escapes_strings_and_roundtrips_them()
    {
        var definition = L3MacOsLaunchDaemonDefinition.ForL3Gateway(
            "/usr/local/bin/tsubasa-host", "/Library/Application Support/A&B/server<1>.json");
        string plist = definition.RenderPlist();
        Assert.Contains("/Library/Application Support/A&amp;B/server&lt;1&gt;.json", plist, StringComparison.Ordinal);
        XDocument document = ParseWithoutDtd(plist);
        XElement array = document.Root!.Element("dict")!.Elements().First(static element => element.Name.LocalName == "array");
        Assert.Contains("/Library/Application Support/A&B/server<1>.json", array.Elements("string").Select(static element => element.Value));
    }

    [Theory]
    [InlineData("Bad")]
    [InlineData("com")]
    [InlineData("com..tsubasa")]
    [InlineData("com.tsubasasharp.l3-gateway.")]
    [InlineData("com.tsubasasharp.l3_gateway")]
    [InlineData("com.tsubasasharp.-gateway")]
    public void Invalid_labels_are_rejected(string label)
    {
        var layout = new L3MacOsLaunchDaemonLayout { Label = label };
        Assert.Throws<ArgumentException>(() => layout.Validate());
    }

    [Theory]
    [InlineData("relative/config.json")]
    [InlineData("/tmp/../config.json")]
    [InlineData("/tmp//config.json")]
    [InlineData("/tmp/config.json/")]
    [InlineData("/")]
    [InlineData("/tmp/bad\npath.json")]
    [InlineData("C:\\Mac\\config.json")]
    public void Non_canonical_mac_paths_are_rejected(string path)
    {
        Assert.Throws<ArgumentException>(() => L3MacOsLaunchDaemonDefinition.ForL3Gateway("/usr/local/bin/host", path));
    }

    [Fact]
    public void Definition_rejects_missing_or_relative_program_and_invalid_working_directory()
    {
        Assert.Throws<ArgumentException>(() => new L3MacOsLaunchDaemonDefinition { ProgramArguments = [] }.Validate());
        Assert.Throws<ArgumentException>(() => new L3MacOsLaunchDaemonDefinition { ProgramArguments = ["host"] }.Validate());
        Assert.Throws<ArgumentException>(() => new L3MacOsLaunchDaemonDefinition
        {
            ProgramArguments = ["/usr/local/bin/host"],
            WorkingDirectory = "relative",
        }.Validate());
        new L3MacOsLaunchDaemonDefinition
        {
            ProgramArguments = ["/bin/sleep", "30"],
            WorkingDirectory = "/",
        }.Validate();
    }
}
