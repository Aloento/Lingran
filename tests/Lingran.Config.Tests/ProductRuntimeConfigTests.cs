using System.Xml.Linq;

namespace Lingran.Config.Tests;

public sealed class ProductRuntimeConfigTests
{
    [Theory]
    [InlineData("Lingran.Cli.csproj")]
    [InlineData("Lingran.ServerHost.csproj")]
    public void Product_executable_runtimeconfig_disables_only_tiered_pgo(string projectFile)
    {
        string path = Path.Combine(AppContext.BaseDirectory, "project-config", projectFile);
        XDocument project = XDocument.Load(path);

        XElement option = Assert.Single(project.Descendants("RuntimeHostConfigurationOption"));
        Assert.Equal("System.Runtime.TieredPGO", (string?)option.Attribute("Include"));
        Assert.Equal("false", (string?)option.Attribute("Value"));
        Assert.Null(option.Attribute("Condition"));
    }
}
