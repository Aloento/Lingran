namespace TsubasaSharp.V1.RuleSets.Update;

/// <summary>
/// The fixed, closed catalog of rule sets an update must contain. A manifest cannot add,
/// remove or rename a set, and the catalog never comes from the network.
/// </summary>
public static class RuleSetCatalog
{
    private static readonly string[] AllSetIds =
    [
        "airlane-cn",
        "airlane-ads",
        "airlane-gfw",
        "airlane-google",
        "airlane-microsoft",
        "airlane-apple",
        "airlane-ai",
        "airlane-streaming",
        "airlane-gaming",
        "airlane-social",
        "airlane-dev",
        "airlane-private",
        "airlane-iran",
        "airlane-iran-blocked",
        "airlane-russia",
        "airlane-ru-blocked",
    ];

    public static ReadOnlySpan<string> SetIds => AllSetIds;

    public const int ExpectedSetCount = 16;

    public static bool IsExpected(string id)
    {
        foreach (string expected in SetIds)
        {
            if (string.Equals(expected, id, StringComparison.Ordinal)) return true;
        }

        return false;
    }

    public static string FileNameFor(string id) => id + ".srs";
}
