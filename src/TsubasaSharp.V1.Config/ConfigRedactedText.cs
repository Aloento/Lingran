namespace TsubasaSharp.V1.Config;

/// <summary>Builds log-safe text for configuration models without resolving secrets.</summary>
internal static class ConfigRedactedText
{
    public static string ForServer(ServerConfig config)
    {
        try
        {
            return ConfigJsonWriter.WriteServer(config, redacted: true);
        }
        catch (Exception)
        {
            return "TsubasaSharp.V1.Config.ServerConfig { redacted = true }";
        }
    }

    public static string ForClient(ClientConfig config)
    {
        try
        {
            return ConfigJsonWriter.WriteClient(config, redacted: true);
        }
        catch (Exception)
        {
            return "TsubasaSharp.V1.Config.ClientConfig { redacted = true }";
        }
    }
}
