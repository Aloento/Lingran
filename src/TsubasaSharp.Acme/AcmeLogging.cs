namespace TsubasaSharp.Acme;

public enum AcmeLogLevel
{
    Debug,
    Information,
    Warning,
    Error,
}

/// <summary>
/// Sink for protocol-level progress. ACME operators must never pass private keys, key
/// authorization values, JWS payloads or account key material to this interface; the
/// library only emits synthetic-safe fields such as domain names, URLs, statuses and delays.
/// </summary>
public interface IAcmeLogger
{
    void Log(AcmeLogLevel level, string eventName, string message);
}

public sealed class NullAcmeLogger : IAcmeLogger
{
    public static readonly NullAcmeLogger Instance = new();

    private NullAcmeLogger()
    {
    }

    public void Log(AcmeLogLevel level, string eventName, string message)
    {
    }
}

internal static class AcmeLoggerExtensions
{
    public static void Debug(this IAcmeLogger logger, string eventName, string message) =>
        logger.Log(AcmeLogLevel.Debug, eventName, message);

    public static void Information(this IAcmeLogger logger, string eventName, string message) =>
        logger.Log(AcmeLogLevel.Information, eventName, message);

    public static void Warning(this IAcmeLogger logger, string eventName, string message) =>
        logger.Log(AcmeLogLevel.Warning, eventName, message);

    public static void Error(this IAcmeLogger logger, string eventName, string message) =>
        logger.Log(AcmeLogLevel.Error, eventName, message);
}
