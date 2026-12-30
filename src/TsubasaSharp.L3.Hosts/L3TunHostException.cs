namespace TsubasaSharp.L3.Hosts;

/// <summary>Stable failure code for the client QUIC-L3/1 TUN host. Messages never contain bearer tokens.</summary>
public class L3TunHostException : Exception
{
    public L3TunHostException(string code, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        if (string.IsNullOrWhiteSpace(code)) throw new ArgumentException("A failure code is required.", nameof(code));
        Code = code;
    }

    public string Code { get; }
}

/// <summary>
/// Thrown when <see cref="L3TunHost.StartAsync"/> failed and could not complete cleanup. The retained host is
/// still live and owns the open TUN/platform/journal; callers must either call
/// <see cref="L3TunHost.StopAsync"/> on <see cref="RetainedHost"/> (retrying rollback/disposal) or hand it to
/// their recovery path. No bearer material is included in the message.
/// </summary>
public sealed class L3TunHostStartException : L3TunHostException
{
    public L3TunHostStartException(string code, string message, L3TunHost retainedHost, Exception? innerException = null)
        : base(code, message, innerException)
    {
        RetainedHost = retainedHost ?? throw new ArgumentNullException(nameof(retainedHost));
    }

    /// <summary>Live host whose rollback/disposal did not complete; call <see cref="L3TunHost.StopAsync"/> to retry.</summary>
    public L3TunHost RetainedHost { get; }
}
