namespace Lingran.L3.Hosts;

/// <summary>Stable failure code for the client TUN host. Messages never contain credentials.</summary>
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
