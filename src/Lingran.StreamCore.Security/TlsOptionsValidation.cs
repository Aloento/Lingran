namespace Lingran.StreamCore.Security;

internal static class TlsOptionsValidation
{
    private static readonly TimeSpan MaximumTimeout = TimeSpan.FromDays(1);

    public static void ValidateTimeout(TimeSpan timeout, string name)
    {
        if (timeout <= TimeSpan.Zero || timeout > MaximumTimeout)
        {
            throw new ArgumentOutOfRangeException(name, timeout, name + " must be greater than zero and at most one day.");
        }
    }
}