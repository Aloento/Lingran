using System.Text;

namespace TsubasaSharp.Look;

/// <summary>
/// Ticket and token sizes a browser presents when it has visited a site before.
/// Google names carry a ticket that grows with the name and a non-empty QUIC
/// token; other names use the captured common lengths. Content is opaque random.
/// </summary>
public static class QuicLookTickets
{
    private static readonly string[] GoogleSuffixes =
    [
        "google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com",
    ];

    /// <summary>Lengths of the ticket and QUIC token a returning browser presents for a site.</summary>
    public static (int TicketLength, int TokenLength) GivenBefore(string serverName, bool tcp = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serverName);
        string name = serverName.ToLowerInvariant();
        foreach (string suffix in GoogleSuffixes)
        {
            if (name == suffix || name.EndsWith("." + suffix, StringComparison.Ordinal))
                return (tcp ? 393 + Encoding.ASCII.GetByteCount(name) : 416 + Encoding.ASCII.GetByteCount(name), tcp ? 0 : 70);
        }
        return (192, 0);
    }

    /// <summary>Creates opaque random ticket bytes of the returning-browser length.</summary>
    public static byte[] CreateTicket(string serverName, ILookRandom? random = null, bool tcp = false)
    {
        int length = GivenBefore(serverName, tcp).TicketLength;
        byte[] ticket = new byte[length];
        (random ?? SystemLookRandom.Shared).Fill(ticket);
        return ticket;
    }

    /// <summary>Creates opaque random QUIC Initial token bytes of the returning-browser length.</summary>
    public static byte[] CreateToken(string serverName, ILookRandom? random = null)
    {
        int length = GivenBefore(serverName).TokenLength;
        byte[] token = new byte[length];
        if (length > 0) (random ?? SystemLookRandom.Shared).Fill(token);
        return token;
    }
}
