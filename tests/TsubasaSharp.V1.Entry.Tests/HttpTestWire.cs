using System.Text;

namespace TsubasaSharp.V1.Entry.Tests;

internal static class HttpTestWire
{
    public static byte[] Request(string requestLine, params string[] headerLines)
    {
        var text = new StringBuilder();
        text.Append(requestLine).Append("\r\n");
        foreach (string line in headerLines)
            text.Append(line).Append("\r\n");
        text.Append("\r\n");
        return Encoding.ASCII.GetBytes(text.ToString());
    }

    public static byte[] Connect(string authority, params string[] additionalHeaderLines)
    {
        var headerLines = new List<string> { "Host: " + authority };
        headerLines.AddRange(additionalHeaderLines);
        return Request("CONNECT " + authority + " HTTP/1.1", [.. headerLines]);
    }

    public static string BasicHeader(string headerName, string userName, string proof)
        => headerName + ": Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(userName + ":" + proof));
}