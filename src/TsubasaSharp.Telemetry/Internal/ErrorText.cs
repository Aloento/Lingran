namespace TsubasaSharp.Telemetry.Internal;

/// <summary>Normalizes messages that leave the library through an error channel.</summary>
internal static class ErrorText
{
    /// <summary>Collapses control characters into spaces, removes runs of spaces and truncates to a fixed length.</summary>
    public static string SingleLine(string? message, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(message)) return "";
        var characters = new char[Math.Min(message.Length, maxLength)];
        int length = 0;
        foreach (char c in message)
        {
            if (length == maxLength) break;
            char next = char.IsControl(c) ? ' ' : c;
            if (next == ' ' && length > 0 && characters[length - 1] == ' ') continue;
            characters[length++] = next;
        }
        return new string(characters, 0, length).Trim();
    }
}
