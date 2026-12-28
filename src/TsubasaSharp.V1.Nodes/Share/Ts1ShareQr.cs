using TsubasaSharp.Qr;

namespace TsubasaSharp.V1.Nodes;

/// <summary>Renders a TS1 share URI with the retained TsubasaSharp.Qr encoder. Rendered output is secret material.</summary>
public static class Ts1ShareQr
{
    /// <summary>Renders a terminal QR symbol for a share URI.</summary>
    public static string RenderTerminal(Ts1ShareUri uri, TerminalQrStyle style = TerminalQrStyle.AnsiBlackOnWhite)
    {
        ArgumentNullException.ThrowIfNull(uri);
        return QrCodeRenderer.RenderTerminal(uri.RevealUri(), style);
    }

    /// <summary>Renders a PNG QR symbol for a share URI.</summary>
    public static byte[] RenderPng(Ts1ShareUri uri, int pixelsPerModule = QrCodeRenderer.DefaultPixelsPerModule)
    {
        ArgumentNullException.ThrowIfNull(uri);
        return QrCodeRenderer.RenderPng(uri.RevealUri(), pixelsPerModule);
    }

    /// <summary>Saves a QR PNG for a share URI. The caller is responsible for writing it to a private, access-controlled location.</summary>
    public static void SavePng(Ts1ShareUri uri, string filePath, int pixelsPerModule = QrCodeRenderer.DefaultPixelsPerModule)
    {
        ArgumentNullException.ThrowIfNull(uri);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        QrCodeRenderer.SavePng(uri.RevealUri(), filePath, pixelsPerModule);
    }
}
