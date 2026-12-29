using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TsubasaSharp.QuicStreams;

namespace TsubasaSharp.Desktop.Runtime;

/// <summary>Result of loading an explicitly supplied PEM certificate trust bundle.</summary>
internal sealed record DesktopTrustRootLoadResult(DesktopTrustRootStore? Roots, IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics)
{
    internal bool IsValid => Diagnostics.Count == 0;
}

/// <summary>
/// Owns the operator-supplied public CA anchors passed to the QUIC-STREAM/1 composer unchanged.
/// The anchors replace platform trust for the owned QUIC connection; hostname checks and TLS 1.3 stay enforced.
/// No private-key PEM blocks or arbitrary text are accepted from the trust file.
/// </summary>
internal sealed class DesktopTrustRootStore : IDisposable
{
    internal const int MaxFileBytes = 1024 * 1024;
    internal const string UnreadableCode = "desktop_runtime.trust_root_unreadable";
    internal const string TooLargeCode = "desktop_runtime.trust_root_too_large";
    internal const string InvalidCode = "desktop_runtime.trust_root_invalid";
    internal const string DnsUnreadableCode = "desktop_runtime.dns_trust_root_unreadable";
    internal const string DnsTooLargeCode = "desktop_runtime.dns_trust_root_too_large";
    internal const string DnsInvalidCode = "desktop_runtime.dns_trust_root_invalid";
    private const string DiagnosticPath = "$";
    private const string InvalidMessage =
        "The trust root must be a UTF-8 PEM file containing only CERTIFICATE blocks with valid certificates (1 to 64).";

    private X509Certificate2[]? _certificates;

    private DesktopTrustRootStore(X509Certificate2[] certificates)
    {
        _certificates = certificates;
    }

    internal int Count => Certificates.Count;

    internal IReadOnlyList<X509Certificate2> Certificates =>
        _certificates ?? throw new ObjectDisposedException(nameof(DesktopTrustRootStore));

    internal static DesktopTrustRootLoadResult Load(string path) =>
        LoadCore(path, UnreadableCode, TooLargeCode, InvalidCode);

    internal static DesktopTrustRootLoadResult LoadDns(string path) =>
        LoadCore(path, DnsUnreadableCode, DnsTooLargeCode, DnsInvalidCode);

    private static DesktopTrustRootLoadResult LoadCore(string path, string unreadableCode, string tooLargeCode, string invalidCode)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        byte[] content;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                bufferSize: 4096, FileOptions.SequentialScan);
            if (stream.Length > MaxFileBytes)
                return Fail(tooLargeCode, "The trust-root file exceeds the 1 MiB limit.");
            content = new byte[MaxFileBytes + 1];
            int total = 0;
            while (total < content.Length)
            {
                int read = stream.Read(content, total, content.Length - total);
                if (read == 0)
                    break;
                total += read;
            }
            if (total > MaxFileBytes)
                return Fail(tooLargeCode, "The trust-root file exceeds the 1 MiB limit.");
            Array.Resize(ref content, total);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException)
        {
            return Fail(unreadableCode, "The trust-root file could not be opened or read.");
        }

        string text;
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(content);
        }
        catch (DecoderFallbackException)
        {
            return Fail(invalidCode, InvalidMessage);
        }

        // PemEncoding.ImportFromPem does not treat a UTF-8 preamble as whitespace, so remove it
        // before both the strict block count and the actual import. The same bundle may be supplied
        // by editors that emit a BOM.
        if (text.Length > 0 && text[0] == '\uFEFF')
            text = text[1..];

        if (!TryCountCertificateBlocks(text.AsSpan(), out int count))
            return Fail(invalidCode, InvalidMessage);

        var collection = new X509Certificate2Collection();
        try
        {
            collection.ImportFromPem(text.AsSpan());
            if (collection.Count != count)
                return Fail(invalidCode, InvalidMessage);
            X509Certificate2[] certificates = collection.Cast<X509Certificate2>().ToArray();
            collection.Clear();
            return new DesktopTrustRootLoadResult(new DesktopTrustRootStore(certificates), []);
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            return Fail(invalidCode, InvalidMessage);
        }
        finally
        {
            foreach (X509Certificate2 certificate in collection)
                certificate.Dispose();
        }
    }

    public void Dispose()
    {
        X509Certificate2[]? certificates = Interlocked.Exchange(ref _certificates, null);
        if (certificates is null)
            return;
        foreach (X509Certificate2 certificate in certificates)
            certificate.Dispose();
    }

    private static bool TryCountCertificateBlocks(ReadOnlySpan<char> text, out int count)
    {
        count = 0;
        if (!text.IsEmpty && text[0] == '\uFEFF')
            text = text[1..];
        while (true)
        {
            while (!text.IsEmpty && char.IsWhiteSpace(text[0]))
                text = text[1..];
            if (text.IsEmpty)
                return count is >= 1 and <= QuicStreamClientOptions.MaxTrustRoots;
            if (!PemEncoding.TryFind(text, out PemFields fields) || fields.Location.Start.Value != 0)
                return false;
            if (!text[fields.Label].SequenceEqual("CERTIFICATE".AsSpan()))
                return false;
            count++;
            if (count > QuicStreamClientOptions.MaxTrustRoots)
                return false;
            text = text[fields.Location.End.Value..];
        }
    }

    private static DesktopTrustRootLoadResult Fail(string code, string message) =>
        new(null, [new DesktopRuntimeDiagnostic(code, DiagnosticPath, message)]);
}
