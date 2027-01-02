using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.Config;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Tun;

namespace Lingran.Mobile.Core.Import;

/// <summary>A safe, non-secret diagnostic produced while validating or writing an imported document.</summary>
public sealed record MobileImportDiagnostic(string Code, string Path, string Message);

/// <summary>Non-secret summary of a validated mobile L3 client document.</summary>
public sealed record MobileConfigSummary(
    int NodeCount,
    int PoolCount,
    string L3NodeId,
    string EndpointHost,
    int Port,
    int RequestedMtu,
    L3ClientCaptureMode CaptureMode,
    int CaptureRouteCount);

/// <summary>Validation outcome for a candidate client configuration. No secret is read or returned.</summary>
public sealed record MobileConfigPreview(
    bool IsValid,
    MobileConfigSummary? Summary,
    IReadOnlyList<MobileImportDiagnostic> Diagnostics)
{
    /// <summary>Creates a rejected preview with one stable diagnostic.</summary>
    public static MobileConfigPreview Failure(string code, string path, string message) =>
        new(false, null, [new MobileImportDiagnostic(code, path, message)]);

    /// <summary>Creates a rejected preview from fixed diagnostics.</summary>
    public static MobileConfigPreview Failure(IReadOnlyList<MobileImportDiagnostic> diagnostics) =>
        new(false, null, diagnostics);
}

/// <summary>Validation outcome for a candidate trust-root PEM bundle.</summary>
public sealed record MobileTrustRootPreview(
    bool IsValid,
    int CertificateCount,
    IReadOnlyList<MobileImportDiagnostic> Diagnostics)
{
    /// <summary>Creates a rejected trust-root preview.</summary>
    public static MobileTrustRootPreview Failure(string code, string path, string message) =>
        new(false, 0, [new MobileImportDiagnostic(code, path, message)]);
}

/// <summary>Outcome of an atomic import write. A failure never overwrites the previous file.</summary>
public sealed record MobileImportWriteResult(bool IsSuccess, IReadOnlyList<MobileImportDiagnostic> Diagnostics)
{
    /// <summary>A successful atomic replacement.</summary>
    public static MobileImportWriteResult Success { get; } = new(true, []);

    /// <summary>Creates a rejected write.</summary>
    public static MobileImportWriteResult Failure(string code, string path, string message) =>
        new(false, [new MobileImportDiagnostic(code, path, message)]);
}

/// <summary>Bounded file reads for platform storage providers; never performs network or secret access.</summary>
public sealed record MobileImportFileRead(bool IsSuccess, byte[]? Bytes, string? ErrorCode);

/// <summary>Strict, non-secret validation shared by the Android and iOS import UIs and their atomic writers.</summary>
public static class MobileConfigImporter
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Validates a configuration string as strict UTF-8 within the shared document limit and with a mobile L3 section.</summary>
    public static MobileConfigPreview PreviewConfig(string document)
    {
        if (string.IsNullOrWhiteSpace(document))
        {
            return MobileConfigPreview.Failure("mobile.import.error.empty", "$", "The configuration document is empty.");
        }

        string text = document.Length > 0 && document[0] == '\uFEFF' ? document[1..] : document;
        try
        {
            if (StrictUtf8.GetByteCount(text) > ConfigLimits.MaxDocumentBytes)
            {
                return MobileConfigPreview.Failure(ConfigErrorCodes.DocumentTooLarge, "$", "The configuration exceeds the maximum document size.");
            }

            return PreviewConfigCore(StrictUtf8.GetBytes(text));
        }
        catch (EncoderFallbackException)
        {
            return MobileConfigPreview.Failure("mobile.import.error.not_utf8", "$", "The configuration must be valid UTF-8 text.");
        }
    }

    /// <summary>Validates configuration bytes with the shared size limit, strict UTF-8 and the mobile L3 requirements.</summary>
    public static MobileConfigPreview PreviewConfig(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length > ConfigLimits.MaxDocumentBytes)
        {
            return MobileConfigPreview.Failure(ConfigErrorCodes.DocumentTooLarge, "$", "The configuration exceeds the maximum document size.");
        }

        byte[] bytes = utf8.ToArray();
        string text;
        try
        {
            text = StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            return MobileConfigPreview.Failure("mobile.import.error.not_utf8", "$", "The configuration must be valid UTF-8 text.");
        }

        if (text.Length > 0 && text[0] == '\uFEFF')
        {
            text = text[1..];
        }

        if (string.IsNullOrWhiteSpace(text))
        {
            return MobileConfigPreview.Failure("mobile.import.error.empty", "$", "The configuration document is empty.");
        }

        return PreviewConfigCore(bytes);
    }

    /// <summary>Decodes strict UTF-8 configuration bytes within the document limit and strips a leading BOM; returns false for oversized or invalid input.</summary>
    public static bool TryDecodeUtf8(ReadOnlySpan<byte> utf8, out string? text)
    {
        text = null;
        if (utf8.Length > ConfigLimits.MaxDocumentBytes)
        {
            return false;
        }

        try
        {
            string decoded = StrictUtf8.GetString(utf8);
            if (decoded.Length > 0 && decoded[0] == '\uFEFF')
            {
                decoded = decoded[1..];
            }

            text = decoded;
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }

    /// <summary>Validates trust-root PEM text with the same limits and CERTIFICATE-only rules as the L3 loader.</summary>
    public static MobileTrustRootPreview PreviewTrustRoots(string pemText)
    {
        if (pemText is null)
        {
            return InvalidTrustRoot();
        }

        string text = pemText.Length > 0 && pemText[0] == '\uFEFF' ? pemText[1..] : pemText;
        try
        {
            if (StrictUtf8.GetByteCount(text) > MobileL3ConfigurationLoader.MaxTrustRootBytes)
            {
                return TooLargeTrustRoot();
            }

            if (!MobileTrustRootValidator.TryValidate(text, out int count))
            {
                return InvalidTrustRoot();
            }

            return new MobileTrustRootPreview(true, count, []);
        }
        catch (EncoderFallbackException)
        {
            return InvalidTrustRoot();
        }
    }

    /// <summary>Validates trust-root PEM bytes as strict UTF-8 within 1 MiB with 1..32 valid CERTIFICATE blocks.</summary>
    public static MobileTrustRootPreview PreviewTrustRoots(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length > MobileL3ConfigurationLoader.MaxTrustRootBytes)
        {
            return TooLargeTrustRoot();
        }

        string text;
        try
        {
            text = StrictUtf8.GetString(utf8);
        }
        catch (DecoderFallbackException)
        {
            return InvalidTrustRoot();
        }

        if (text.Length > 0 && text[0] == '\uFEFF')
        {
            text = text[1..];
        }

        if (!MobileTrustRootValidator.TryValidate(text, out int count))
        {
            return InvalidTrustRoot();
        }

        return new MobileTrustRootPreview(true, count, []);
    }

    private static MobileConfigPreview PreviewConfigCore(byte[] utf8)
    {
        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(utf8);
        if (!parsed.IsValid)
        {
            return MobileConfigPreview.Failure(parsed.Diagnostics.Select(static d => new MobileImportDiagnostic(d.Code, d.Path, d.Message)).ToArray());
        }

        ClientConfig config = parsed.GetDocumentOrThrow();
        ClientL3Config? l3 = config.L3;
        if (l3 is null)
        {
            return MobileConfigPreview.Failure("mobile.l3.not_configured", "$.l3",
                "The client configuration has no l3 section; the mobile VPN fails closed.");
        }

        int nodeIndex = -1;
        for (int index = 0; index < config.Nodes.Length; index++)
        {
            if (string.Equals(config.Nodes[index].Id, l3.NodeId, StringComparison.Ordinal))
            {
                nodeIndex = index;
                break;
            }
        }

        if (nodeIndex < 0)
        {
            return MobileConfigPreview.Failure("mobile.l3.node_missing", "$.l3.nodeId", "The l3.nodeId does not reference a configured node.");
        }

        NodeConfig node = config.Nodes[nodeIndex];
        if (!Uri.TryCreate(node.Endpoint, UriKind.Absolute, out Uri? endpoint) || endpoint is null
            || !string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return MobileConfigPreview.Failure("mobile.l3.node_endpoint_invalid", $"$.nodes[{nodeIndex}].endpoint",
                "The L3 node endpoint must be an absolute HTTPS URL.");
        }

        string host = endpoint.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(host))
        {
            return MobileConfigPreview.Failure("mobile.l3.node_endpoint_invalid", $"$.nodes[{nodeIndex}].endpoint",
                "The L3 node endpoint must include a host.");
        }

        if (l3.Capture.Mode != L3ClientCaptureMode.Full)
        {
            VpnRoute[] routes = new VpnRoute[l3.Capture.Routes.Length];
            for (int index = 0; index < routes.Length; index++)
            {
                try
                {
                    routes[index] = VpnRoute.Parse(l3.Capture.Routes[index]);
                }
                catch (ArgumentException)
                {
                    return MobileConfigPreview.Failure("mobile.l3.capture_invalid", $"$.l3.capture.routes[{index}]",
                        "A mobile L3 split capture route must be a canonical IPv4 or IPv6 CIDR prefix.");
                }
            }

            try
            {
                _ = new VpnCapturePlan { Mode = VpnCaptureMode.Split, Routes = routes }.Validate();
            }
            catch (ArgumentException exception)
            {
                return MobileConfigPreview.Failure("mobile.l3.capture_unsupported", "$.l3.capture", exception.Message);
            }
        }

        string credentialPath = $"$.nodes[{nodeIndex}].credential";
        SecretReference? reference = node.Credential;
        if (reference is null || !reference.Name.HasValue)
        {
            return MobileConfigPreview.Failure("mobile.l3.credential_missing", credentialPath,
                "The referenced L3 node has no credential reference.");
        }

        string name;
        try
        {
            name = reference.Name.Reveal();
        }
        catch (InvalidOperationException)
        {
            name = string.Empty;
        }

        if (string.IsNullOrEmpty(name))
        {
            return MobileConfigPreview.Failure("mobile.l3.credential_missing", credentialPath,
                "The referenced L3 node has an empty credential reference.");
        }

        if (reference.Kind == SecretReferenceKind.Store)
        {
            return MobileConfigPreview.Failure("mobile.l3.credential_unsupported", credentialPath,
                "Only environment and file credential references are supported on mobile; the credential store is not implemented.");
        }

        if (reference.Kind is not (SecretReferenceKind.Environment or SecretReferenceKind.File))
        {
            return MobileConfigPreview.Failure("mobile.l3.credential_unsupported", credentialPath,
                "Only environment and file credential references are supported on mobile.");
        }

        return new MobileConfigPreview(
            true,
            new MobileConfigSummary(
                config.Nodes.Length, config.Pools.Length, l3.NodeId, host, l3.Port, l3.RequestedMtu,
                l3.Capture.Mode, l3.Capture.Routes.Length),
            []);
    }

    private static MobileTrustRootPreview InvalidTrustRoot() => MobileTrustRootPreview.Failure(
        "mobile.l3.trust_root_invalid", "$",
        "The trust root must be a UTF-8 PEM file containing only 1 to 32 CERTIFICATE blocks with valid certificates.");

    private static MobileTrustRootPreview TooLargeTrustRoot() => MobileTrustRootPreview.Failure(
        "mobile.l3.trust_root_too_large", "$", "The trust-root file exceeds the 1 MiB limit.");
}

/// <summary>Atomic writer for the two operator-visible mobile configuration files. Secret files are never written.</summary>
public sealed class MobileConfigImportStore
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Creates a store for the explicit configuration and trust-root destinations used by a platform loader.</summary>
    public MobileConfigImportStore(string configPath, string trustRootPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(configPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(trustRootPath);
        ConfigPath = Path.GetFullPath(configPath);
        TrustRootPath = Path.GetFullPath(trustRootPath);
    }

    /// <summary>Exact configuration destination written and read by the platform loader.</summary>
    public string ConfigPath { get; }

    /// <summary>Exact trust-root destination written and read by the platform loader.</summary>
    public string TrustRootPath { get; }

    /// <summary>Validates the whole document, then atomically replaces the configuration file. Invalid input keeps the old file.</summary>
    public async Task<MobileImportWriteResult> ImportConfigAsync(string document, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        MobileConfigPreview preview = MobileConfigImporter.PreviewConfig(document);
        if (!preview.IsValid)
        {
            return new MobileImportWriteResult(false, preview.Diagnostics);
        }

        string text = document.Length > 0 && document[0] == '\uFEFF' ? document[1..] : document;
        byte[] bytes;
        try
        {
            bytes = StrictUtf8.GetBytes(text);
        }
        catch (EncoderFallbackException)
        {
            return MobileImportWriteResult.Failure("mobile.import.error.not_utf8", "$", "The configuration must be valid UTF-8 text.");
        }

        return await WriteAtomicAsync(ConfigPath, bytes, "mobile.import.write_failed", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Validates the PEM bundle, then atomically replaces trust-roots.pem. Invalid input keeps the old file.</summary>
    public async Task<MobileImportWriteResult> ImportTrustRootsAsync(byte[] content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        cancellationToken.ThrowIfCancellationRequested();
        MobileTrustRootPreview preview = MobileConfigImporter.PreviewTrustRoots(content);
        if (!preview.IsValid)
        {
            return new MobileImportWriteResult(false, preview.Diagnostics);
        }

        return await WriteAtomicAsync(TrustRootPath, content, "mobile.import.trust_write_failed", cancellationToken).ConfigureAwait(false);
    }

    private static async Task<MobileImportWriteResult> WriteAtomicAsync(
        string targetPath, byte[] content, string errorCode, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string? directory;
        string? fileName;
        try
        {
            directory = Path.GetDirectoryName(targetPath);
            fileName = Path.GetFileName(targetPath);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return MobileImportWriteResult.Failure(errorCode, "$", "The configuration file could not be written.");
        }

        if (string.IsNullOrEmpty(directory) || string.IsNullOrEmpty(fileName))
        {
            return MobileImportWriteResult.Failure(errorCode, "$", "The configuration file could not be written.");
        }

        string tempPath = Path.Combine(directory, "." + fileName + "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            Directory.CreateDirectory(directory);
            await using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(content, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(tempPath, targetPath, overwrite: true);
            return MobileImportWriteResult.Success;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException
            or ArgumentException or System.Security.SecurityException)
        {
            return MobileImportWriteResult.Failure(errorCode, "$", "The configuration file could not be written.");
        }
        finally
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }
}

/// <summary>Bounded reads for platform file pickers; the returned bytes are validated by the importer before use.</summary>
public static class MobileImportFile
{
    /// <summary>Reads at most maxBytes + 1 bytes; exceeding maxBytes returns Failed with the size error code.</summary>
    public static async Task<MobileImportFileRead> ReadBoundedAsync(Stream stream, int maxBytes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);
        try
        {
            byte[] buffer = new byte[checked(maxBytes + 1)];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            if (total > maxBytes)
            {
                return new MobileImportFileRead(false, null, "mobile.import.error.too_large");
            }

            if (total != buffer.Length)
            {
                Array.Resize(ref buffer, total);
            }

            return new MobileImportFileRead(true, buffer, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException or ObjectDisposedException)
        {
            return new MobileImportFileRead(false, null, "mobile.import.error.read");
        }
    }
}

/// <summary>Trust-root PEM validation shared with <see cref="MobileL3ConfigurationLoader"/> so previews and loads agree.</summary>
internal static class MobileTrustRootValidator
{
    public static bool TryImport(string pem, out X509Certificate2[]? certificates)
    {
        certificates = null;
        if (!TryCountCertificateBlocks(pem.AsSpan(), out int count))
        {
            return false;
        }

        var collection = new X509Certificate2Collection();
        try
        {
            collection.ImportFromPem(pem.AsSpan());
            if (collection.Count != count)
            {
                return false;
            }

            certificates = collection.Cast<X509Certificate2>().ToArray();
            collection.Clear();
            return true;
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            return false;
        }
        finally
        {
            foreach (X509Certificate2 certificate in collection)
            {
                certificate.Dispose();
            }

            collection.Clear();
        }
    }

    public static bool TryValidate(string pem, out int count)
    {
        count = 0;
        if (!TryCountCertificateBlocks(pem.AsSpan(), out count))
        {
            return false;
        }

        var collection = new X509Certificate2Collection();
        try
        {
            collection.ImportFromPem(pem.AsSpan());
            return collection.Count == count;
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            return false;
        }
        finally
        {
            foreach (X509Certificate2 certificate in collection)
            {
                certificate.Dispose();
            }

            collection.Clear();
        }
    }

    private static bool TryCountCertificateBlocks(ReadOnlySpan<char> text, out int count)
    {
        count = 0;
        while (true)
        {
            while (!text.IsEmpty && char.IsWhiteSpace(text[0]))
            {
                text = text[1..];
            }

            if (text.IsEmpty)
            {
                return count is >= 1 and <= MobileL3ConfigurationLoader.MaxTrustRoots;
            }

            if (!PemEncoding.TryFind(text, out PemFields fields) || fields.Location.Start.Value != 0)
            {
                return false;
            }

            if (!text[fields.Label].SequenceEqual("CERTIFICATE".AsSpan()))
            {
                return false;
            }

            count++;
            if (count > MobileL3ConfigurationLoader.MaxTrustRoots)
            {
                return false;
            }

            text = text[fields.Location.End.Value..];
        }
    }
}
