using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Cover.Certificates;

/// <summary>
/// Loads a PEM (certificate plus separate or embedded key, optionally encrypted) or PFX bundle
/// and raises a reload signal when one of its files changes. Parsing, permission checks and
/// pair validation happen on every load; the manager keeps the previous certificate on failure.
/// </summary>
public sealed class ManualCertificateSource : ICertificateSource
{
    private readonly ManualCertificateOptions _options;
    private readonly bool _isPem;
    private readonly string _mainPath;
    private readonly string? _keyPath;
    private readonly string[] _watchedPaths;
    private readonly string _name;
    private readonly object _fingerprintGate = new();
    private string _lastObservedFingerprint = string.Empty;
    private int _disposed;

    private ManualCertificateSource(ManualCertificateOptions options, bool isPem, string mainPath, string? keyPath, string name)
    {
        _options = options;
        _isPem = isPem;
        _mainPath = mainPath;
        _keyPath = keyPath;
        _name = name;
        _watchedPaths = keyPath is null ? [mainPath] : [mainPath, keyPath];
    }

    public static ManualCertificateSource Create(ManualCertificateOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var hasPem = !string.IsNullOrWhiteSpace(options.PemPath);
        var hasPfx = !string.IsNullOrWhiteSpace(options.PfxPath);
        if (hasPem == hasPfx) throw new ArgumentException("Configure exactly one of PemPath or PfxPath.", nameof(options));
        if (!hasPem && !string.IsNullOrWhiteSpace(options.PemKeyPath)) throw new ArgumentException("PemKeyPath can only be used together with PemPath.", nameof(options));
        if (options.PollInterval < TimeSpan.FromMilliseconds(10)) throw new ArgumentOutOfRangeException(nameof(options), "PollInterval must be at least 10 milliseconds.");
        var mainPath = Path.GetFullPath(hasPem ? options.PemPath! : options.PfxPath!);
        var keyPath = hasPem && !string.IsNullOrWhiteSpace(options.PemKeyPath) ? Path.GetFullPath(options.PemKeyPath) : null;
        var name = string.IsNullOrWhiteSpace(options.Name) ? (hasPem ? "manual-pem" : "manual-pfx") : options.Name;
        return new ManualCertificateSource(options, hasPem, mainPath, keyPath, name);
    }

    public string Name => _name;

    public CertificateSourceKind Kind => _isPem ? CertificateSourceKind.ManualPem : CertificateSourceKind.ManualPfx;

    public async ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ObserveCurrentFiles();
        return _isPem ? await LoadPemAsync(cancellationToken).ConfigureAwait(false) : await LoadPfxAsync(cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<CertificateLoadResult> LoadPemAsync(CancellationToken cancellationToken)
    {
        string pemText;
        try
        {
            pemText = await File.ReadAllTextAsync(_mainPath, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return CertificateLoadResult.Failure("The PEM certificate file could not be read (" + exception.GetType().Name + ").");
        }

        string? keyText = null;
        if (_keyPath is not null)
        {
            try
            {
                keyText = await File.ReadAllTextAsync(_keyPath, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return CertificateLoadResult.Failure("The PEM private key file could not be read (" + exception.GetType().Name + ").");
            }
        }

        if (_options.EnforcePrivateFilePermissions)
        {
            if (!FilePermissionInspector.HasSafePermissions(_mainPath, out var permissionError))
                return CertificateLoadResult.Failure(permissionError ?? "Unsafe permissions on the PEM certificate file.");
            if (_keyPath is not null && !FilePermissionInspector.HasSafePermissions(_keyPath, out permissionError))
                return CertificateLoadResult.Failure(permissionError ?? "Unsafe permissions on the PEM private key file.");
        }

        string? password = null;
        if (_options.PemKeyPasswordProvider is not null)
        {
            try
            {
                password = await _options.PemKeyPasswordProvider(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                return CertificateLoadResult.Failure("The PEM key password provider failed (" + exception.GetType().Name + ").");
            }
        }

        return LoadPemMaterial(pemText, keyText, password);
    }

    private static CertificateLoadResult LoadPemMaterial(string pemText, string? separateKeyText, string? password)
    {
        var certificateBlocks = new List<string>();
        string? embeddedKey = null;
        foreach (var (label, block) in EnumeratePemBlocks(pemText))
        {
            if (label == "CERTIFICATE")
            {
                certificateBlocks.Add(block);
            }
            else if (IsPrivateKeyLabel(label))
            {
                if (embeddedKey is not null) return CertificateLoadResult.Failure("The PEM certificate file contains more than one private key block.");
                embeddedKey = block;
            }
        }
        if (certificateBlocks.Count == 0) return CertificateLoadResult.Failure("The PEM certificate file does not contain a CERTIFICATE block.");

        string? keyBlock = embeddedKey;
        if (separateKeyText is not null)
        {
            keyBlock = null;
            foreach (var (label, block) in EnumeratePemBlocks(separateKeyText))
            {
                if (!IsPrivateKeyLabel(label)) continue;
                if (keyBlock is not null) return CertificateLoadResult.Failure("The PEM private key file contains more than one private key block.");
                keyBlock = block;
            }
        }
        if (keyBlock is null) return CertificateLoadResult.Failure("No private key PEM block was found for the certificate.");

        X509Certificate2? leaf = null;
        try
        {
            var encrypted = keyBlock.Contains("ENCRYPTED PRIVATE KEY", StringComparison.Ordinal)
                || keyBlock.Contains("Proc-Type: 4,ENCRYPTED", StringComparison.Ordinal);
            if (encrypted)
            {
                if (string.IsNullOrEmpty(password)) return CertificateLoadResult.Failure("The PEM private key is encrypted; configure a password provider for it.");
                leaf = X509Certificate2.CreateFromEncryptedPem(certificateBlocks[0], keyBlock, password);
            }
            else
            {
                leaf = X509Certificate2.CreateFromPem(certificateBlocks[0], keyBlock);
            }
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            return CertificateLoadResult.Failure("The PEM certificate and private key could not be loaded; they may be malformed, encrypted without a usable password, or not a matching pair.");
        }

        var chain = new X509Certificate2Collection();
        try
        {
            for (var index = 1; index < certificateBlocks.Count; index++)
            {
                chain.Add(DecodeCertificateBlock(certificateBlocks[index]));
            }
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException)
        {
            leaf.Dispose();
            foreach (X509Certificate2 certificate in chain) certificate.Dispose();
            return CertificateLoadResult.Failure("A chain certificate in the PEM file could not be decoded as X.509 data.");
        }
        return CertificateLoadResult.Success(leaf, chain);
    }

    private async ValueTask<CertificateLoadResult> LoadPfxAsync(CancellationToken cancellationToken)
    {
        if (_options.EnforcePrivateFilePermissions && !FilePermissionInspector.HasSafePermissions(_mainPath, out var permissionError))
            return CertificateLoadResult.Failure(permissionError ?? "Unsafe permissions on the PFX file.");

        string? password = null;
        if (_options.PfxPasswordProvider is not null)
        {
            try
            {
                password = await _options.PfxPasswordProvider(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                return CertificateLoadResult.Failure("The PFX password provider failed (" + exception.GetType().Name + ").");
            }
        }

        X509Certificate2Collection collection;
        try
        {
            collection = X509CertificateLoader.LoadPkcs12CollectionFromFile(_mainPath, password, X509KeyStorageFlags.Exportable);
        }
        catch (CryptographicException)
        {
            return CertificateLoadResult.Failure("The PFX could not be loaded; the file may be corrupt or the password incorrect.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return CertificateLoadResult.Failure("The PFX certificate file could not be read (" + exception.GetType().Name + ").");
        }

        X509Certificate2? leaf = null;
        foreach (X509Certificate2 certificate in collection)
        {
            if (!certificate.HasPrivateKey) continue;
            if (leaf is not null)
            {
                foreach (X509Certificate2 entry in collection) entry.Dispose();
                return CertificateLoadResult.Failure("The PFX contains more than one certificate with a private key; the site certificate is ambiguous.");
            }
            leaf = certificate;
        }
        if (leaf is null)
        {
            foreach (X509Certificate2 entry in collection) entry.Dispose();
            return CertificateLoadResult.Failure("The PFX does not contain a certificate with a private key.");
        }

        var chain = new X509Certificate2Collection();
        foreach (X509Certificate2 certificate in collection)
        {
            if (!ReferenceEquals(certificate, leaf)) chain.Add(certificate);
        }
        return CertificateLoadResult.Success(leaf, chain);
    }

    public async IAsyncEnumerable<CertificateReloadSignal> WatchAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        if (!_options.WatchForChanges) yield break;
        while (!cancellationToken.IsCancellationRequested)
        {
            await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
            var current = ComputeFingerprint();
            string previous;
            lock (_fingerprintGate)
            {
                previous = _lastObservedFingerprint;
                if (!string.Equals(previous, current, StringComparison.Ordinal)) _lastObservedFingerprint = current;
            }
            if (!string.Equals(previous, current, StringComparison.Ordinal))
            {
                yield return new CertificateReloadSignal("certificate files changed", DateTimeOffset.UtcNow);
            }
        }
    }

    private void ObserveCurrentFiles()
    {
        var fingerprint = ComputeFingerprint();
        lock (_fingerprintGate) _lastObservedFingerprint = fingerprint;
    }

    private string ComputeFingerprint()
    {
        var builder = new System.Text.StringBuilder();
        foreach (var path in _watchedPaths)
        {
            builder.Append(path.Length).Append(':');
            try
            {
                if (!File.Exists(path))
                {
                    builder.Append("missing;");
                    continue;
                }
                var bytes = File.ReadAllBytes(path);
                builder.Append(bytes.Length).Append(':').Append(Convert.ToHexString(SHA256.HashData(bytes))).Append(';');
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                builder.Append("unreadable;");
            }
        }
        return builder.ToString();
    }

    private static bool IsPrivateKeyLabel(string label)
        => label is "PRIVATE KEY" or "ENCRYPTED PRIVATE KEY" or "RSA PRIVATE KEY" or "EC PRIVATE KEY";

    private static List<(string Label, string Block)> EnumeratePemBlocks(string pem)
    {
        var blocks = new List<(string Label, string Block)>();
        var remaining = pem.AsSpan();
        while (remaining.Length > 0 && PemEncoding.TryFind(remaining, out var fields))
        {
            var label = remaining[fields.Label].ToString();
            var block = remaining[fields.Location].ToString();
            blocks.Add((label, block));
            var consumed = fields.Location.End.GetOffset(remaining.Length);
            if (consumed <= 0 || consumed >= remaining.Length) break;
            remaining = remaining[consumed..];
        }
        return blocks;
    }

    private static X509Certificate2 DecodeCertificateBlock(string block)
    {
        var base64 = string.Concat(block
            .Split('\n')
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith("-----", StringComparison.Ordinal)));
        var der = Convert.FromBase64String(base64);
        return X509CertificateLoader.LoadCertificate(der);
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        return ValueTask.CompletedTask;
    }
}
