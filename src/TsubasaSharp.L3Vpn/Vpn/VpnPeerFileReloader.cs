using System.Buffers;
using System.Text;
using TsubasaSharp.Crypto;

namespace TsubasaSharp.Vpn;

/// <summary>
/// Reads a peers file and applies it to a gateway. The file is parsed and every key
/// validated before the gateway sees the new set; a rejected reload leaves the running
/// clients exactly as they were. Passwords already derived by this instance are reused
/// when the file is read again, so a reload costs one derivation per new password.
/// When a runtime installer is supplied it receives the new set first, so a transport
/// that enforces its own keyring admits and rejects exactly what the gateway does.
/// </summary>
public sealed class VpnPeerFileReloader
{
    private readonly string _path;
    private readonly VpnGatewayCore _gateway;
    private readonly Func<string, byte[]> _derivePsk;
    private readonly VpnPeerSetInstaller? _installPeerSet;
    private readonly SemaphoreSlim _reloadGate = new(1, 1);
    private Dictionary<string, byte[]> _derived = new(StringComparer.Ordinal);
    private long _reloadsSucceeded;
    private long _reloadsRejected;

    /// <summary>Creates a reloader for <paramref name="path"/>.</summary>
    /// <param name="path">Peers file to read on every reload.</param>
    /// <param name="gateway">Gateway whose peers and sessions are replaced.</param>
    /// <param name="derivePsk">Password-to-key derivation; defaults to the Argon2id derivation used by the protocol.</param>
    /// <param name="installPeerSet">Optional runtime that mirrors the key set; consulted before the gateway switches and restored if the switch fails.</param>
    public VpnPeerFileReloader(string path, VpnGatewayCore gateway, Func<string, byte[]>? derivePsk = null, VpnPeerSetInstaller? installPeerSet = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(gateway);
        _path = path;
        _gateway = gateway;
        _derivePsk = derivePsk ?? PasswordKeyDerivation.DerivePsk;
        _installPeerSet = installPeerSet;
    }

    /// <summary>Peers file this reloader reads.</summary>
    public string FilePath => _path;

    /// <summary>Reloads that were applied.</summary>
    public long ReloadsSucceeded => Interlocked.Read(ref _reloadsSucceeded);

    /// <summary>Reloads rejected by a read, parse or validation error.</summary>
    public long ReloadsRejected => Interlocked.Read(ref _reloadsRejected);

    /// <summary>
    /// Reads the file again and atomically applies its clients. Throws
    /// <see cref="VpnPeerReloadException"/> (or an I/O error) without changing the
    /// gateway when the file is not valid. Reloads through one instance are serialized.
    /// </summary>
    public async ValueTask<VpnReloadResult> ReloadAsync(CancellationToken cancellationToken = default)
    {
        await _reloadGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            VpnReloadResult result = await ReloadFromFileAsync(cancellationToken).ConfigureAwait(false);
            Interlocked.Increment(ref _reloadsSucceeded);
            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            Interlocked.Increment(ref _reloadsRejected);
            throw;
        }
        finally
        {
            _reloadGate.Release();
        }
    }

    private async ValueTask<VpnReloadResult> ReloadFromFileAsync(CancellationToken cancellationToken)
    {
        byte[] bytes;
        using (var stream = new FileStream(
            _path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            8192,
            FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            long length = stream.Length;
            if (length > VpnPeerFileParser.MaxFileBytes)
                throw new VpnPeerReloadException($"{_path}: the peers file is larger than {VpnPeerFileParser.MaxFileBytes} bytes.");
            bytes = new byte[length];
            int read = 0;
            while (read < bytes.Length)
            {
                int n = await stream.ReadAsync(bytes.AsMemory(read), cancellationToken).ConfigureAwait(false);
                if (n == 0) break;
                read += n;
            }
            if (read != bytes.Length) Array.Resize(ref bytes, read);
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw new VpnPeerReloadException($"{_path}: the peers file is not valid UTF-8.");
        }

        IReadOnlyList<VpnPeerFileEntry> entries = VpnPeerFileParser.Parse(text, _path);
        var cache = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        VpnPeerDirectory next;
        try
        {
            var peers = new List<VpnPeer>(entries.Count);
            foreach (VpnPeerFileEntry entry in entries)
            {
                if (!cache.TryGetValue(entry.Password, out byte[]? psk))
                {
                    if (!_derived.TryGetValue(entry.Password, out psk))
                    {
                        psk = _derivePsk(entry.Password);
                        if (psk is null || psk.Length != VpnPeer.PskSize)
                            throw new VpnPeerReloadException($"{_path}: the password derivation did not return a {VpnPeer.PskSize}-byte key.");
                    }
                }
                cache[entry.Password] = psk;
                peers.Add(new VpnPeer(entry.Name, psk, entry.AllowedInnerPrefixes, entry.StreamsOnly, entry.RefuseReason));
            }
            next = _gateway.Directory.WithPeers(peers);
        }
        catch (ArgumentException ex)
        {
            throw new VpnPeerReloadException($"{_path}: {WithoutParameterName(ex)}", ex);
        }

        VpnPeerDirectory previous = _gateway.Directory;
        VpnReloadResult result;
        if (_installPeerSet is null)
        {
            result = await _gateway.ReloadPeersAsync(next, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await _installPeerSet(previous, next, cancellationToken).ConfigureAwait(false);
            try
            {
                result = await _gateway.ReloadPeersAsync(next, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception reloadError)
            {
                try
                {
                    await _installPeerSet(next, previous, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception rollbackError)
                {
                    throw new AggregateException("The peer reload failed and the runtime could not be restored.", reloadError, rollbackError);
                }
                throw;
            }
        }
        _derived = cache;
        return result;
    }

    private static string WithoutParameterName(ArgumentException exception)
    {
        string message = exception.Message;
        int marker = message.LastIndexOf(" (Parameter", StringComparison.Ordinal);
        return marker > 0 ? message[..marker] : message;
    }
}
