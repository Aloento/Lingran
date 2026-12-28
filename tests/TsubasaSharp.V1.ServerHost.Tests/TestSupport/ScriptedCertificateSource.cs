using System.Runtime.CompilerServices;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost.Tests;

/// <summary>Synthetic in-memory certificate source; it never reads files or contacts a network.</summary>
internal sealed class ScriptedCertificateSource : ICertificateSource
{
    private Func<CancellationToken, ValueTask<CertificateLoadResult>> _next;

    public ScriptedCertificateSource(
        CertificateSourceKind kind,
        CertificateLoadResult initialResult,
        string name = "scripted-synthetic")
    {
        Kind = kind;
        Name = name;
        _next = _ => ValueTask.FromResult(initialResult);
    }

    public string Name { get; }
    public CertificateSourceKind Kind { get; }
    public int LoadCalls { get; private set; }
    public bool Disposed { get; private set; }

    public void SetNext(CertificateLoadResult result)
    {
        _next = _ => ValueTask.FromResult(result);
    }

    public ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Disposed) throw new ObjectDisposedException(nameof(ScriptedCertificateSource));
        LoadCalls++;
        return _next(cancellationToken);
    }

    public async IAsyncEnumerable<CertificateReloadSignal> WatchAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await Task.CompletedTask.ConfigureAwait(false);
        yield break;
    }

    public ValueTask DisposeAsync()
    {
        Disposed = true;
        return ValueTask.CompletedTask;
    }
}

internal static class ScriptedCertificates
{
    public static async Task<CertificateLoadResult> CreateSelfSignedAsync(string domain = HostConfigJson.Domain)
    {
        await using var source = SelfSignedCertificateSource.Create([domain]);
        var result = await source.LoadAsync(CancellationToken.None);
        Assert.True(result.Succeeded, result.Error);
        return result;
    }

    public static CertificateLoadResult Failure(string message = "Synthetic certificate reload failure.")
        => CertificateLoadResult.Failure(message);
}
