using System.Threading.Channels;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.Cover.Tests;

/// <summary>ACME-shaped test double: supplies already-issued certificates and emits renewal signals, with no network access.</summary>
internal sealed class TestCertificateSource : ICertificateSource
{
    private readonly Func<CertificateLoadResult> _loader;
    private readonly Channel<CertificateReloadSignal> _signals = Channel.CreateUnbounded<CertificateReloadSignal>();

    public TestCertificateSource(string name, CertificateSourceKind kind, Func<CertificateLoadResult> loader)
    {
        Name = name;
        Kind = kind;
        _loader = loader;
    }

    public string Name { get; }
    public CertificateSourceKind Kind { get; }
    public int LoadCalls { get; private set; }
    public bool Disposed { get; private set; }

    public ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        LoadCalls++;
        return ValueTask.FromResult(_loader());
    }

    public async IAsyncEnumerable<CertificateReloadSignal> WatchAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await foreach (var signal in _signals.Reader.ReadAllAsync(cancellationToken)) yield return signal;
    }

    public void Signal(string reason) => _signals.Writer.TryWrite(new CertificateReloadSignal(reason, DateTimeOffset.UtcNow));

    public ValueTask DisposeAsync()
    {
        Disposed = true;
        _signals.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }
}
