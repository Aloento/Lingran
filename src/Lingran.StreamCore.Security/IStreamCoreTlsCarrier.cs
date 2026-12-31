namespace Lingran.StreamCore.Security;

/// <summary>
/// Full-duplex byte carrier consumed by the TLS 1.3 security layer. The security session takes ownership
/// of the carrier and disposes it when the session is disposed or establishment fails.
/// </summary>
public interface IStreamCoreTlsCarrier : IAsyncDisposable
{
    /// <summary>
    /// Bidirectional byte stream carrying TLS records. ReadAsync/WriteAsync should honor their cancellation
    /// token; a zero-byte read means end of stream only, never a short write or a paused sender.
    /// </summary>
    Stream Stream { get; }

    /// <summary>Half-closes only the write side of this carrier after TLS close_notify has been sent. Must be idempotent.</summary>
    Task CompleteWritingAsync(CancellationToken cancellationToken = default);
}