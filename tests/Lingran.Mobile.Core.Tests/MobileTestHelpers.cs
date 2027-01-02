using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Lingran.L3;

namespace Lingran.Mobile.Core.Tests;

internal static class ChannelTestExtensions
{
    public static void Enqueue(this Channel<byte[]> channel, byte[] packet) => channel.Writer.TryWrite(packet);
}

internal sealed class MobileSyntheticCertificate : IDisposable
{
    private MobileSyntheticCertificate(X509Certificate2 root) => Root = root;

    public X509Certificate2 Root { get; }

    public static MobileSyntheticCertificate Create(string hostname)
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + hostname, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using X509Certificate2 generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return new MobileSyntheticCertificate(X509CertificateLoader.LoadCertificate(generated.RawData));
    }

    public void Dispose() => Root.Dispose();
}

internal sealed class FakeTunDevice : IL3TunDevice
{
    private readonly List<byte[]> _written = [];
    private int _disposeCount;

    public string Name { get; set; } = "fake-tun";
    public int Mtu { get; set; } = 1400;
    public bool BlockWhenEmpty { get; set; }
    public Channel<byte[]> Inbound { get; } = Channel.CreateUnbounded<byte[]>();
    public int DisposeCount => Volatile.Read(ref _disposeCount);
    public IReadOnlyList<byte[]> Written { get { lock (_written) return _written.ToArray(); } }
    public void Enqueue(byte[] packet) => Inbound.Writer.TryWrite(packet);

    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (!Inbound.Reader.TryRead(out byte[]? packet))
        {
            if (!BlockWhenEmpty) return 0;
            try
            {
                while (await Inbound.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (Inbound.Reader.TryRead(out packet)) break;
                }
            }
            catch (OperationCanceledException)
            {
                return 0;
            }
            if (packet is null) return 0;
        }
        if (packet.Length == 0 || packet.Length > buffer.Length)
        {
            if (packet.Length > buffer.Length) throw new InvalidOperationException("The packet does not fit the TUN buffer.");
            return 0;
        }
        packet.AsSpan().CopyTo(buffer.Span);
        return packet.Length;
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        lock (_written) _written.Add(packet.ToArray());
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCount);
        Inbound.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }
}