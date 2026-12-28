using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.Dns;

namespace TsubasaSharp.V1.EndToEnd.Tests;

/// <summary>Loopback UDP DNS responder used only by the compiled-CLI DNS end-to-end tests.</summary>
internal sealed class CliEndToEndDnsServer : IAsyncDisposable
{
    public const string SocksDomain = "cli-socks.example.test";
    public const string HttpDomain = "cli-http.example.test";

    private readonly UdpClient _listener;
    private readonly IPAddress _answer;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private int _queryCount;
    private int _disposed;

    public CliEndToEndDnsServer(IPAddress answer)
    {
        _answer = answer;
        _listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)_listener.Client.LocalEndPoint!).Port;
        _loop = Task.Run(RunAsync);
    }

    public int Port { get; }
    public int QueryCount => Volatile.Read(ref _queryCount);
    public ConcurrentQueue<DnsRecordType> QueryTypes { get; } = new();
    public ConcurrentQueue<Exception> ServerErrors { get; } = new();

    private async Task RunAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                UdpReceiveResult received = await _listener.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                try
                {
                    DnsMessage query = DnsWireCodec.Decode(received.Buffer);
                    if (query.Questions.Count != 1)
                        continue;
                    DnsQuestion question = query.Questions[0];
                    QueryTypes.Enqueue(question.Type);
                    Interlocked.Increment(ref _queryCount);
                    bool known = question.Name.Equals(DnsName.Parse(SocksDomain))
                        || question.Name.Equals(DnsName.Parse(HttpDomain));
                    var reply = new DnsMessage
                    {
                        Id = query.Id,
                        IsResponse = true,
                        Opcode = query.Opcode,
                        RecursionDesired = query.RecursionDesired,
                        RecursionAvailable = true,
                        Rcode = known ? DnsRcode.NoError : DnsRcode.NameError,
                    };
                    reply.Questions.Add(new DnsQuestion(question.Name, question.Type, question.Class));
                    if (known && question.Type == DnsRecordType.A)
                        reply.Answers.Add(DnsRecord.CreateA(question.Name, _answer, 60));
                    byte[] wire = DnsWireCodec.Encode(reply);
                    await _listener.SendAsync(wire.AsMemory(), received.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    ServerErrors.Enqueue(ex);
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
        {
        }
        catch (Exception ex)
        {
            ServerErrors.Enqueue(ex);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        _cts.Cancel();
        _listener.Dispose();
        try { await _loop.ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }
}
