using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Channels;

namespace TsubasaSharp.V1.Entry.Tests;

internal static class TestTimeout
{
    public static readonly TimeSpan Default = TimeSpan.FromSeconds(10);

    public static CancellationTokenSource Create() => new(Default);
}

internal static class TestIo
{
    public static async Task<TcpClient> ConnectAsync(EntryServer server)
    {
        var client = new TcpClient();
        using CancellationTokenSource timeout = TestTimeout.Create();
        await client.ConnectAsync(server.BoundEndPoint.Address, server.BoundEndPoint.Port, timeout.Token);
        return client;
    }

    public static async Task WriteAsync(Stream stream, ReadOnlyMemory<byte> data)
    {
        using CancellationTokenSource timeout = TestTimeout.Create();
        await stream.WriteAsync(data, timeout.Token);
    }

    public static async Task WriteAsync(Stream stream, params byte[] data)
        => await WriteAsync(stream, data.AsMemory());

    public static async Task<byte[]> ReadExactAsync(Stream stream, int count)
    {
        byte[] result = new byte[count];
        int offset = 0;
        using CancellationTokenSource timeout = TestTimeout.Create();
        while (offset < count)
        {
            int read = await stream.ReadAsync(result.AsMemory(offset, count - offset), timeout.Token);
            if (read == 0)
                throw new EndOfStreamException($"The stream ended after {offset} of {count} bytes.");
            offset += read;
        }

        return result;
    }

    public static async Task<bool> WaitForCloseAsync(Stream stream)
    {
        byte[] probe = new byte[1];
        using CancellationTokenSource timeout = TestTimeout.Create();
        try
        {
            int read = await stream.ReadAsync(probe, timeout.Token);
            return read == 0;
        }
        catch (IOException)
        {
            return true;
        }
        catch (SocketException)
        {
            return true;
        }
    }

    public static async Task<string> ReadHttpHeadAsync(Stream stream)
    {
        var bytes = new List<byte>(256);
        byte[] one = new byte[1];
        using CancellationTokenSource timeout = TestTimeout.Create();
        while (bytes.Count < 64 * 1024)
        {
            int read = await stream.ReadAsync(one, timeout.Token);
            if (read == 0)
                throw new EndOfStreamException("The HTTP response ended before the header terminator.");
            bytes.Add(one[0]);
            int n = bytes.Count;
            if (n >= 4
                && bytes[n - 4] == (byte)'\r'
                && bytes[n - 3] == (byte)'\n'
                && bytes[n - 2] == (byte)'\r'
                && bytes[n - 1] == (byte)'\n')
            {
                return Encoding.ASCII.GetString(bytes.ToArray());
            }
        }

        throw new InvalidOperationException("The HTTP header exceeded the test limit.");
    }

    public static async Task<(string Head, byte[] Body)> ReadHttpResponseAsync(Stream stream)
    {
        string head = await ReadHttpHeadAsync(stream);
        int contentLength = 0;
        foreach (string line in head.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = line.IndexOf(':');
            if (colon > 0 && line[..colon].Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                contentLength = int.Parse(line[(colon + 1)..].Trim(), CultureInfo.InvariantCulture);
        }

        byte[] body = contentLength == 0 ? [] : await ReadExactAsync(stream, contentLength);
        return (head, body);
    }

    public static int GetHttpStatus(string head)
        => int.Parse(head.Split(' ')[1], CultureInfo.InvariantCulture);

    public static async Task<byte[]> ReadBytesFromChannelAsync(ChannelReader<byte[]> reader, int expectedCount)
    {
        using CancellationTokenSource timeout = TestTimeout.Create();
        using var collected = new MemoryStream();
        while (collected.Length < expectedCount)
        {
            byte[] chunk = await reader.ReadAsync(timeout.Token);
            collected.Write(chunk);
        }

        return collected.ToArray();
    }

    public static async Task<byte[]> ReceiveUdpAsync(UdpClient client)
    {
        using CancellationTokenSource timeout = TestTimeout.Create();
        UdpReceiveResult result = await client.ReceiveAsync(timeout.Token);
        return result.Buffer;
    }

    public static async Task<bool> HasNoUdpDatagramAsync(UdpClient client, int milliseconds = 250)
    {
        using var timeout = new CancellationTokenSource(milliseconds);
        try
        {
            _ = await client.ReceiveAsync(timeout.Token);
            return false;
        }
        catch (OperationCanceledException)
        {
            return true;
        }
        catch (SocketException)
        {
            return true;
        }
    }
}

internal static class TestWait
{
    public static async Task UntilAsync(Func<bool> condition, int milliseconds = 5000)
    {
        var elapsed = Stopwatch.StartNew();
        while (!condition())
        {
            if (elapsed.ElapsedMilliseconds > milliseconds)
                throw new TimeoutException("The expected state was not reached in time.");
            await Task.Delay(10);
        }
    }
}