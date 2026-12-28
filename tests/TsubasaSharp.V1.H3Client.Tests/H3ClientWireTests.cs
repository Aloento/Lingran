using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TsubasaSharp.V1.H3Client.Tests;

public sealed class H3ClientWireTests
{
    private static byte[] Key() => RandomNumberGenerator.GetBytes(32);

    [Fact]
    public async Task Authenticated_Data_Frame_RoundTrips_And_Includes_Exact_Tag_Length()
    {
        byte[] key = Key();
        byte[] payload = [0, 1, 2, 127, 128, 254, 255];
        using var stream = new MemoryStream();

        await H3ClientWire.WriteFrameAsync(stream, key, H3ClientWire.FrameData, payload, CancellationToken.None);

        Assert.Equal(5 + payload.Length + H3ClientWire.FrameTagSize, stream.Length);
        stream.Position = 0;
        H3ClientWire.Frame frame = await H3ClientWire.ReadFrameAsync(stream, key, 2048, CancellationToken.None);
        Assert.Equal(H3ClientWire.FrameData, frame.Type);
        Assert.Equal(payload, frame.Payload);
        Assert.Equal(stream.Length, stream.Position);
    }

    [Fact]
    public async Task Unauthenticated_Hello_Then_Authenticated_Data_Frame_Stay_Aligned()
    {
        byte[] key = Key();
        using var stream = new MemoryStream();
        await H3ClientWire.WriteFrameAsync(stream, null, H3ClientWire.FrameHello, "hello"u8.ToArray(), CancellationToken.None);
        await H3ClientWire.WriteFrameAsync(stream, key, H3ClientWire.FrameData, new byte[] { 42 }, CancellationToken.None);
        stream.Position = 0;

        H3ClientWire.Frame hello = await H3ClientWire.ReadFrameAsync(stream, null, 1024, CancellationToken.None);
        Assert.Equal(H3ClientWire.FrameHello, hello.Type);
        Assert.Equal("hello"u8.ToArray(), hello.Payload);

        H3ClientWire.Frame data = await H3ClientWire.ReadFrameAsync(stream, key, 2048, CancellationToken.None);
        Assert.Equal(H3ClientWire.FrameData, data.Type);
        Assert.Equal(new byte[] { 42 }, data.Payload);
        Assert.Equal(stream.Length, stream.Position);
    }

    [Fact]
    public async Task Empty_Payload_And_Control_Frame_RoundTrip()
    {
        byte[] key = Key();
        using var stream = new MemoryStream();
        await H3ClientWire.WriteFrameAsync(stream, key, H3ClientWire.FrameAbort, ReadOnlyMemory<byte>.Empty, CancellationToken.None);
        stream.Position = 0;

        H3ClientWire.Frame frame = await H3ClientWire.ReadFrameAsync(stream, key, 64, CancellationToken.None);
        Assert.Equal(H3ClientWire.FrameAbort, frame.Type);
        Assert.Empty(frame.Payload);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Modified_Tag_Or_Modified_Payload_Fails_Authentication(bool modifyTag)
    {
        byte[] key = Key();
        using var stream = new MemoryStream();
        await H3ClientWire.WriteFrameAsync(stream, key, H3ClientWire.FrameData, new byte[] { 1, 2, 3 }, CancellationToken.None);
        byte[] bytes = stream.ToArray();
        bytes[modifyTag ? bytes.Length - 1 : 5] ^= 0x01;
        using var modified = new MemoryStream(bytes);

        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await H3ClientWire.ReadFrameAsync(modified, key, 2048, CancellationToken.None));
    }

    [Fact]
    public async Task Wrong_Key_Fails_Authentication_And_Consumer_Key_Does_Not_Unlock_Tag()
    {
        byte[] key = Key();
        using var stream = new MemoryStream();
        await H3ClientWire.WriteFrameAsync(stream, key, H3ClientWire.FrameData, new byte[] { 7 }, CancellationToken.None);
        stream.Position = 0;

        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await H3ClientWire.ReadFrameAsync(stream, Key(), 2048, CancellationToken.None));
    }

    [Fact]
    public async Task Read_Rejects_Header_Length_Above_The_Caller_Bound_Before_Allocating_Payload()
    {
        byte[] header = new byte[5];
        header[0] = H3ClientWire.FrameData;
        BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(1), 17);
        using var stream = new MemoryStream(header);

        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await H3ClientWire.ReadFrameAsync(stream, null, 16, CancellationToken.None));
    }

    [Fact]
    public async Task Read_Rejects_Negative_Length()
    {
        byte[] header = new byte[5];
        header[0] = H3ClientWire.FrameData;
        BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(1), -1);
        using var stream = new MemoryStream(header);

        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await H3ClientWire.ReadFrameAsync(stream, null, H3ClientWire.MaxFramePayload, CancellationToken.None));
    }

    [Fact]
    public async Task Write_Rejects_A_Payload_Above_The_Protocol_Bound()
    {
        using var stream = new MemoryStream();
        byte[] payload = new byte[H3ClientWire.MaxFramePayload + 1];
        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await H3ClientWire.WriteFrameAsync(stream, null, H3ClientWire.FrameData, payload, CancellationToken.None));
        Assert.Equal(0, stream.Length);
    }

    [Fact]
    public async Task Truncated_Tag_Or_Payload_Fails_Rather_Than_Returning_A_Partial_Frame()
    {
        using var truncatedAfterHeader = new MemoryStream([H3ClientWire.FrameData, 0, 0, 0, 4]);
        await Assert.ThrowsAsync<EndOfStreamException>(async () =>
            await H3ClientWire.ReadFrameAsync(truncatedAfterHeader, null, 2048, CancellationToken.None));

        byte[] key = Key();
        using var stream = new MemoryStream();
        await H3ClientWire.WriteFrameAsync(stream, key, H3ClientWire.FrameData, new byte[] { 9, 9 }, CancellationToken.None);
        byte[] truncated = stream.ToArray()[..^1];
        using var missingTag = new MemoryStream(truncated);
        await Assert.ThrowsAsync<EndOfStreamException>(async () =>
            await H3ClientWire.ReadFrameAsync(missingTag, key, 2048, CancellationToken.None));
    }

    [Fact]
    public async Task Cancelled_Read_Respects_Token()
    {
        using var stream = new MemoryStream();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await H3ClientWire.ReadFrameAsync(stream, null, 2048, cancellation.Token));
    }
}
