using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Lingran.Entry;

public sealed partial class EntryServer
{
    private async Task HandleSocks5Async(
        Socket client,
        EntryBufferedReader reader,
        IPEndPoint remote,
        IPEndPoint local,
        CancellationTokenSource handshake)
    {
        CancellationToken cancellationToken = handshake.Token;

        int methodCount = await reader.ReadByteAsync(cancellationToken).ConfigureAwait(false);
        if (methodCount < 0)
            return;
        if (methodCount == 0)
        {
            await SendAllAsync(client, new byte[] { Socks5Codec.Version, Socks5Codec.MethodNoAcceptable }, cancellationToken).ConfigureAwait(false);
            return;
        }

        byte[] methods = new byte[methodCount];
        if (!await reader.ReadExactAsync(methods, cancellationToken).ConfigureAwait(false))
            return;

        byte selected;
        if (_options.CredentialVerifier is not null)
        {
            selected = Array.IndexOf(methods, Socks5Codec.MethodUsernamePassword) >= 0
                ? Socks5Codec.MethodUsernamePassword
                : Socks5Codec.MethodNoAcceptable;
        }
        else
        {
            selected = Array.IndexOf(methods, Socks5Codec.MethodNoAuthentication) >= 0
                ? Socks5Codec.MethodNoAuthentication
                : Socks5Codec.MethodNoAcceptable;
        }

        await SendAllAsync(client, new byte[] { Socks5Codec.Version, selected }, cancellationToken).ConfigureAwait(false);
        if (selected == Socks5Codec.MethodNoAcceptable)
            return;
        if (selected == Socks5Codec.MethodUsernamePassword
            && !await AuthenticateSocks5Async(client, reader, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        byte[] requestHeader = new byte[4];
        if (!await reader.ReadExactAsync(requestHeader, cancellationToken).ConfigureAwait(false))
            return;
        if (requestHeader[0] != Socks5Codec.Version)
            return;

        byte command = requestHeader[1];
        bool isConnect = command == Socks5Codec.CommandConnect;
        bool isUdpAssociate = command == Socks5Codec.CommandUdpAssociate;
        bool isSupportedCommand = isConnect || (isUdpAssociate && _options.AllowUdpAssociate);

        byte addressType = requestHeader[3];
        bool isSupportedAddressType = addressType is (Socks5Codec.AddressTypeIPv4 or Socks5Codec.AddressTypeDomain or Socks5Codec.AddressTypeIPv6);
        Socks5AddressResult parsed = default;
        if (isSupportedAddressType)
        {
            // Consume the complete request before replying negatively. Closing a socket with
            // unread request bytes pending can turn the close into a reset and discard the reply.
            parsed = await Socks5Codec.ReadAddressAsync(
                reader, addressType, allowZeroPort: isUdpAssociate || !isSupportedCommand, cancellationToken).ConfigureAwait(false);
        }

        if (!isSupportedCommand)
        {
            await SendSocks5FailureAsync(client, Socks5Codec.ReplyCommandNotSupported, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (requestHeader[2] != 0)
        {
            await SendSocks5FailureAsync(client, Socks5Codec.ReplyGeneralFailure, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (!isSupportedAddressType)
        {
            await SendSocks5FailureAsync(client, Socks5Codec.ReplyAddressTypeNotSupported, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (!parsed.IsSuccess)
        {
            await SendSocks5FailureAsync(client, parsed.ErrorReply, cancellationToken).ConfigureAwait(false);
            return;
        }

        Socks5Address destination = parsed.Address!;
        if (isConnect)
        {
            await HandleSocks5ConnectAsync(client, reader, remote, local, destination, handshake).ConfigureAwait(false);
        }
        else
        {
            await HandleSocks5UdpAssociateAsync(client, reader, remote, local, destination, handshake).ConfigureAwait(false);
        }
    }

    private async Task HandleSocks5ConnectAsync(
        Socket client,
        EntryBufferedReader reader,
        IPEndPoint remote,
        IPEndPoint local,
        Socks5Address destination,
        CancellationTokenSource handshake)
    {
        CancellationToken cancellationToken = handshake.Token;
        EntryDestination destinationValue;
        try
        {
            destinationValue = destination.ToDestination();
        }
        catch (ArgumentException)
        {
            await SendSocks5FailureAsync(client, Socks5Codec.ReplyAddressTypeNotSupported, cancellationToken).ConfigureAwait(false);
            return;
        }

        var request = new EntryFlowRequest(
            EntryProtocol.Socks5Connect,
            EntryTransportProtocol.Tcp,
            destinationValue,
            remote,
            local);

        (IEntryTcpFlow? flow, EntryFlowFailure failure) = await DispatchTcpAsync(request, cancellationToken).ConfigureAwait(false);
        if (flow is null)
        {
            await SendSocks5FailureAsync(client, MapSocks5Failure(failure), cancellationToken).ConfigureAwait(false);
            return;
        }

        try
        {
            if (cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException(cancellationToken);

            byte[] reply = Socks5Codec.BuildReply(Socks5Codec.ReplySucceeded, local);
            await SendAllAsync(client, reply, cancellationToken).ConfigureAwait(false);
            handshake.CancelAfter(Timeout.InfiniteTimeSpan);
            await RelayTcpAsync(client, reader, flow, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await DisposeFlowQuietlyAsync(flow).ConfigureAwait(false);
        }
    }

    private async ValueTask<bool> AuthenticateSocks5Async(
        Socket client,
        EntryBufferedReader reader,
        CancellationToken cancellationToken)
    {
        byte[] header = new byte[2];
        if (!await reader.ReadExactAsync(header, cancellationToken).ConfigureAwait(false))
            return false;
        if (header[0] != Socks5Codec.AuthenticationVersion)
        {
            await SendAllAsync(client, new byte[] { Socks5Codec.AuthenticationVersion, 1 }, cancellationToken).ConfigureAwait(false);
            return false;
        }

        int userNameLength = header[1];
        byte[] offeredUserName = new byte[userNameLength];
        byte[] offeredProof = [];
        try
        {
            if (!await reader.ReadExactAsync(offeredUserName, cancellationToken).ConfigureAwait(false))
                return false;
            int proofLength = await reader.ReadByteAsync(cancellationToken).ConfigureAwait(false);
            if (proofLength < 0)
                return false;
            offeredProof = new byte[proofLength];
            if (!await reader.ReadExactAsync(offeredProof, cancellationToken).ConfigureAwait(false))
                return false;

            bool accepted = await VerifyCredentialAsync(offeredUserName, offeredProof, cancellationToken).ConfigureAwait(false);
            await SendAllAsync(
                client,
                new byte[] { Socks5Codec.AuthenticationVersion, accepted ? (byte)0 : (byte)1 },
                cancellationToken).ConfigureAwait(false);
            return accepted;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(offeredUserName);
            CryptographicOperations.ZeroMemory(offeredProof);
        }
    }

    private async ValueTask<bool> VerifyCredentialAsync(
        ReadOnlyMemory<byte> offeredUserName,
        ReadOnlyMemory<byte> offeredProof,
        CancellationToken cancellationToken)
    {
        var verifier = _options.CredentialVerifier;
        if (verifier is null)
            return false;

        try
        {
            return await verifier.VerifyAsync(offeredUserName, offeredProof, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    private async ValueTask<(IEntryTcpFlow? Flow, EntryFlowFailure Failure)> DispatchTcpAsync(
        EntryFlowRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            IEntryTcpFlow? flow = await _dispatcher.DispatchTcpAsync(request, cancellationToken).ConfigureAwait(false);
            return flow is null ? (null, EntryFlowFailure.Failed) : (flow, EntryFlowFailure.Failed);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (EntryFlowDispatchException exception)
        {
            return (null, exception.Failure);
        }
        catch
        {
            return (null, EntryFlowFailure.Failed);
        }
    }

    private async ValueTask<(IEntryUdpFlow? Flow, EntryFlowFailure Failure)> DispatchUdpAsync(
        EntryFlowRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            IEntryUdpFlow? flow = await _dispatcher.DispatchUdpAsync(request, cancellationToken).ConfigureAwait(false);
            return flow is null ? (null, EntryFlowFailure.Failed) : (flow, EntryFlowFailure.Failed);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (EntryFlowDispatchException exception)
        {
            return (null, exception.Failure);
        }
        catch
        {
            return (null, EntryFlowFailure.Failed);
        }
    }

    private static ValueTask SendSocks5FailureAsync(Socket client, byte reply, CancellationToken cancellationToken)
        => SendAllAsync(client, Socks5Codec.BuildReply(reply, null), cancellationToken);

    private async Task RelayTcpAsync(
        Socket client,
        EntryBufferedReader reader,
        IEntryTcpFlow flow,
        CancellationToken cancellationToken)
    {
        using var relayCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        CancellationToken token = relayCancellation.Token;
        byte[] clientBuffer = ArrayPool<byte>.Shared.Rent(_options.RelayBufferSize);
        byte[] flowBuffer = ArrayPool<byte>.Shared.Rent(_options.RelayBufferSize);
        EntryBandwidthLimiter? uploadLimiter = _options.MaxUploadBytesPerSecond > 0
            ? new EntryBandwidthLimiter(_options.MaxUploadBytesPerSecond, _timeProvider)
            : null;
        EntryBandwidthLimiter? downloadLimiter = _options.MaxDownloadBytesPerSecond > 0
            ? new EntryBandwidthLimiter(_options.MaxDownloadBytesPerSecond, _timeProvider)
            : null;
        long totalRead = 0, totalForwarded = 0, readBucket = -1, forwardedBucket = -1;
        TaskCompletionSource? receiveBufferBytesReached = _options.AcceptedReceiveBufferSteadyBytes > 0
            && _options.AcceptedReceiveBufferRampAfterBytes > 0
            ? new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)
            : null;
        Task? receiveBufferRamp = _options.AcceptedReceiveBufferSteadyBytes > 0
            ? RampAcceptedReceiveBufferAsync()
            : null;

        async Task RampAcceptedReceiveBufferAsync()
        {
            try
            {
                if (_options.AcceptedReceiveBufferRampMilliseconds > 0)
                    await Task.Delay(TimeSpan.FromMilliseconds(_options.AcceptedReceiveBufferRampMilliseconds), _timeProvider, token).ConfigureAwait(false);
                if (receiveBufferBytesReached is not null)
                    await receiveBufferBytesReached.Task.WaitAsync(token).ConfigureAwait(false);
                if (!token.IsCancellationRequested)
                {
                    client.ReceiveBufferSize = _options.AcceptedReceiveBufferSteadyBytes;
                    EntryIngressDiagnostics.EmitBuffer("ramped_buffer", _options.AcceptedReceiveBufferSteadyBytes,
                        client.ReceiveBufferSize, _options.AcceptedSocketBufferBytes);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
        }

        async Task PumpClientToFlowAsync()
        {
            try
            {
                while (true)
                {
                    int read = await reader.ReadAsync(clientBuffer, token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        await flow.CompleteWritesAsync(token).ConfigureAwait(false);
                        return;
                    }
                    if (read < 0)
                        throw new IOException("The client socket returned a negative byte count.");
                    if (uploadLimiter is not null)
                        await uploadLimiter.AcquireAsync(read, token).ConfigureAwait(false);
                    totalRead += read;
                    long readBucketNow = totalRead >> 18;
                    if (readBucketNow != readBucket)
                    {
                        readBucket = readBucketNow;
                        EntryIngressDiagnostics.Emit("ingress_read", totalRead, totalForwarded, read);
                    }
                    await flow.WriteAsync(clientBuffer.AsMemory(0, read), token).ConfigureAwait(false);
                    totalForwarded += read;
                    if (receiveBufferBytesReached is not null
                        && totalForwarded >= _options.AcceptedReceiveBufferRampAfterBytes)
                        receiveBufferBytesReached.TrySetResult();
                    long forwardedBucketNow = totalForwarded >> 18;
                    if (forwardedBucketNow != forwardedBucket)
                    {
                        forwardedBucket = forwardedBucketNow;
                        EntryIngressDiagnostics.Emit("ingress_forwarded", totalRead, totalForwarded, read);
                    }
                }
            }
            catch
            {
                relayCancellation.Cancel();
                throw;
            }
        }

        async Task PumpFlowToClientAsync()
        {
            try
            {
                while (true)
                {
                    int read = await flow.ReadAsync(flowBuffer, token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        try
                        {
                            client.Shutdown(SocketShutdown.Send);
                        }
                        catch (SocketException)
                        {
                            // The client is already gone; the sibling pump is released by cancellation.
                            relayCancellation.Cancel();
                        }
                        catch (ObjectDisposedException)
                        {
                            relayCancellation.Cancel();
                        }

                        return;
                    }
                    if (read < 0)
                        throw new IOException("The flow returned a negative byte count.");
                    if (downloadLimiter is not null)
                        await downloadLimiter.AcquireAsync(read, token).ConfigureAwait(false);
                    await SendAllAsync(client, flowBuffer.AsMemory(0, read), token).ConfigureAwait(false);
                }
            }
            catch
            {
                relayCancellation.Cancel();
                throw;
            }
        }

        try
        {
            // A clean EOF in one direction is a half-close: the other pump keeps running until its
            // own EOF. Any fault cancels both directions and ends with a closed client connection.
            try
            {
                await Task.WhenAll(PumpClientToFlowAsync(), PumpFlowToClientAsync()).ConfigureAwait(false);
            }
            finally
            {
                relayCancellation.Cancel();
                if (receiveBufferRamp is not null)
                    await receiveBufferRamp.ConfigureAwait(false);
                EntryIngressDiagnostics.Flush();
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(clientBuffer);
            ArrayPool<byte>.Shared.Return(flowBuffer);
        }
    }
}
