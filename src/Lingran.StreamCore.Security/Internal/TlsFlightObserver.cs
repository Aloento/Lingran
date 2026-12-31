using System.Buffers.Binary;

namespace Lingran.StreamCore.Security;

/// <summary>
/// Passively inspects the initial plaintext TLS records to improve failure classification without altering
/// handshake bytes or trusting their contents. On the server it reads ClientHello supported_versions and
/// ALPN; on the client it reads ServerHello selected_version and plaintext alert descriptions.
/// </summary>
internal sealed class TlsFlightObserver
{
    private const int MaxRecordBytes = 32768;
    private const int MaxHandshakeBytes = 16384;
    private readonly bool _observeClientHello;
    private readonly byte[] _records = new byte[MaxRecordBytes];
    private int _recordCount;
    private int _recordOffset;
    private readonly byte[] _handshake = new byte[MaxHandshakeBytes];
    private int _handshakeCount;
    private bool _done;

    internal TlsFlightObserver(bool observeClientHello) => _observeClientHello = observeClientHello;

    internal bool ClientHelloSeen { get; private set; }
    internal bool ClientOffersTls13 { get; private set; }
    internal bool ClientOffersRequiredAlpn { get; private set; }
    internal bool ServerHelloSeen { get; private set; }
    internal ushort? ServerSelectedVersion { get; private set; }
    internal byte? LastAlert { get; private set; }

    internal void Observe(ReadOnlySpan<byte> data)
    {
        if (_done || data.IsEmpty)
            return;
        int available = _records.Length - _recordCount;
        if (available <= 0)
        {
            _done = true;
            return;
        }
        if (data.Length > available)
        {
            data = data[..available];
            _done = true;
        }
        data.CopyTo(_records.AsSpan(_recordCount));
        _recordCount += data.Length;
        ParseRecords();
    }

    private void ParseRecords()
    {
        while (_recordCount - _recordOffset >= 5)
        {
            ReadOnlySpan<byte> header = _records.AsSpan(_recordOffset, 5);
            byte contentType = header[0];
            int length = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(3, 2));
            if (length > 18432)
            {
                _done = true;
                break;
            }
            if (_recordCount - _recordOffset < 5 + length)
                break;
            ReadOnlySpan<byte> payload = _records.AsSpan(_recordOffset + 5, length);
            _recordOffset += 5 + length;

            if (contentType == 21)
            {
                if (payload.Length >= 2)
                {
                    LastAlert = payload[1];
                    if (payload[1] is 70 or 112 or 120)
                    {
                        _done = true;
                        break;
                    }
                }
            }
            else if (contentType == 22)
            {
                AppendHandshake(payload);
                if (_done)
                    break;
            }
            else if (contentType != 20)
            {
                // Application data (encrypted handshake in TLS 1.3) or anything unexpected ends plaintext observation.
                _done = true;
                break;
            }
        }

        if (_recordOffset > 0)
        {
            int remaining = _recordCount - _recordOffset;
            if (remaining > 0)
                Buffer.BlockCopy(_records, _recordOffset, _records, 0, remaining);
            _recordCount = remaining;
            _recordOffset = 0;
        }
    }

    private void AppendHandshake(ReadOnlySpan<byte> payload)
    {
        int available = _handshake.Length - _handshakeCount;
        if (available <= 0)
        {
            _done = true;
            return;
        }
        if (payload.Length > available)
        {
            payload = payload[..available];
            _done = true;
        }
        payload.CopyTo(_handshake.AsSpan(_handshakeCount));
        _handshakeCount += payload.Length;

        int offset = 0;
        while (_handshakeCount - offset >= 4)
        {
            byte messageType = _handshake[offset];
            int length = (_handshake[offset + 1] << 16) | (_handshake[offset + 2] << 8) | _handshake[offset + 3];
            if (length > MaxHandshakeBytes)
            {
                _done = true;
                break;
            }
            if (_handshakeCount - offset < 4 + length)
                break;
            ReadOnlySpan<byte> body = _handshake.AsSpan(offset + 4, length);
            if (_observeClientHello && messageType == 1)
            {
                ParseClientHello(body);
                _done = true;
                offset = _handshakeCount;
                break;
            }
            if (!_observeClientHello && messageType == 2)
            {
                ParseServerHello(body);
                _done = true;
                offset = _handshakeCount;
                break;
            }
            offset += 4 + length;
        }

        if (offset > 0)
        {
            int remaining = _handshakeCount - offset;
            if (remaining > 0)
                Buffer.BlockCopy(_handshake, offset, _handshake, 0, remaining);
            _handshakeCount = remaining;
        }
    }

    private void ParseClientHello(ReadOnlySpan<byte> body)
    {
        ClientHelloSeen = true;
        // legacy_version(2) + random(32) + session_id(1+len) + cipher_suites(2+len) + compression(1+len) + extensions(2+len)
        if (body.Length < 2 + 32 + 1)
            return;
        int position = 34;
        int sessionIdLength = body[position++];
        if (position + sessionIdLength > body.Length) return;
        position += sessionIdLength;
        if (position + 2 > body.Length) return;
        int cipherSuitesLength = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(position, 2));
        position += 2;
        if (position + cipherSuitesLength > body.Length) return;
        position += cipherSuitesLength;
        if (position + 1 > body.Length) return;
        int compressionLength = body[position++];
        if (position + compressionLength > body.Length) return;
        position += compressionLength;
        if (position + 2 > body.Length) return;
        int extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(position, 2));
        position += 2;
        int end = Math.Min(body.Length, position + extensionsLength);

        while (position + 4 <= end)
        {
            int extensionType = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(position, 2));
            int extensionLength = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(position + 2, 2));
            position += 4;
            if (position + extensionLength > end) break;
            ReadOnlySpan<byte> extension = body.Slice(position, extensionLength);
            position += extensionLength;
            if (extensionType == 43)
            {
                // supported_versions: 1-byte list length, then 2-byte versions.
                if (extension.Length >= 1)
                {
                    int listLength = extension[0];
                    int listEnd = Math.Min(extension.Length, 1 + listLength);
                    for (int index = 1; index + 1 < listEnd; index += 2)
                    {
                        ushort version = BinaryPrimitives.ReadUInt16BigEndian(extension.Slice(index, 2));
                        if (version == 0x0304)
                            ClientOffersTls13 = true;
                    }
                }
            }
            else if (extensionType == 16)
            {
                // ALPN: 2-byte list length, then 1-byte length-prefixed protocol names.
                if (extension.Length >= 2)
                {
                    int listLength = BinaryPrimitives.ReadUInt16BigEndian(extension.Slice(0, 2));
                    int listEnd = Math.Min(extension.Length, 2 + listLength);
                    int index = 2;
                    while (index < listEnd)
                    {
                        int protocolLength = extension[index++];
                        if (index + protocolLength > listEnd) break;
                        ReadOnlySpan<byte> protocol = extension.Slice(index, protocolLength);
                        index += protocolLength;
                        if (protocol.SequenceEqual(System.Text.Encoding.ASCII.GetBytes(StreamCoreTlsProtocol.AlpnText)))
                            ClientOffersRequiredAlpn = true;
                    }
                }
            }
        }
    }

    private void ParseServerHello(ReadOnlySpan<byte> body)
    {
        ServerHelloSeen = true;
        // legacy_version(2) + random(32) + session_id(1+len) + cipher_suite(2) + compression(1) + extensions(2+len)
        if (body.Length < 2 + 32 + 1)
        {
            ServerSelectedVersion = 0x0303;
            return;
        }
        int position = 34;
        int sessionIdLength = body[position++];
        if (position + sessionIdLength + 3 > body.Length)
        {
            ServerSelectedVersion = 0x0303;
            return;
        }
        position += sessionIdLength + 2 + 1;
        if (position + 2 > body.Length)
        {
            ServerSelectedVersion = 0x0303;
            return;
        }
        int extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(position, 2));
        position += 2;
        int end = Math.Min(body.Length, position + extensionsLength);
        ushort selected = 0x0303;
        while (position + 4 <= end)
        {
            int extensionType = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(position, 2));
            int extensionLength = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(position + 2, 2));
            position += 4;
            if (position + extensionLength > end) break;
            ReadOnlySpan<byte> extension = body.Slice(position, extensionLength);
            position += extensionLength;
            if (extensionType == 43 && extension.Length == 2)
                selected = BinaryPrimitives.ReadUInt16BigEndian(extension);
        }
        ServerSelectedVersion = selected;
    }
}