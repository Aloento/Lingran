// Package fabric defines the local, loopback-only frame contract between the
// h3-edge sidecar and the .NET Fabric session adapter. It carries opaque TS1
// payloads and session metadata, never bearer credentials.
package fabric

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	// Version is the only frame format version currently defined.
	Version = 1
	// HeaderSize is the fixed frame header size.
	HeaderSize = 8
	// MaxFramePayload bounds every frame. DATA payloads are further bounded by
	// the per-lane MaxDatagramPayload negotiated in OPEN.
	MaxFramePayload = 2048
	// MaxOpenPayload bounds the JSON OPEN frame.
	MaxOpenPayload = 1024
)

// FrameType identifies the kind of frame on the local fabric connection.
type FrameType uint8

const (
	// FrameOpen is sent exactly once by the edge after HELLO and CHALLENGE,
	// before any DATA. Its payload begins with the raw 32-byte capability.
	FrameOpen FrameType = 1
	// FrameData carries one opaque TS1 datagram payload in either direction.
	FrameData FrameType = 2
	// FrameClose is the terminal frame in either direction; payload must be empty.
	FrameClose FrameType = 3
	// FrameHello carries clientNonce || HMAC for the local fabric handshake.
	FrameHello FrameType = 4
	// FrameChallenge carries serverNonce || HMAC for the local fabric handshake.
	FrameChallenge FrameType = 5
)

// HandshakePayload is the fixed nonce-plus-proof payload of HELLO and CHALLENGE.
const HandshakePayload = 32 + 32

// ErrProtocol marks a malformed or out-of-order fabric frame.
var ErrProtocol = errors.New("fabric protocol error")

// ErrEOFWithoutClose reports that the TCP peer went away without sending CLOSE.
var ErrEOFWithoutClose = errors.New("fabric peer closed transport without CLOSE")

// Frame is a single decoded fabric frame.
type Frame struct {
	Type    FrameType
	Payload []byte
}

func protocolError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, args...))
}

// ReadFrame reads one frame from r. IO errors are returned as-is; framing
// violations wrap ErrProtocol. An empty clean read returns io.EOF.
func ReadFrame(r io.Reader, maxPayload int) (Frame, error) {
	if maxPayload < 1 || maxPayload > MaxFramePayload {
		return Frame{}, protocolError("invalid frame payload bound %d", maxPayload)
	}
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	if hdr[0] != Version {
		return Frame{}, protocolError("unsupported version %d", hdr[0])
	}
	if hdr[2] != 0 || hdr[3] != 0 {
		return Frame{}, protocolError("non-zero reserved field")
	}
	typ := FrameType(hdr[1])
	n := binary.BigEndian.Uint32(hdr[4:8])
	switch typ {
	case FrameOpen:
		if n == 0 || n > MaxOpenPayload {
			return Frame{}, protocolError("OPEN length %d out of range", n)
		}
	case FrameData:
		if n == 0 || n > uint32(maxPayload) {
			return Frame{}, protocolError("DATA length %d out of range", n)
		}
	case FrameClose:
		if n != 0 {
			return Frame{}, protocolError("CLOSE must have an empty payload")
		}
	case FrameHello, FrameChallenge:
		if n != HandshakePayload {
			return Frame{}, protocolError("handshake payload length %d out of range", n)
		}
	default:
		return Frame{}, protocolError("unknown frame type %d", typ)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return Frame{}, err
	}
	return Frame{Type: typ, Payload: payload}, nil
}

var frameBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, HeaderSize+MaxFramePayload)
		return &buf
	},
}

// WriteFrame encodes one frame and writes it with a single Write call.
func WriteFrame(w io.Writer, f Frame) error {
	var n int
	switch f.Type {
	case FrameOpen:
		n = len(f.Payload)
		if n == 0 || n > MaxOpenPayload {
			return protocolError("OPEN length %d out of range", n)
		}
	case FrameData:
		n = len(f.Payload)
		if n == 0 || n > MaxFramePayload {
			return protocolError("DATA length %d out of range", n)
		}
	case FrameClose:
		if len(f.Payload) != 0 {
			return protocolError("CLOSE must have an empty payload")
		}
	case FrameHello, FrameChallenge:
		n = len(f.Payload)
		if n != HandshakePayload {
			return protocolError("handshake payload length %d out of range", n)
		}
	default:
		return protocolError("unknown frame type %d", f.Type)
	}
	// DATA frames are frequent and small. Reuse their scratch buffers; an
	// io.Writer must not retain its input slice after Write returns.
	buf := frameBufferPool.Get().(*[]byte)
	defer frameBufferPool.Put(buf)
	frame := (*buf)[:HeaderSize+n]
	frame[0] = Version
	frame[1] = byte(f.Type)
	binary.BigEndian.PutUint32(frame[4:8], uint32(n))
	copy(frame[HeaderSize:], f.Payload)
	_, err := w.Write(frame)
	return err
}
