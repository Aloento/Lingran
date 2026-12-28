package fabric

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"tsubasa.example/v1/edge/h3/internal/localtrust"
)

// DialTimeout bounds the TCP connect, and separately the post-connect
// HELLO/CHALLENGE/authenticated-OPEN exchange until its deadline is cleared.
const DialTimeout = 3 * time.Second

// Conn is an edge-side local fabric connection for exactly one lane.
type Conn struct {
	net.Conn
	maxPayload int

	writeMu     sync.Mutex
	writeClosed bool

	readMu     sync.Mutex
	readClosed bool

	closeOnce sync.Once
	closeErr  error
}

// Dial connects to the configured local Fabric endpoint, authenticates both
// peers with the per-launch key, then sends OPEN carrying the one-time subject
// capability. The address is validated by the edge configuration.
func Dial(ctx context.Context, address string, open Open, maxPayload int, key, capability []byte) (*Conn, error) {
	if maxPayload < 1 || maxPayload > MaxFramePayload {
		return nil, fmt.Errorf("invalid max payload %d", maxPayload)
	}
	if open.MaxDatagramPayload != maxPayload {
		return nil, fmt.Errorf("OPEN maxDatagramPayload does not match lane limit")
	}
	if !localtrust.ValidKey(key) {
		return nil, fmt.Errorf("invalid local trust key")
	}
	if len(capability) != localtrust.CapabilitySize {
		return nil, fmt.Errorf("invalid fabric capability")
	}
	openJSON, err := open.Marshal()
	if err != nil {
		return nil, err
	}
	payload := make([]byte, 0, len(capability)+len(openJSON))
	payload = append(payload, capability...)
	payload = append(payload, openJSON...)
	clientNonce, err := localtrust.Random(localtrust.NonceSize)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: DialTimeout, KeepAlive: 15 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial fabric: %w", err)
	}
	fail := func() {
		_ = raw.Close()
	}
	_ = raw.SetDeadline(time.Now().Add(DialTimeout))
	hello := append(append([]byte{}, clientNonce...), localtrust.FabricHello(key, clientNonce)...)
	if err := WriteFrame(raw, Frame{Type: FrameHello, Payload: hello}); err != nil {
		fail()
		return nil, fmt.Errorf("write fabric HELLO: %w", err)
	}
	challenge, err := ReadFrame(raw, MaxFramePayload)
	if err != nil {
		fail()
		return nil, fmt.Errorf("read fabric CHALLENGE: %w", err)
	}
	if challenge.Type != FrameChallenge || len(challenge.Payload) != HandshakePayload {
		fail()
		return nil, protocolError("fabric peer did not send CHALLENGE")
	}
	serverNonce := challenge.Payload[:localtrust.NonceSize]
	serverProof := challenge.Payload[localtrust.NonceSize:]
	want := localtrust.FabricChallenge(key, clientNonce, serverNonce)
	if !localtrust.Equal(serverProof, want) {
		fail()
		return nil, errors.New("fabric peer authentication failed")
	}
	if err := WriteFrame(raw, Frame{Type: FrameOpen, Payload: payload}); err != nil {
		fail()
		return nil, fmt.Errorf("write OPEN: %w", err)
	}
	_ = raw.SetDeadline(time.Time{})
	return &Conn{Conn: raw, maxPayload: maxPayload}, nil
}

// Send writes one DATA frame with an opaque payload.
func (c *Conn) Send(payload []byte) error {
	if len(payload) == 0 || len(payload) > c.maxPayload {
		return fmt.Errorf("fabric DATA length %d out of range 1..%d", len(payload), c.maxPayload)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeClosed {
		return net.ErrClosed
	}
	// A lane's invalidation fence waits for an already-entered Send to return.
	// Bound that wait even if the local peer stops reading; the dial deadline
	// was cleared after OPEN, so every DATA write needs its own deadline.
	if err := c.Conn.SetWriteDeadline(time.Now().Add(DialTimeout)); err != nil {
		return err
	}
	// SetWriteDeadline affects writes only (the receive path remains independent).
	// Each Send refreshes the deadline before writing, so it need not be cleared
	// after the frame; leaving it in place saves one syscall per DATA frame.
	return WriteFrame(c.Conn, Frame{Type: FrameData, Payload: payload})
}

// Recv returns the next DATA payload. A CLOSE frame yields io.EOF. Missing
// CLOSE on transport EOF is reported as ErrEOFWithoutClose.
func (c *Conn) Recv() ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readClosed {
		return nil, io.EOF
	}
	f, err := ReadFrame(c.Conn, c.maxPayload)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, ErrEOFWithoutClose
		}
		return nil, err
	}
	switch f.Type {
	case FrameData:
		return f.Payload, nil
	case FrameClose:
		c.readClosed = true
		return nil, io.EOF
	default:
		return nil, protocolError("unexpected %d frame from fabric", f.Type)
	}
}

// Close sends CLOSE once, then closes the local TCP connection. The write is
// best effort; the returned error is from the underlying Close.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.writeMu.Lock()
		if !c.writeClosed {
			c.writeClosed = true
			_ = c.Conn.SetWriteDeadline(time.Now().Add(DialTimeout))
			_ = WriteFrame(c.Conn, Frame{Type: FrameClose})
		}
		c.writeMu.Unlock()
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}
