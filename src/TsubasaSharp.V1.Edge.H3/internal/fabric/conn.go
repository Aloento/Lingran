package fabric

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// DialTimeout bounds the TCP connect and the initial OPEN frame write.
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

// Dial connects to the configured local Fabric endpoint and sends OPEN as the
// first frame. The address is validated by the edge configuration.
func Dial(ctx context.Context, address string, open Open, maxPayload int) (*Conn, error) {
	if maxPayload < 1 || maxPayload > MaxFramePayload {
		return nil, fmt.Errorf("invalid max payload %d", maxPayload)
	}
	if open.MaxDatagramPayload != maxPayload {
		return nil, fmt.Errorf("OPEN maxDatagramPayload does not match lane limit")
	}
	payload, err := open.Marshal()
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: DialTimeout, KeepAlive: 15 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial fabric: %w", err)
	}
	_ = raw.SetWriteDeadline(time.Now().Add(DialTimeout))
	err = WriteFrame(raw, Frame{Type: FrameOpen, Payload: payload})
	_ = raw.SetWriteDeadline(time.Time{})
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("write OPEN: %w", err)
	}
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
