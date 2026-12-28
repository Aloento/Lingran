package fabric

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"tsubasa.example/v1/edge/h3/internal/localtrust"
)

func tcpPair(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, ln.Addr().String()
}

func acceptOne(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			ch <- c
		}
	}()
	select {
	case c := <-ch:
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("accept timed out")
		return nil
	}
}

func newTrust(t *testing.T) (key, capability []byte) {
	t.Helper()
	key, err := localtrust.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	capability, err = localtrust.Random(localtrust.CapabilitySize)
	if err != nil {
		t.Fatal(err)
	}
	return key, capability
}

type dialResult struct {
	c   *Conn
	err error
}

func dialAsync(addr string, open Open, maxPayload int, key, capability []byte) <-chan dialResult {
	ch := make(chan dialResult, 1)
	go func() {
		c, err := Dial(context.Background(), addr, open, maxPayload, key, capability)
		ch <- dialResult{c: c, err: err}
	}()
	return ch
}

func waitDial(t *testing.T, ch <-chan dialResult) dialResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(8 * time.Second):
		t.Fatal("Dial did not return")
		return dialResult{}
	}
}

// serverHandshake is the fabric test peer's half of HELLO -> CHALLENGE -> OPEN.
func serverHandshake(t *testing.T, srv net.Conn, key, capability []byte, open Open) {
	t.Helper()
	hello, err := ReadFrame(srv, MaxFramePayload)
	if err != nil || hello.Type != FrameHello || len(hello.Payload) != HandshakePayload {
		t.Fatalf("want HELLO, got %+v err=%v", hello, err)
	}
	clientNonce := hello.Payload[:localtrust.NonceSize]
	if !localtrust.Equal(hello.Payload[localtrust.NonceSize:], localtrust.FabricHello(key, clientNonce)) {
		t.Fatal("client HELLO proof did not verify")
	}
	serverNonce, err := localtrust.Random(localtrust.NonceSize)
	if err != nil {
		t.Fatal(err)
	}
	challenge := append(append([]byte{}, serverNonce...), localtrust.FabricChallenge(key, clientNonce, serverNonce)...)
	if err := WriteFrame(srv, Frame{Type: FrameChallenge, Payload: challenge}); err != nil {
		t.Fatal(err)
	}
	opened, err := ReadFrame(srv, MaxFramePayload)
	if err != nil || opened.Type != FrameOpen || len(opened.Payload) <= localtrust.CapabilitySize {
		t.Fatalf("want authenticated OPEN, got %+v err=%v", opened, err)
	}
	if !localtrust.Equal(opened.Payload[:localtrust.CapabilitySize], capability) {
		t.Fatal("OPEN capability did not match the issued one")
	}
	gotOpen, err := ParseOpen(opened.Payload[localtrust.CapabilitySize:])
	if err != nil || gotOpen != open {
		t.Fatalf("OPEN mismatch: got %+v err=%v want %+v", gotOpen, err, open)
	}
}

func TestConnDialSendRecvClose(t *testing.T) {
	ln, addr := tcpPair(t)
	key, capability := newTrust(t)
	open, _ := NewOpen("sub-1", "jti-1", 1200)
	res := dialAsync(addr, open, 1200, key, capability)
	srv := acceptOne(t, ln)
	serverHandshake(t, srv, key, capability, open)
	dr := waitDial(t, res)
	if dr.err != nil {
		t.Fatal(dr.err)
	}
	defer dr.c.Close()
	if err := dr.c.Send([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	f, err := ReadFrame(srv, 1200)
	if err != nil || f.Type != FrameData || string(f.Payload) != "hello" {
		t.Fatalf("want DATA hello, got %+v %v", f, err)
	}
	if err := WriteFrame(srv, Frame{Type: FrameData, Payload: bytes.Repeat([]byte{7}, 1200)}); err != nil {
		t.Fatal(err)
	}
	p, err := dr.c.Recv()
	if err != nil || len(p) != 1200 {
		t.Fatalf("want 1200-byte DATA, got len=%d err=%v", len(p), err)
	}
	if err := WriteFrame(srv, Frame{Type: FrameClose}); err != nil {
		t.Fatal(err)
	}
	if _, err := dr.c.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("want clean EOF, got %v", err)
	}
	if _, err := dr.c.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("want sticky EOF, got %v", err)
	}
	if err := dr.c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := dr.c.Send([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("want net.ErrClosed after Close, got %v", err)
	}
	if err := dr.c.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestConnUncleanEOFAndViolations(t *testing.T) {
	ln, addr := tcpPair(t)
	key, capability := newTrust(t)
	open, _ := NewOpen("sub-2", "jti-2", 1200)
	res := dialAsync(addr, open, 1200, key, capability)
	srv := acceptOne(t, ln)
	serverHandshake(t, srv, key, capability, open)
	dr := waitDial(t, res)
	if dr.err != nil {
		t.Fatal(dr.err)
	}
	defer dr.c.Close()
	_ = srv.Close()
	if _, err := dr.c.Recv(); !errors.Is(err, ErrEOFWithoutClose) {
		t.Fatalf("want ErrEOFWithoutClose, got %v", err)
	}

	ln2, addr2 := tcpPair(t)
	open2, _ := NewOpen("sub-3", "jti-3", 1200)
	res2 := dialAsync(addr2, open2, 1200, key, capability)
	srv2 := acceptOne(t, ln2)
	serverHandshake(t, srv2, key, capability, open2)
	dr2 := waitDial(t, res2)
	if dr2.err != nil {
		t.Fatal(dr2.err)
	}
	defer dr2.c.Close()
	if err := WriteFrame(srv2, Frame{Type: FrameOpen, Payload: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if _, err := dr2.c.Recv(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("want ErrProtocol, got %v", err)
	}

	// A frame within the wire maximum but above the lane limit is rejected.
	ln3, addr3 := tcpPair(t)
	open3, _ := NewOpen("sub-4", "jti-4", 4)
	res3 := dialAsync(addr3, open3, 4, key, capability)
	srv3 := acceptOne(t, ln3)
	serverHandshake(t, srv3, key, capability, open3)
	dr3 := waitDial(t, res3)
	if dr3.err != nil {
		t.Fatal(dr3.err)
	}
	defer dr3.c.Close()
	if err := WriteFrame(srv3, Frame{Type: FrameData, Payload: []byte("12345")}); err != nil {
		t.Fatal(err)
	}
	if _, err := dr3.c.Recv(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("want ErrProtocol for lane-oversize DATA, got %v", err)
	}
}

func TestConnDialRejectsMismatchedOrMissingTrust(t *testing.T) {
	key, capability := newTrust(t)
	open, _ := NewOpen("sub", "jti", 1200)
	if _, err := Dial(context.Background(), "127.0.0.1:1", open, 1000, key, capability); err == nil {
		t.Fatal("want mismatched max payload error")
	}
	open.MaxDatagramPayload = 0
	if _, err := Dial(context.Background(), "127.0.0.1:1", open, 0, key, capability); err == nil {
		t.Fatal("want invalid OPEN error")
	}
	validOpen, _ := NewOpen("sub", "jti", 1200)
	for i, c := range []struct {
		name string
		key  []byte
		cap  []byte
	}{
		{"missing key", nil, capability},
		{"short key", []byte{1}, capability},
		{"zero key", make([]byte, localtrust.KeySize), capability},
		{"missing capability", key, nil},
		{"short capability", key, []byte{1}},
		{"long capability", key, make([]byte, localtrust.CapabilitySize+1)},
	} {
		if _, err := Dial(context.Background(), "127.0.0.1:1", validOpen, 1200, c.key, c.cap); err == nil {
			t.Fatalf("case %d (%s): want validation error", i, c.name)
		}
	}
}

func TestConnDialRejectsWrongServerProofWithoutSendingOpen(t *testing.T) {
	ln, addr := tcpPair(t)
	key, capability := newTrust(t)
	open, _ := NewOpen("sub-proof", "jti-proof", 1200)
	res := dialAsync(addr, open, 1200, key, capability)
	srv := acceptOne(t, ln)
	hello, err := ReadFrame(srv, MaxFramePayload)
	if err != nil || hello.Type != FrameHello {
		t.Fatalf("want HELLO: %+v %v", hello, err)
	}
	clientNonce := hello.Payload[:localtrust.NonceSize]
	if !localtrust.Equal(hello.Payload[localtrust.NonceSize:], localtrust.FabricHello(key, clientNonce)) {
		t.Fatal("client HELLO proof did not verify")
	}
	serverNonce, _ := localtrust.Random(localtrust.NonceSize)
	badProof := localtrust.FabricChallenge(key, clientNonce, serverNonce)
	badProof[0] ^= 0x01
	challenge := append(append([]byte{}, serverNonce...), badProof...)
	if err := WriteFrame(srv, Frame{Type: FrameChallenge, Payload: challenge}); err != nil {
		t.Fatal(err)
	}
	_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
	if next, err := ReadFrame(srv, MaxFramePayload); err == nil {
		t.Fatalf("client sent frame after an invalid server proof: type=%d len=%d", next.Type, len(next.Payload))
	}
	dr := waitDial(t, res)
	if dr.err == nil {
		t.Fatal("Dial accepted an invalid server proof")
	}
	if dr.c != nil {
		t.Fatal("Dial returned a connection after an invalid server proof")
	}
	if strings.Contains(dr.err.Error(), localtrust.Encode(capability)) || strings.Contains(dr.err.Error(), localtrust.Encode(key)) {
		t.Fatal("Dial error leaked local key or capability")
	}
}

func TestConnSendTimesOutWhenPeerStopsReading(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	c := &Conn{Conn: client, maxPayload: 1200}
	started := time.Now()
	err := c.Send([]byte("synthetic-blocked-data"))
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("Send succeeded although the peer never read")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("Send failed without a bounded timeout: %T", err)
	}
	if elapsed < DialTimeout-250*time.Millisecond || elapsed > DialTimeout+2*time.Second {
		t.Fatalf("Send timeout elapsed %s, want bounded by %s", elapsed, DialTimeout)
	}
}
