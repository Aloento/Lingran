package fabric

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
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

func TestConnDialSendRecvClose(t *testing.T) {
	ln, addr := tcpPair(t)
	open, _ := NewOpen("sub-1", "jti-1", 1200)
	type dialRes struct {
		c   *Conn
		err error
	}
	res := make(chan dialRes, 1)
	go func() {
		c, err := Dial(context.Background(), addr, open, 1200)
		res <- dialRes{c, err}
	}()
	srv := acceptOne(t, ln)
	f, err := ReadFrame(srv, 1200)
	if err != nil || f.Type != FrameOpen {
		t.Fatalf("want OPEN, got %+v %v", f, err)
	}
	gotOpen, err := ParseOpen(f.Payload)
	if err != nil || gotOpen != open {
		t.Fatalf("OPEN mismatch: %v %+v", err, gotOpen)
	}
	dr := <-res
	if dr.err != nil {
		t.Fatal(dr.err)
	}
	defer dr.c.Close()
	// edge -> fabric
	if err := dr.c.Send([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	f, err = ReadFrame(srv, 1200)
	if err != nil || f.Type != FrameData || string(f.Payload) != "hello" {
		t.Fatalf("want DATA hello, got %+v %v", f, err)
	}
	// fabric -> edge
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
	open, _ := NewOpen("sub-2", "jti-2", 1200)
	errCh := make(chan error, 1)
	go func() {
		_, err := Dial(context.Background(), addr, open, 1200)
		errCh <- err
	}()
	srv := acceptOne(t, ln)
	if _, err := ReadFrame(srv, 1200); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	_ = srv.Close()
	// Re-establish a connection object to inspect Recv after transport EOF.
	ln2, addr2 := tcpPair(t)
	open2, _ := NewOpen("sub-3", "jti-3", 1200)
	var c *Conn
	res := make(chan struct{})
	go func() {
		defer close(res)
		var err error
		c, err = Dial(context.Background(), addr2, open2, 1200)
		if err != nil {
			t.Errorf("dial: %v", err)
		}
	}()
	srv2 := acceptOne(t, ln2)
	if _, err := ReadFrame(srv2, 1200); err != nil {
		t.Fatal(err)
	}
	<-res
	if c == nil {
		t.Fatal("no Conn")
	}
	defer c.Close()
	_ = srv2.Close()
	if _, err := c.Recv(); !errors.Is(err, ErrEOFWithoutClose) {
		t.Fatalf("want ErrEOFWithoutClose, got %v", err)
	}

	// Fabric must not send OPEN or resend OPEN.
	ln3, addr3 := tcpPair(t)
	open3, _ := NewOpen("sub-4", "jti-4", 1200)
	var c3 *Conn
	res3 := make(chan struct{})
	go func() {
		defer close(res3)
		c3, _ = Dial(context.Background(), addr3, open3, 1200)
	}()
	srv3 := acceptOne(t, ln3)
	if _, err := ReadFrame(srv3, 1200); err != nil {
		t.Fatal(err)
	}
	<-res3
	defer c3.Close()
	_ = WriteFrame(srv3, Frame{Type: FrameOpen, Payload: []byte("{}")})
	if _, err := c3.Recv(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("want ErrProtocol, got %v", err)
	}
	// Oversize relative to lane limit.
	ln4, addr4 := tcpPair(t)
	open4, _ := NewOpen("sub-5", "jti-5", 4)
	errCh4 := make(chan error, 1)
	go func() {
		_, err := Dial(context.Background(), addr4, open4, 4)
		errCh4 <- err
	}()
	srv4 := acceptOne(t, ln4)
	if _, err := ReadFrame(srv4, 4); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh4; err != nil {
		t.Fatal(err)
	}
}

func TestConnDialRejectsMismatchedOpen(t *testing.T) {
	open, _ := NewOpen("sub", "jti", 1200)
	if _, err := Dial(context.Background(), "127.0.0.1:1", open, 1000); err == nil {
		t.Fatal("want mismatch error")
	}
	// Invalid OPEN is rejected before any dial is attempted.
	open.MaxDatagramPayload = 0
	if _, err := Dial(context.Background(), "127.0.0.1:1", open, 0); err == nil {
		t.Fatal("want invalid OPEN error")
	}
}
