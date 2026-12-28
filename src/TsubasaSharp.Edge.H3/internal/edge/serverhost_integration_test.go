//go:build integration

package edge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// serverHostProbeReady is read from a private pipe. Its values are ephemeral
// loopback test material and are never written to a log or committed file.
type serverHostProbeReady struct {
	Port    int    `json:"port"`
	H3Port  int    `json:"h3Port"`
	SHA256  string `json:"sha256"`
	Bearer  string `json:"bearer"`
	Subject string `json:"subject"`
	TokenID string `json:"tokenId"`
}

type serverHostProbeAck struct {
	Command    string `json:"command"`
	OK         bool   `json:"ok"`
	Bearer     string `json:"bearer"`
	Subject    string `json:"subject"`
	TokenID    string `json:"tokenId"`
	LifetimeMs int    `json:"lifetimeMs"`
	Started    int    `json:"started"`
	Active     int    `json:"active"`
	Closed     int    `json:"closed"`
}

type serverHostProbe struct {
	ready   serverHostProbeReady
	stdin   io.WriteCloser
	stdout  *bufio.Reader
	stderr  *syncBuffer
	mu      sync.Mutex
	stopped bool
	done    chan struct{}
	exitErr error
}

func startServerHostProbe(t *testing.T) *serverHostProbe {
	t.Helper()
	dll := os.Getenv("H3_SERVERHOST_PROBE_DLL")
	edge := os.Getenv("H3_SERVERHOST_PROBE_EDGE")
	if dll == "" {
		t.Skip("H3_SERVERHOST_PROBE_DLL and H3_SERVERHOST_PROBE_EDGE are required for the ServerHost H3 probe")
	}
	if edge == "" {
		t.Fatal("H3_SERVERHOST_PROBE_EDGE is required with H3_SERVERHOST_PROBE_DLL")
	}
	dotnet := os.Getenv("H3_DOTNET")
	if dotnet == "" {
		dotnet = "dotnet"
	}
	cmd := exec.Command(dotnet, dll, "normal")
	cmd.Env = append(os.Environ(), "H3_SERVERHOST_PROBE_EDGE="+edge)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("ServerHost probe stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("ServerHost probe stdout: %v", err)
	}
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start ServerHost probe: %v", err)
	}
	h := &serverHostProbe{stdin: stdin, stdout: bufio.NewReader(stdout), stderr: stderr, done: make(chan struct{})}
	go func() {
		h.exitErr = cmd.Wait()
		close(h.done)
	}()
	t.Cleanup(func() {
		if _, err := h.stop(t, 20*time.Second); err != nil {
			t.Errorf("ServerHost probe did not stop cleanly: %v; stderr=%s", err, h.stderr.String())
		}
	})

	type readyLine struct {
		line string
		err  error
	}
	ch := make(chan readyLine, 1)
	go func() {
		line, err := h.stdout.ReadString('\n')
		ch <- readyLine{line: line, err: err}
	}()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("read ServerHost probe ready line: %v; stderr=%s", got.err, h.stderr.String())
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(got.line)), &h.ready); err != nil {
			t.Fatalf("decode ServerHost probe ready line: %v", err)
		}
	case <-time.After(25 * time.Second):
		t.Fatalf("timed out waiting for the ServerHost probe ready line; stderr=%s", h.stderr.String())
	}
	if h.ready.Port <= 0 || h.ready.H3Port <= 0 || h.ready.SHA256 == "" || h.ready.Bearer == "" || h.ready.Subject == "" || h.ready.TokenID == "" {
		t.Fatal("ServerHost probe ready line is missing a required field")
	}
	return h
}

func (h *serverHostProbe) stop(t *testing.T, timeout time.Duration) (bool, error) {
	t.Helper()
	h.mu.Lock()
	if !h.stopped {
		h.stopped = true
		_, _ = io.WriteString(h.stdin, "stop\n")
		_ = h.stdin.Close()
	}
	h.mu.Unlock()
	select {
	case <-h.done:
		return true, h.exitErr
	case <-time.After(timeout):
		return false, fmt.Errorf("probe did not exit within %s", timeout)
	}
}

func (h *serverHostProbe) command(t *testing.T, command string) serverHostProbeAck {
	t.Helper()
	if _, err := io.WriteString(h.stdin, command+"\n"); err != nil {
		t.Fatalf("write ServerHost probe command %q: %v", command, err)
	}
	type ackLine struct {
		line string
		err  error
	}
	ch := make(chan ackLine, 1)
	go func() {
		line, err := h.stdout.ReadString('\n')
		ch <- ackLine{line: line, err: err}
	}()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("read ServerHost probe ack for %q: %v; stderr=%s", command, got.err, h.stderr.String())
		}
		var ack serverHostProbeAck
		if err := json.Unmarshal([]byte(strings.TrimSpace(got.line)), &ack); err != nil {
			t.Fatalf("decode ServerHost probe ack for %q: %v", command, err)
		}
		if ack.Command != strings.Fields(command)[0] || !ack.OK {
			t.Fatalf("ServerHost probe command %q failed: command=%q ok=%v", command, ack.Command, ack.OK)
		}
		return ack
	case <-time.After(7 * time.Second):
		t.Fatalf("timed out waiting for ServerHost probe ack for %q", command)
	}
	return serverHostProbeAck{}
}

// pinnedTLS verifies the exact self-signed leaf certificate generated for this
// probe by ServerHost. No system trust or hostname check is involved; this is
// loopback-only synthetic test material.
func pinnedTLS(fingerprint string) (*tls.Config, error) {
	pin, err := hex.DecodeString(fingerprint)
	if err != nil || len(pin) != sha256.Size {
		return nil, fmt.Errorf("invalid pinned certificate fingerprint")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true, // verification is replaced by the exact leaf pin below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return fmt.Errorf("server did not provide a certificate")
			}
			digest := sha256.Sum256(raw[0])
			if !bytes.Equal(digest[:], pin) {
				return fmt.Errorf("server leaf certificate did not match the ServerHost certificate status pin")
			}
			return nil
		},
	}, nil
}

func newServerHostClient(t *testing.T, ready serverHostProbeReady) *h3Client {
	t.Helper()
	tlsConf, err := pinnedTLS(ready.SHA256)
	if err != nil {
		t.Fatalf("ServerHost TLS pin: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addr := fmt.Sprintf("127.0.0.1:%d", ready.H3Port)
	conn, err := quic.DialAddr(ctx, addr, tlsConf, &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 4 * time.Second, MaxIdleTimeout: 20 * time.Second})
	if err != nil {
		t.Fatalf("dial ServerHost HTTP/3: %v", err)
	}
	tr := &http3.Transport{EnableDatagrams: true}
	cc := tr.NewClientConn(conn)
	c := &h3Client{env: &testEnv{t: t, addr: addr}, conn: conn, tr: tr, cc: cc}
	t.Cleanup(c.close)
	select {
	case <-cc.ReceivedSettings():
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ServerHost HTTP/3 settings")
	}
	return c
}

func ts1ControlPacket(sequence uint32, recordType byte, controlID uint32) []byte {
	packet := make([]byte, 16)
	packet[0] = 1 // TS1 protocol version 1; flags and reserved bytes remain zero.
	binary.BigEndian.PutUint32(packet[4:8], sequence)
	packet[8] = recordType
	binary.BigEndian.PutUint16(packet[10:12], 4)
	binary.BigEndian.PutUint32(packet[12:16], controlID)
	return packet
}

func hasTS1Pong(packet []byte, wantID uint32) bool {
	if len(packet) < 8 || packet[0] != 1 {
		return false
	}
	for offset := 8; offset+4 <= len(packet); {
		typ := packet[offset]
		length := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		offset += 4
		if length < 0 || offset+length > len(packet) {
			return false
		}
		if typ == 0x09 && length == 4 && binary.BigEndian.Uint32(packet[offset:offset+length]) == wantID {
			return true
		}
		offset += length
	}
	return false
}

// pingThroughTs1Session sends a real TS1 PING datagram and waits for the PONG
// produced by the existing .NET TS1 runtime (not application data or an echo).
func pingThroughTs1Session(t *testing.T, stream *http3.RequestStream, sequence, pingID uint32) time.Duration {
	t.Helper()
	started := time.Now()
	if err := stream.SendDatagram(ts1ControlPacket(sequence, 0x08, pingID)); err != nil {
		t.Fatalf("send TS1 PING datagram: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		packet, err := stream.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("waiting for TS1 PONG: %v", err)
		}
		if hasTS1Pong(packet, pingID) {
			return time.Since(started)
		}
	}
}

// TestServerHostH3RealProcessIntegration drives the actual ServerHost composition,
// its private .NET services and the opt-in h3-edge child over loopback HTTP/3.
func TestServerHostH3RealProcessIntegration(t *testing.T) {
	host := startServerHostProbe(t)
	if host.ready.Port != host.ready.H3Port {
		t.Fatalf("default UDP port should reuse the bound TCP port number")
	}
	c := newServerHostClient(t, host.ready)
	state := c.conn.ConnectionState()
	if state.TLS.NegotiatedProtocol != "h3" {
		t.Fatalf("ALPN=%q, want h3", state.TLS.NegotiatedProtocol)
	}
	if state.Used0RTT {
		t.Fatal("client used 0-RTT")
	}
	if !state.SupportsDatagrams.Remote || !state.SupportsDatagrams.Local {
		t.Fatalf("QUIC datagrams were not negotiated: %+v", state.SupportsDatagrams)
	}
	settings := c.cc.Settings()
	if settings == nil || !settings.EnableDatagrams || !settings.EnableExtendedConnect || len(settings.Other) != 0 {
		t.Fatalf("server HTTP/3 settings are not the RFC 9297/9220-only set: %+v", settings)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	addr := c.env.addr

	coverReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/", nil)
	if err != nil {
		t.Fatalf("build capture GET: %v", err)
	}
	coverResp, coverBody, err := c.do(coverReq)
	if err != nil {
		t.Fatalf("ordinary HTTP/3 cover GET: %v", err)
	}
	if coverResp.StatusCode != http.StatusOK || !strings.Contains(string(coverBody), "H3 Sidecar Probe") || !strings.Contains(strings.ToLower(coverResp.Header.Get("Content-Type")), "text/html") {
		t.Fatalf("ordinary cover response was not the configured Welcome handler: status=%d content-type=%q bytes=%d", coverResp.StatusCode, coverResp.Header.Get("Content-Type"), len(coverBody))
	}

	unknownSecret := make([]byte, 32)
	if _, err := rand.Read(unknownSecret); err != nil {
		t.Fatalf("generate synthetic unknown bearer: %v", err)
	}
	unknownBearer := base64.RawURLEncoding.EncodeToString(unknownSecret)
	if unknownBearer == host.ready.Bearer {
		t.Fatal("synthetic unknown bearer equals issued bearer")
	}
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", "Bearer "+unknownBearer)

	valid := "Bearer " + host.ready.Bearer
	first, firstResp := c.openTS1OK(t, ctx, valid)
	second, secondResp := c.openTS1OK(t, ctx, valid)
	pingFirst := pingThroughTs1Session(t, first, 0, 0x10203041)
	pingSecond := pingThroughTs1Session(t, second, 0, 0x10203042)
	waitFor(t, 5*time.Second, "two real ServerHost TS1 handlers to start", func() bool {
		s := host.command(t, "stats")
		return s.Started == 2 && s.Active == 2 && s.Closed == 0
	})

	closedLane := func(stream *http3.RequestStream, resp *http.Response, timeout time.Duration) time.Duration {
		t.Helper()
		started := time.Now()
		body, err := readTS1Body(t, stream, resp, timeout)
		if err == nil {
			t.Fatalf("invalidated TS1 lane stayed open with body=%q", body)
		}
		_ = resp.Body.Close()
		if err := stream.SendDatagram(pattern(16, 91)); err == nil {
			dctx, dcancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			got, recvErr := stream.ReceiveDatagram(dctx)
			dcancel()
			if recvErr == nil {
				t.Fatalf("received %d-byte datagram after invalidation", len(got))
			}
		}
		return time.Since(started)
	}

	revoked := host.command(t, "revoke")
	if revoked.Command != "revoke" {
		t.Fatal("revoke was not acknowledged")
	}
	firstClosed := closedLane(first, firstResp, 5*time.Second)
	secondClosed := closedLane(second, secondResp, 5*time.Second)
	waitFor(t, 4*time.Second, "real TS1 handlers to finish after revocation", func() bool {
		s := host.command(t, "stats")
		return s.Started == 2 && s.Active == 0 && s.Closed == 2
	})
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", valid)

	fresh := host.command(t, "issue 60000")
	if fresh.Bearer == "" || fresh.Subject == "" || fresh.TokenID == "" || fresh.LifetimeMs != 60000 {
		t.Fatal("fresh issue ack lacks ephemeral token fields")
	}
	oldLane, oldResp := c.openTS1OK(t, ctx, "Bearer "+fresh.Bearer)
	pingRotate := pingThroughTs1Session(t, oldLane, 0, 0x10203043)
	rotated := host.command(t, "rotate")
	if rotated.Bearer == "" || rotated.Subject != fresh.Subject || rotated.TokenID == "" || rotated.TokenID == fresh.TokenID || rotated.Bearer == fresh.Bearer {
		t.Fatal("rotation did not return a distinct successor for the same device")
	}
	rotatedClosed := closedLane(oldLane, oldResp, 5*time.Second)
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", "Bearer "+fresh.Bearer)
	successor, successorResp := c.openTS1OK(t, ctx, "Bearer "+rotated.Bearer)
	pingSuccessor := pingThroughTs1Session(t, successor, 0, 0x10203044)
	if err := successor.Close(); err != nil {
		t.Fatalf("close successor lane: %v", err)
	}
	if body, err := readTS1Body(t, successor, successorResp, 5*time.Second); err != nil || len(body) != 0 {
		t.Fatalf("successor clean end: body=%q err=%v", body, err)
	}
	_ = successorResp.Body.Close()
	var statsAfterRotate serverHostProbeAck
	waitFor(t, 4*time.Second, "real TS1 handler to finish after clean successor end", func() bool {
		statsAfterRotate = host.command(t, "stats")
		return statsAfterRotate.Started == 4 && statsAfterRotate.Active == 0 && statsAfterRotate.Closed == 4
	})
	_ = statsAfterRotate

	expiring := host.command(t, "issue 3000")
	if expiring.Bearer == "" || expiring.LifetimeMs != 3000 {
		t.Fatal("expiring issue ack lacks ephemeral token fields")
	}
	expiringLane, expiringResp := c.openTS1OK(t, ctx, "Bearer "+expiring.Bearer)
	pingExpiring := pingThroughTs1Session(t, expiringLane, 0, 0x10203045)
	expiryClosed := closedLane(expiringLane, expiringResp, 8*time.Second)
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", "Bearer "+expiring.Bearer)
	waitFor(t, 4*time.Second, "expired TS1 handler to finish", func() bool {
		s := host.command(t, "stats")
		return s.Started == 5 && s.Active == 0 && s.Closed == 5
	})

	t.Logf("actual ServerHost HTTP/3 cover GET, RFC9297-only settings, PONGs via real TS1 runtime (first=%v second=%v rotate=%v successor=%v expiring=%v), revocation two-lane close waits (%v,%v), rotation old-token close wait=%v, expiry close wait=%v", pingFirst, pingSecond, pingRotate, pingSuccessor, pingExpiring, firstClosed, secondClosed, rotatedClosed, expiryClosed)
	if stopped, err := host.stop(t, 10*time.Second); !stopped || err != nil {
		t.Fatalf("graceful ServerHost probe stop: stopped=%v err=%v stderr=%s", stopped, err, host.stderr.String())
	}
	assertLoopbackPortsRebindable(t, host.ready.Port, host.ready.H3Port)

	collision := runServerHostCollisionProbe(t)
	if !collision.Failed || collision.ErrorCode != "host.h3_startup_failed" || !collision.TCPReleased {
		t.Fatalf("occupied UDP listener result: %+v", collision)
	}
}

type collisionResult struct {
	Failed      bool   `json:"failed"`
	ErrorCode   string `json:"errorCode"`
	TCPReleased bool   `json:"tcpReleased"`
}

func runServerHostCollisionProbe(t *testing.T) collisionResult {
	t.Helper()
	dll := os.Getenv("H3_SERVERHOST_PROBE_DLL")
	edge := os.Getenv("H3_SERVERHOST_PROBE_EDGE")
	dotnet := os.Getenv("H3_DOTNET")
	if dotnet == "" {
		dotnet = "dotnet"
	}
	occupied, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("reserve synthetic UDP collision port: %v", err)
	}
	defer occupied.Close()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve synthetic TCP port: %v", err)
	}
	tcpPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	udpPort := occupied.LocalAddr().(*net.UDPAddr).Port
	cmd := exec.Command(dotnet, dll, "udp-collision")
	cmd.Env = append(os.Environ(),
		"H3_SERVERHOST_PROBE_EDGE="+edge,
		fmt.Sprintf("H3_PROBE_TCP_PORT=%d", tcpPort),
		fmt.Sprintf("H3_PROBE_UDP_PORT=%d", udpPort))
	started := time.Now()
	output, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			t.Fatalf("collision probe failed: %v stderr=%s", err, exitErr.Stderr)
		}
		t.Fatalf("run collision probe: %v", err)
	}
	var result collisionResult
	if err := json.Unmarshal(bytes.TrimSpace(output), &result); err != nil {
		t.Fatalf("decode collision result: %v output=%q", err, output)
	}
	if elapsed := time.Since(started); elapsed > 12*time.Second {
		t.Fatalf("collision rollback was unexpectedly slow: %s", elapsed)
	}
	t.Logf("occupied UDP port failed the real ServerHost start/rollback cleanly; TCP listener was released: %+v", result)
	return result
}

func assertLoopbackPortsRebindable(t *testing.T, tcpPort, udpPort int) {
	t.Helper()
	tcpListener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", tcpPort))
	if err != nil {
		t.Fatalf("HTTPS TCP port stayed bound after stop: %v", err)
	}
	_ = tcpListener.Close()
	udpListener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatalf("HTTP/3 UDP port stayed bound after stop: %v", err)
	}
	_ = udpListener.Close()
}
