//go:build integration

package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// startConfigProbe launches ServerHost from the strict on-disk configuration,
// without programmatic H3 options or an injected lane handler.
func startConfigProbe(t *testing.T, configPath string) *serverHostProbe {
	t.Helper()
	dll := os.Getenv("H3_SERVERHOST_PROBE_DLL")
	if dll == "" {
		t.Skip("H3_SERVERHOST_PROBE_DLL is required for the config-driven ServerHost probe")
	}
	dotnet := os.Getenv("H3_DOTNET")
	if dotnet == "" {
		dotnet = "dotnet"
	}
	cmd := exec.Command(dotnet, dll, "config", configPath)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("config probe stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("config probe stdout: %v", err)
	}
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start config probe: %v", err)
	}
	h := &serverHostProbe{stdin: stdin, stdout: bufio.NewReader(stdout), stderr: stderr, done: make(chan struct{})}
	go func() { h.exitErr = cmd.Wait(); close(h.done) }()
	t.Cleanup(func() {
		if _, err := h.stop(t, 20*time.Second); err != nil {
			t.Errorf("config probe did not stop cleanly: %v; stderr=%s", err, h.stderr.String())
		}
	})
	type readyResult struct {
		line string
		err  error
	}
	ch := make(chan readyResult, 1)
	go func() { line, err := h.stdout.ReadString('\n'); ch <- readyResult{line, err} }()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("read config probe ready line: %v; stderr=%s", got.err, h.stderr.String())
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(got.line)), &h.ready); err != nil {
			t.Fatalf("decode config probe ready line: %v", err)
		}
	case <-time.After(25 * time.Second):
		t.Fatalf("timed out waiting for the config probe ready line; stderr=%s", h.stderr.String())
	}
	if h.ready.Port <= 0 || h.ready.H3Port <= 0 || h.ready.SHA256 == "" || h.ready.Bearer == "" || h.ready.Subject == "" || h.ready.TokenID == "" {
		t.Fatal("config probe ready line is missing a required field")
	}
	return h
}

// tcpEcho is a synthetic loopback TCP origin. It counts actual accepted TCP connections.
type tcpEcho struct {
	port     int
	accepted atomic.Int64
	active   atomic.Int64
}

func startTCPEcho(t *testing.T) *tcpEcho {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start loopback echo origin: %v", err)
	}
	e := &tcpEcho{port: listener.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			e.accepted.Add(1)
			e.active.Add(1)
			go func() {
				defer conn.Close()
				defer e.active.Add(-1)
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return e
}

// writeConfigProbeFixture emits a strict server configuration using only loopback,
// an ephemeral synthetic token store directory and a test self-signed certificate.
func writeConfigProbeFixture(t *testing.T, edge string, echo *tcpEcho) string {
	t.Helper()
	dir := t.TempDir()
	store := filepath.Join(dir, "tokens")
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatalf("create synthetic token store directory: %v", err)
	}
	absEdge, err := filepath.Abs(edge)
	if err != nil {
		t.Fatalf("resolve synthetic edge path: %v", err)
	}
	doc := map[string]any{
		"version":     1,
		"domains":     []string{"cover.example"},
		"listeners":   []map[string]any{{"id": "primary", "bind": "127.0.0.1", "port": 443}},
		"certificate": map[string]any{"kind": "selfSigned", "acknowledgeRisk": true},
		"cover":       map[string]any{"mode": "welcome", "welcome": map[string]any{"brandName": "H3 Config Probe"}},
		"h3": map[string]any{
			"edgeExecutablePath":  filepath.ToSlash(absEdge),
			"listenerId":          "primary",
			"port":                0,
			"tokenStoreDirectory": filepath.ToSlash(store),
			"allow":               []map[string]any{{"cidr": "127.0.0.1/32", "ports": []int{echo.port}}},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("encode config probe fixture: %v", err)
	}
	path := filepath.Join(dir, "server.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write config probe fixture: %v", err)
	}
	return path
}

type testRecord struct {
	typ  byte
	body []byte
}

func decodeTestPacket(packet []byte) ([]testRecord, error) {
	if len(packet) < 8 || packet[0] != 1 || packet[1] != 0 {
		return nil, fmt.Errorf("unexpected TS1 packet header")
	}
	var records []testRecord
	for offset := 8; offset < len(packet); {
		if offset+4 > len(packet) {
			return nil, fmt.Errorf("truncated record header")
		}
		typ := packet[offset]
		length := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		offset += 4
		if offset+length > len(packet) {
			return nil, fmt.Errorf("truncated record body")
		}
		records = append(records, testRecord{typ: typ, body: packet[offset : offset+length]})
		offset += length
	}
	return records, nil
}

func testTS1Packet(seq uint32, typ byte, body []byte) []byte {
	p := make([]byte, 8+4+len(body))
	p[0] = 1
	binary.BigEndian.PutUint32(p[4:8], seq)
	p[8] = typ
	binary.BigEndian.PutUint16(p[10:12], uint16(len(body)))
	copy(p[12:], body)
	return p
}

func testFlowOpen(flowID uint32) []byte {
	body := make([]byte, 28)
	binary.BigEndian.PutUint32(body[0:4], flowID)
	body[4] = 2 // reliable bytes
	body[5] = 4 // priority
	binary.BigEndian.PutUint32(body[8:12], 512)
	binary.BigEndian.PutUint32(body[12:16], 8)
	binary.BigEndian.PutUint16(body[16:18], 64)
	binary.BigEndian.PutUint16(body[18:20], 4)
	return body
}

func testFlowData(flowID uint32, unit uint64, payload []byte) []byte {
	body := make([]byte, 12+len(payload))
	binary.BigEndian.PutUint32(body[0:4], flowID)
	binary.BigEndian.PutUint64(body[4:12], unit)
	copy(body[12:], payload)
	return body
}

// ts1TCPExitEcho exercises the existing real TS1 reliable-byte flow and TcpExit
// application header, not a sidecar echo handler. It only implements the tiny
// client subset needed for one loopback request.
func ts1TCPExitEcho(t *testing.T, stream *http3.RequestStream, seq *uint32, flowID uint32, port int, payload []byte) time.Duration {
	t.Helper()
	started := time.Now()
	openSeq := *seq
	*seq++
	if err := stream.SendDatagram(testTS1Packet(openSeq, 0x01, testFlowOpen(flowID))); err != nil {
		t.Fatalf("send TS1 FLOW_OPEN: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := false
	for !accepted {
		packet, err := stream.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("wait TS1 FLOW_ACCEPT: %v", err)
		}
		records, err := decodeTestPacket(packet)
		if err != nil {
			t.Fatalf("decode TS1 FLOW_ACCEPT datagram: %v", err)
		}
		for _, record := range records {
			if record.typ == 0x0a && len(record.body) >= 2 {
				t.Fatalf("TS1 session error=0x%04x while opening flow", binary.BigEndian.Uint16(record.body[:2]))
			}
			if record.typ == 0x03 {
				t.Fatalf("TS1 flow was refused: reason=%d", record.body[0])
			}
			if record.typ == 0x02 && len(record.body) == 28 && binary.BigEndian.Uint32(record.body[0:4]) == flowID {
				accepted = true
			}
		}
	}
	request := []byte{1, 1, 4, byte(port >> 8), byte(port)}
	request = append(request, 127, 0, 0, 1)
	request = append(request, payload...)
	dataSeq := *seq
	*seq++
	if err := stream.SendDatagram(testTS1Packet(dataSeq, 0x10, testFlowData(flowID, 0, request))); err != nil {
		t.Fatalf("send TS1 TCP exit request and payload: %v", err)
	}
	var received []byte
	want := append([]byte{1, 0}, payload...)
	var nextUnit uint64
	for len(received) < len(want) {
		packet, err := stream.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("wait TS1 echo after %d response bytes: %v", len(received), err)
		}
		records, err := decodeTestPacket(packet)
		if err != nil {
			t.Fatalf("decode TS1 echo datagram: %v", err)
		}
		for _, record := range records {
			if record.typ != 0x10 || len(record.body) < 13 || binary.BigEndian.Uint32(record.body[0:4]) != flowID {
				continue
			}
			unit := binary.BigEndian.Uint64(record.body[4:12])
			if unit == nextUnit {
				received = append(received, record.body[12:]...)
				nextUnit++
			} else if unit > nextUnit {
				t.Fatalf("reliable response skipped unit %d while waiting for %d", unit, nextUnit)
			}
		}
	}
	if !bytes.Equal(received, want) {
		t.Fatalf("TCP exit response did not match success header plus payload: got=%x want=%x", received, want)
	}
	return time.Since(started)
}

// TestServerHostH3ConfigRealProcessIntegration uses the real plan/serve mapping
// from ServerConfig.H3 to the existing TCP exit, real bearer store and Go edge.
func TestServerHostH3ConfigRealProcessIntegration(t *testing.T) {
	edge := os.Getenv("H3_SERVERHOST_PROBE_EDGE")
	if edge == "" {
		t.Skip("H3_SERVERHOST_PROBE_EDGE and H3_SERVERHOST_PROBE_DLL are required for the config probe")
	}
	echo := startTCPEcho(t)
	configPath := writeConfigProbeFixture(t, edge, echo)
	host := startConfigProbe(t, configPath)
	if host.ready.Port != host.ready.H3Port {
		t.Fatalf("default port 0 should reuse bound TCP port, got TCP=%d UDP=%d", host.ready.Port, host.ready.H3Port)
	}
	c := newServerHostClient(t, host.ready)
	state := c.conn.ConnectionState()
	if state.TLS.NegotiatedProtocol != "h3" || state.Used0RTT {
		t.Fatalf("unexpected ALPN/0-RTT state: %q %v", state.TLS.NegotiatedProtocol, state.Used0RTT)
	}
	settings := c.cc.Settings()
	if settings == nil || !settings.EnableDatagrams || !settings.EnableExtendedConnect || len(settings.Other) != 0 {
		t.Fatalf("not RFC9297/9220-only server settings: %+v", settings)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	addr := c.env.addr
	coverReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/", nil)
	coverResp, coverBody, err := c.do(coverReq)
	if err != nil {
		t.Fatalf("ordinary cover GET: %v", err)
	}
	if coverResp.StatusCode != 200 || !strings.Contains(string(coverBody), "H3 Config Probe") || !strings.Contains(strings.ToLower(coverResp.Header.Get("Content-Type")), "text/html") {
		t.Fatalf("cover response is not configured Welcome: status=%d type=%q bytes=%d", coverResp.StatusCode, coverResp.Header.Get("Content-Type"), len(coverBody))
	}
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n")
	valid := "Bearer " + host.ready.Bearer
	first, firstResp := c.openTS1OK(t, ctx, valid)
	second, secondResp := c.openTS1OK(t, ctx, valid)
	var seq1, seq2 uint32
	payload1, payload2 := []byte("config-driven-tcp-echo-one"), []byte("config-driven-tcp-echo-two")
	firstEcho := ts1TCPExitEcho(t, first, &seq1, 0, echo.port, payload1)
	secondEcho := ts1TCPExitEcho(t, second, &seq2, 2, echo.port, payload2)
	waitFor(t, 4*time.Second, "two real loopback TCP exit connections", func() bool { return echo.accepted.Load() == 2 && echo.active.Load() == 2 })
	revoked := host.command(t, "revoke")
	if revoked.Command != "revoke" {
		t.Fatal("revoke was not acknowledged")
	}
	closedLane := func(stream *http3.RequestStream, resp *http.Response) time.Duration {
		t.Helper()
		started := time.Now()
		body, err := readTS1Body(t, stream, resp, 5*time.Second)
		if err == nil {
			t.Fatalf("revoked TS1 lane stayed open with body=%q", body)
		}
		_ = resp.Body.Close()
		if err := stream.SendDatagram(pattern(16, 91)); err == nil {
			dctx, dcancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			got, recvErr := stream.ReceiveDatagram(dctx)
			dcancel()
			if recvErr == nil {
				t.Fatalf("received %d-byte datagram after revocation", len(got))
			}
		}
		return time.Since(started)
	}
	firstClosed := closedLane(first, firstResp)
	secondClosed := closedLane(second, secondResp)
	waitFor(t, 4*time.Second, "real TCP exit sockets to close after revocation", func() bool { return echo.active.Load() == 0 })
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", valid)
	if accepted := echo.accepted.Load(); accepted != 2 {
		t.Fatalf("revoked token created %d TCP exit sockets; want 2 total", accepted)
	}
	cli := os.Getenv("H3_SERVERHOST_CLI_DLL")
	if cli != "" {
		dotnet := os.Getenv("H3_DOTNET")
		if dotnet == "" {
			dotnet = "dotnet"
		}
		check := exec.Command(dotnet, cli, "check-config", "--config", configPath)
		if output, err := check.CombinedOutput(); err != nil {
			t.Fatalf("real CLI check-config rejected H3 config: %v output=%s", err, output)
		}
		bad := exec.Command(dotnet, cli, "check-config", "--config", configPath, "--tls12-compatibility")
		output, err := bad.CombinedOutput()
		if err == nil || !strings.Contains(string(output), "host.h3_tls12_conflict") {
			t.Fatalf("CLI TLS1.2 + H3 was not rejected explicitly: err=%v", err)
		}
		if strings.Contains(string(output), host.ready.Bearer) {
			t.Fatal("CLI rejection exposed the ephemeral bearer")
		}
	}
	if stopped, err := host.stop(t, 10*time.Second); !stopped || err != nil {
		t.Fatalf("graceful config probe stop: stopped=%v err=%v stderr=%s", stopped, err, host.stderr.String())
	}
	assertLoopbackPortsRebindable(t, host.ready.Port, host.ready.H3Port)
	t.Logf("config-driven ServerHost: H3 cover GET; unauth 401; real TCP exit echoes (%v, %v); revoke closed both lanes (%v, %v) and two TCP sockets; stop released TCP/UDP ports; CLI check-config acceptance/rejection exercised=%v", firstEcho, secondEcho, firstClosed, secondClosed, cli != "")
}
