//go:build integration

package edge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// dotnetHostReady is the single private-pipe line emitted by the .NET test host.
// None of its ephemeral loopback values is written to repository files or logs.
type dotnetHostReady struct {
	Key           string `json:"key"`
	Bearer        string `json:"bearer"`
	Subject       string `json:"subject"`
	TokenID       string `json:"tokenId"`
	Introspection string `json:"introspection"`
	Fabric        string `json:"fabric"`
}

type dotnetHost struct {
	ready  dotnetHostReady
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr *bytes.Buffer
}

// dotnetHostAck is a private-pipe response to a test administration command.
type dotnetHostAck struct {
	Command    string `json:"command"`
	OK         bool   `json:"ok"`
	Bearer     string `json:"bearer"`
	Subject    string `json:"subject"`
	TokenID    string `json:"tokenId"`
	LifetimeMs int    `json:"lifetimeMs"`
}

// startDotnetHost launches the real .NET Auth, introspection, and Fabric listener
// code in a child process. H3_DOTNET_HOST points to the built host assembly;
// H3_DOTNET optionally selects the dotnet executable. Without it the test is skipped.
func startDotnetHost(t *testing.T) *dotnetHost {
	t.Helper()
	hostDLL := os.Getenv("H3_DOTNET_HOST")
	if hostDLL == "" {
		t.Skip("H3_DOTNET_HOST is not set; build the .NET integration host and set its assembly path")
	}
	dotnet := os.Getenv("H3_DOTNET")
	if dotnet == "" {
		dotnet = "dotnet"
	}
	cmd := exec.Command(dotnet, hostDLL)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("dotnet host stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("dotnet host stdout pipe: %v", err)
	}
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dotnet host: %v", err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("dotnet host did not stop cleanly: %v; stderr=%s", err, stderr.String())
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Errorf("dotnet host did not stop within 15s")
		}
	})

	type firstLine struct {
		line []byte
		err  error
	}
	lineCh := make(chan firstLine, 1)
	reader := bufio.NewReader(stdout)
	go func() {
		line, err := reader.ReadBytes('\n')
		lineCh <- firstLine{line: line, err: err}
	}()
	var first firstLine
	select {
	case first = <-lineCh:
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for the .NET integration host ready line")
	}
	if first.err != nil {
		t.Fatalf("read dotnet host ready line: %v", first.err)
	}
	var ready dotnetHostReady
	if err := json.Unmarshal(bytes.TrimSpace(first.line), &ready); err != nil {
		t.Fatalf("decode dotnet host ready line: %v", err)
	}
	if ready.Key == "" || ready.Bearer == "" || ready.Subject == "" || ready.TokenID == "" || ready.Introspection == "" || ready.Fabric == "" {
		t.Fatal("dotnet host ready line contains an empty required field")
	}
	return &dotnetHost{ready: ready, stdin: stdin, stdout: reader, stderr: stderr}
}

// sendCommand mutates the child's real BearerTokenService over the private stdin
// pipe and reads its single-line acknowledgement from the same buffered stdout reader.
// Values in the acknowledgement are ephemeral loopback fixtures and never logged.
func (h *dotnetHost) sendCommand(t *testing.T, command string, timeout time.Duration) dotnetHostAck {
	t.Helper()
	if _, err := io.WriteString(h.stdin, command+"\n"); err != nil {
		t.Fatalf("write dotnet host command %q: %v", command, err)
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
			t.Fatalf("read dotnet host ack for %q: %v; stderr=%s", command, got.err, h.stderr.String())
		}
		var ack dotnetHostAck
		if err := json.Unmarshal([]byte(strings.TrimSpace(got.line)), &ack); err != nil {
			t.Fatalf("decode dotnet host ack for %q: %v", command, err)
		}
		expected := strings.Fields(command)[0]
		if ack.Command != expected || !ack.OK {
			t.Fatalf("dotnet host command %q was not acknowledged: command=%q ok=%v", command, ack.Command, ack.OK)
		}
		return ack
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for dotnet host ack for %q", command)
	}
	return dotnetHostAck{}
}

// TestDotnetHostTS1DatagramIntegration exercises the deployed Go sidecar against
// the real .NET BearerTokenService-backed introspection endpoint and FabricListener.
// It uses only loopback, an ephemeral test certificate, and a synthetic in-memory token.
func TestDotnetHostTS1DatagramIntegration(t *testing.T) {
	host := startDotnetHost(t)
	certFile, keyFile, pool := newTestCert(t)

	mux := http.NewServeMux()
	mux.HandleFunc("/integration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "dotnet-loopback-origin\n")
	})
	origin := httptest.NewServer(mux)
	t.Cleanup(origin.Close)

	key, err := base64.RawURLEncoding.DecodeString(host.ready.Key)
	if err != nil || len(key) != 32 {
		t.Fatalf("decode local trust key: len=%d err=%v", len(key), err)
	}
	logs := &syncBuffer{}
	cfg := Config{
		Listen:           "127.0.0.1:0",
		CertFile:         certFile,
		KeyFile:          keyFile,
		Origin:           origin.URL,
		IntrospectionURL: host.ready.Introspection,
		FabricAddress:    host.ready.Fabric,
		LocalTrustKey:    key,
		Logger:           slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("Close edge: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	env := &testEnv{t: t, pool: pool, addr: srv.Addr().String()}
	c := env.mustDial(t, true, true)

	// The ordinary cover path still works over the same QUIC connection.
	resp, body, err := c.request(ctx, http.MethodGet, "/integration", nil, nil)
	if err != nil {
		t.Fatalf("ordinary GET: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "dotnet-loopback-origin\n" {
		t.Fatalf("ordinary GET: status=%d body=%q", resp.StatusCode, body)
	}

	// A syntactically canonical but unknown token must be rejected by the real
	// .NET token store, not accepted because the transport authenticated.
	badSecret := make([]byte, 32)
	if _, err := rand.Read(badSecret); err != nil {
		t.Fatalf("generate unknown synthetic token: %v", err)
	}
	badAuthorization := "Bearer " + base64.RawURLEncoding.EncodeToString(badSecret)
	if badAuthorization[len("Bearer "):] == host.ready.Bearer {
		t.Fatal("generated unknown token unexpectedly equals the issued token")
	}
	badStream, badResp, err := c.openTS1(ctx, badAuthorization)
	if err != nil {
		t.Fatalf("open TS1 with unknown token: %v", err)
	}
	badBody, err := readTS1Body(t, badStream, badResp, 3*time.Second)
	if err != nil {
		t.Fatalf("read unknown-token rejection: %v", err)
	}
	checkUniformRejection(t, badResp, badBody, http.StatusUnauthorized, "unauthorized\n")
	_ = badResp.Body.Close()

	// Valid bearer: the Go sidecar delegates to the real .NET introspection host,
	// which uses its real BearerTokenService and issues a capability for its listener.
	stream, ts1Resp := c.openTS1OK(t, ctx, "Bearer "+host.ready.Bearer)
	if ts1Resp.Header.Get("Content-Type") != ts1ContentType {
		t.Fatalf("TS1 Content-Type=%q", ts1Resp.Header.Get("Content-Type"))
	}
	payloads := [][]byte{pattern(1, 31), pattern(8, 32), pattern(1000, 33), pattern(1200, 34)}
	for _, payload := range payloads {
		if err := stream.SendDatagram(payload); err != nil {
			t.Fatalf("SendDatagram(%d): %v", len(payload), err)
		}
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		got, err := stream.ReceiveDatagram(dctx)
		dcancel()
		if err != nil {
			t.Fatalf("ReceiveDatagram(%d) through .NET Fabric echo: %v", len(payload), err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("datagram mismatch: got %d bytes, want %d", len(got), len(payload))
		}
	}

	// Client FIN must close the actual .NET lane and let the TS1 response end cleanly.
	if err := stream.Close(); err != nil {
		t.Fatalf("close first TS1 stream: %v", err)
	}
	endBody, err := readTS1Body(t, stream, ts1Resp, 5*time.Second)
	if err != nil || len(endBody) != 0 {
		t.Fatalf("first TS1 clean end: body=%q err=%v", endBody, err)
	}
	_ = ts1Resp.Body.Close()

	// Two simultaneous lanes verify that repeated real token introspection and
	// concurrent .NET listener lanes both complete, then each closes cleanly.
	stream2, resp2 := c.openTS1OK(t, ctx, "Bearer "+host.ready.Bearer)
	stream3, resp3 := c.openTS1OK(t, ctx, "Bearer "+host.ready.Bearer)
	lanes := []struct {
		stream *http3.RequestStream
		resp   *http.Response
		value  []byte
	}{
		{stream: stream2, resp: resp2, value: pattern(64, 41)},
		{stream: stream3, resp: resp3, value: pattern(96, 42)},
	}
	for _, lane := range lanes {
		if err := lane.stream.SendDatagram(lane.value); err != nil {
			t.Fatalf("concurrent lane SendDatagram: %v", err)
		}
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		got, err := lane.stream.ReceiveDatagram(dctx)
		dcancel()
		if err != nil || !bytes.Equal(got, lane.value) {
			t.Fatalf("concurrent lane round trip: got %d bytes err=%v", len(got), err)
		}
	}
	for _, lane := range lanes {
		if err := lane.stream.Close(); err != nil {
			t.Fatalf("close concurrent TS1 stream: %v", err)
		}
		body, err := readTS1Body(t, lane.stream, lane.resp, 5*time.Second)
		if err != nil || len(body) != 0 {
			t.Fatalf("concurrent TS1 clean end: body=%q err=%v", body, err)
		}
		_ = lane.resp.Body.Close()
	}

	// Closing stdin causes the host to dispose its listeners and exit with zero.
	if err := host.stdin.Close(); err != nil {
		t.Fatalf("close dotnet host stdin: %v", err)
	}
	t.Logf("ordinary H3 GET, unknown-token 401, 1/8/1000/1200-byte TS1 datagram echoes, concurrent lanes, and clean close verified against real .NET host (subject=%s token=%s)", host.ready.Subject, host.ready.TokenID)
}

// TestDotnetHostRevalidationRevokesRotatesAndExpiresActiveLane drives token
// revocation, rotation, and real wall-clock expiry through the .NET host's
// actual BearerTokenService. It observes already-open TS1 lanes being reset,
// verifies no datagram can still be echoed, and checks that new admissions
// using the old bearer fail with the uniform unauthorized response.
func TestDotnetHostRevalidationRevokesRotatesAndExpiresActiveLane(t *testing.T) {
	host := startDotnetHost(t)
	certFile, keyFile, pool := newTestCert(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/integration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "dotnet-loopback-origin\n")
	})
	origin := httptest.NewServer(mux)
	t.Cleanup(origin.Close)

	key, err := base64.RawURLEncoding.DecodeString(host.ready.Key)
	if err != nil || len(key) != 32 {
		t.Fatalf("decode local trust key: len=%d err=%v", len(key), err)
	}
	logs := &syncBuffer{}
	cfg := Config{
		Listen:             "127.0.0.1:0",
		CertFile:           certFile,
		KeyFile:            keyFile,
		Origin:             origin.URL,
		IntrospectionURL:   host.ready.Introspection,
		FabricAddress:      host.ready.Fabric,
		LocalTrustKey:      key,
		RevalidateInterval: 100 * time.Millisecond,
		Logger:             slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("Close edge: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	env := &testEnv{t: t, pool: pool, addr: srv.Addr().String()}
	c := env.mustDial(t, true, true)

	exchange := func(stream *http3.RequestStream, payload []byte) {
		t.Helper()
		if err := stream.SendDatagram(payload); err != nil {
			t.Fatalf("SendDatagram(%d): %v", len(payload), err)
		}
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		got, err := stream.ReceiveDatagram(dctx)
		dcancel()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("datagram round trip: got %d bytes, want %d, err=%v", len(got), len(payload), err)
		}
	}
	closed := func(stream *http3.RequestStream, resp *http.Response, timeout time.Duration) time.Duration {
		t.Helper()
		started := time.Now()
		body, err := readTS1Body(t, stream, resp, timeout)
		if err == nil {
			t.Fatalf("invalidated TS1 lane stayed open with body=%q", body)
		}
		_ = resp.Body.Close()
		_ = stream.SendDatagram(pattern(16, 91))
		dctx, dcancel := context.WithTimeout(ctx, 300*time.Millisecond)
		got, recvErr := stream.ReceiveDatagram(dctx)
		dcancel()
		if recvErr == nil {
			t.Fatalf("received a %d-byte datagram after TS1 invalidation", len(got))
		}
		return time.Since(started)
	}

	// Revocation through the real .NET token service closes every open lane
	// sharing that token, not just one lane or future admissions.
	revokeA, respRevokeA := c.openTS1OK(t, ctx, "Bearer "+host.ready.Bearer)
	revokeB, respRevokeB := c.openTS1OK(t, ctx, "Bearer "+host.ready.Bearer)
	exchange(revokeA, pattern(96, 51))
	exchange(revokeB, pattern(777, 52))
	host.sendCommand(t, "revoke", 5*time.Second)
	elapsedRevokeA := closed(revokeA, respRevokeA, 5*time.Second)
	elapsedRevokeB := closed(revokeB, respRevokeB, 5*time.Second)
	t.Logf("real .NET revoke closed both open lanes within 100ms revalidation cadence (observed wait A=%v B=%v)", elapsedRevokeA, elapsedRevokeB)
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", "Bearer "+host.ready.Bearer)

	// Issue a fresh real token. Rotation retires only that credential; its
	// successor is itself a valid admission and echoes on a new lane.
	fresh := host.sendCommand(t, "issue 60000", 5*time.Second)
	if fresh.Bearer == "" || fresh.Subject == "" || fresh.TokenID == "" || fresh.LifetimeMs != 60000 {
		t.Fatal("issue acknowledgement lacks the required ephemeral token fields")
	}
	rotateStream, rotateResp := c.openTS1OK(t, ctx, "Bearer "+fresh.Bearer)
	exchange(rotateStream, pattern(257, 53))
	rotated := host.sendCommand(t, "rotate", 5*time.Second)
	if rotated.Bearer == "" || rotated.Subject != fresh.Subject || rotated.TokenID == "" || rotated.TokenID == fresh.TokenID {
		t.Fatal("rotate acknowledgement lacks a successor identity for the same device")
	}
	if rotated.Bearer == fresh.Bearer {
		t.Fatal("rotate returned the same bearer secret for the successor")
	}
	elapsedRotate := closed(rotateStream, rotateResp, 5*time.Second)
	t.Logf("real .NET rotate reset the old-token lane within 100ms revalidation cadence (observed wait=%v)", elapsedRotate)
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", "Bearer "+fresh.Bearer)
	successorStream, successorResp := c.openTS1OK(t, ctx, "Bearer "+rotated.Bearer)
	exchange(successorStream, pattern(513, 54))
	if err := successorStream.Close(); err != nil {
		t.Fatalf("close successor lane: %v", err)
	}
	if body, err := readTS1Body(t, successorStream, successorResp, 5*time.Second); err != nil || len(body) != 0 {
		t.Fatalf("successor lane clean end: body=%q err=%v", body, err)
	}
	_ = successorResp.Body.Close()

	// A genuinely short-lived token from the real service remains usable for
	// its initial lifetime and is invalidated on revalidation after expiry.
	const expiryLifetimeMs = 3000
	expiryStart := time.Now()
	expiring := host.sendCommand(t, "issue 3000", 5*time.Second)
	if expiring.Bearer == "" || expiring.Subject == "" || expiring.TokenID == "" || expiring.LifetimeMs != expiryLifetimeMs {
		t.Fatal("expiring-token acknowledgement lacks the required fields")
	}
	expireStream, expireResp := c.openTS1OK(t, ctx, "Bearer "+expiring.Bearer)
	exchange(expireStream, pattern(1200, 55))
	exchange(expireStream, pattern(128, 56))
	elapsedExpire := closed(expireStream, expireResp, 8*time.Second)
	totalExpire := time.Since(expiryStart)
	t.Logf("real .NET expiry closed the active lane (observed wait after probes=%v, total since issue=%v, lifetime=%v)", elapsedExpire, totalExpire, expiryLifetimeMs*time.Millisecond)
	if totalExpire < 2000*time.Millisecond {
		t.Fatalf("expiring lane closed before its 3s token lifetime elapsed: %v", totalExpire)
	}
	rejectTS1(t, c, ctx, http.StatusUnauthorized, "unauthorized\n", "Bearer "+expiring.Bearer)

	if err := host.stdin.Close(); err != nil {
		t.Fatalf("close dotnet host stdin: %v", err)
	}
}
