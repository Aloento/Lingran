// Command h3-client is a small stdio helper that opens one standards-only
// HTTP/3 Extended CONNECT (ts1) request and relays opaque HTTP Datagrams to a
// parent process. It is not an independent client of the TS1 protocol.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	frameHello  byte = 1
	frameData   byte = 2
	frameAbort  byte = 3
	frameReady  byte = 0x80
	frameClosed byte = 0x81
	frameError  byte = 0x82

	maxControlPayload = 1 << 20
	frameTagSize      = 32
	// The framing arithmetic below is documented against quic-go v0.67.0: the
	// QUIC payload estimate is InitialPacketSize - 37 and a datagram frame with a
	// two-byte header and one-byte length uses three of those bytes. With path
	// MTU discovery disabled this is a fixed, conservative capability bound.
	datagramFrameOverhead = 40
	maxQuicInitialSize    = 1452
	minQuicInitialSize    = 1200
)

type helloConfig struct {
	IPCKey             string   `json:"ipcKey"`
	Endpoint           string   `json:"endpoint"`
	ServerName         string   `json:"serverName"`
	BearerToken        string   `json:"bearerToken"`
	TrustRootsPEM      []string `json:"trustRootsPem"`
	MaxPacketSize      int      `json:"maxPacketSize"`
	InitialPacketSize  int      `json:"initialPacketSize"`
	HandshakeTimeoutMs int      `json:"handshakeTimeoutMs"`
	IdleTimeoutMs      int      `json:"idleTimeoutMs"`
	KeepAliveMs        int      `json:"keepAliveMs"`
	SettingsTimeoutMs  int      `json:"settingsTimeoutMs"`
}

type readyMessage struct {
	TLSVersion         uint16 `json:"tlsVersion"`
	ALPN               string `json:"alpn"`
	QUICVersion        uint32 `json:"quicVersion"`
	DidResume          bool   `json:"didResume"`
	Used0RTT           bool   `json:"used0Rtt"`
	RemoteDatagrams    bool   `json:"remoteDatagrams"`
	LocalDatagrams     bool   `json:"localDatagrams"`
	ExtendedConnect    bool   `json:"extendedConnect"`
	MaxPacketSize      int    `json:"maxPacketSize"`
	DatagramPayloadCap int    `json:"datagramPayloadCap"`
}

type errorMessage struct {
	Kind       string `json:"kind"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
}

type closedMessage struct {
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

type frameWriter struct {
	mu sync.Mutex
	w  io.Writer
	// key is set after the one unauthenticated HELLO frame. Every later frame
	// carries an HMAC-SHA256 tag over its type, length and payload.
	key []byte
}

func (f *frameWriter) write(kind byte, payload []byte) error {
	if len(payload) > maxControlPayload {
		return fmt.Errorf("IPC frame payload exceeds %d bytes", maxControlPayload)
	}
	extra := 0
	if f.key != nil {
		extra = frameTagSize
	}
	buf := make([]byte, 5+len(payload)+extra)
	buf[0] = kind
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[5:], payload)
	if f.key != nil {
		mac := hmac.New(sha256.New, f.key)
		_, _ = mac.Write(buf[:5+len(payload)])
		copy(buf[5+len(payload):], mac.Sum(nil))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(buf) > 0 {
		n, err := f.w.Write(buf)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

func (f *frameWriter) writeJSON(kind byte, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return f.write(kind, payload)
}

func readFrame(r io.Reader, maxPayload int, key []byte) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(header[1:5])
	if length > uint32(maxPayload) {
		return 0, nil, fmt.Errorf("IPC frame payload %d exceeds %d bytes", length, maxPayload)
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if key != nil {
		var tag [frameTagSize]byte
		if _, err := io.ReadFull(r, tag[:]); err != nil {
			return 0, nil, err
		}
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(header[:])
		_, _ = mac.Write(payload)
		if !hmac.Equal(tag[:], mac.Sum(nil)) {
			return 0, nil, errors.New("IPC frame authentication failed")
		}
	}
	return header[0], payload, nil
}

func decodeIPCKey(encoded string) ([]byte, error) {
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 || base64.RawURLEncoding.EncodeToString(key) != encoded {
		return nil, errors.New("ipcKey must be canonical unpadded base64url of 32 bytes")
	}
	return key, nil
}

func decodeStrict(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("IPC JSON has trailing content")
		}
		return err
	}
	return nil
}

func (c *helloConfig) validate() error {
	if _, err := decodeIPCKey(c.IPCKey); err != nil {
		return err
	}
	if c.Endpoint == "" {
		return errors.New("endpoint is required")
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("endpoint must be an https URL without user information, query or fragment")
	}
	if u.Path == "" || !strings.HasPrefix(u.Path, "/") {
		return errors.New("endpoint path must be absolute")
	}
	if c.ServerName == "" {
		c.ServerName = u.Hostname()
	}
	if c.ServerName == "" || len(c.ServerName) > 253 || strings.ContainsAny(c.ServerName, " \t\r\n/\\:[]") {
		return errors.New("serverName is not a valid DNS name or IP literal")
	}
	if c.BearerToken == "" || strings.ContainsAny(c.BearerToken, "\r\n") {
		return errors.New("bearerToken is required and cannot contain line breaks")
	}
	if len(c.TrustRootsPEM) < 1 || len(c.TrustRootsPEM) > 64 {
		return errors.New("one to 64 explicit trustRootsPem entries are required")
	}
	for _, pem := range c.TrustRootsPEM {
		if !strings.Contains(pem, "BEGIN CERTIFICATE") {
			return errors.New("each trust root must be a PEM certificate")
		}
	}
	if c.MaxPacketSize < 64 || c.MaxPacketSize > 2048 {
		return errors.New("maxPacketSize must be between 64 and 2048")
	}
	if c.InitialPacketSize < minQuicInitialSize || c.InitialPacketSize > maxQuicInitialSize {
		return fmt.Errorf("initialPacketSize must be between %d and %d", minQuicInitialSize, maxQuicInitialSize)
	}
	if c.MaxPacketSize > c.InitialPacketSize-datagramFrameOverhead {
		return fmt.Errorf("maxPacketSize %d exceeds the quic-go datagram payload capability %d for initialPacketSize %d", c.MaxPacketSize, c.InitialPacketSize-datagramFrameOverhead, c.InitialPacketSize)
	}
	for name, ms := range map[string]int{
		"handshakeTimeoutMs": c.HandshakeTimeoutMs,
		"idleTimeoutMs":      c.IdleTimeoutMs,
		"keepAliveMs":        c.KeepAliveMs,
		"settingsTimeoutMs":  c.SettingsTimeoutMs,
	} {
		if ms < 50 || ms > 600000 {
			return fmt.Errorf("%s must be between 50 and 600000", name)
		}
	}
	return nil
}

func (c *helloConfig) dial(ctx context.Context) (*quic.Conn, *http3.ClientConn, *http3.RequestStream, *http.Response, error) {
	u, err := url.Parse(c.Endpoint)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	pool := x509.NewCertPool()
	for _, pem := range c.TrustRootsPEM {
		if !pool.AppendCertsFromPEM([]byte(pem)) {
			return nil, nil, nil, nil, errors.New("a trust root was not a valid PEM certificate")
		}
	}

	tlsConfig := &tls.Config{
		RootCAs:                pool,
		ServerName:             c.ServerName,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{"h3"},
		SessionTicketsDisabled: true,
		ClientSessionCache:     nil,
		InsecureSkipVerify:     false,
	}
	quicConfig := &quic.Config{
		Versions:                []quic.Version{quic.Version1},
		EnableDatagrams:         true,
		Allow0RTT:               false,
		InitialPacketSize:       uint16(c.InitialPacketSize),
		HandshakeIdleTimeout:    time.Duration(c.HandshakeTimeoutMs) * time.Millisecond,
		MaxIdleTimeout:          time.Duration(c.IdleTimeoutMs) * time.Millisecond,
		KeepAlivePeriod:         time.Duration(c.KeepAliveMs) * time.Millisecond,
		DisablePathMTUDiscovery: true,
	}

	udpAddr, err := net.ResolveUDPAddr("udp", u.Host)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("resolve endpoint: %w", err)
	}
	network := "udp6"
	if udpAddr.IP.To4() != nil {
		network = "udp4"
	}
	udpConn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("listen UDP: %w", err)
	}
	transport := &quic.Transport{Conn: udpConn}
	conn, err := transport.Dial(ctx, udpAddr, tlsConfig, quicConfig)
	if err != nil {
		_ = transport.Close()
		return nil, nil, nil, nil, fmt.Errorf("QUIC dial: %w", err)
	}
	closeTransport := func() {
		_ = transport.Close()
		_ = udpConn.Close()
	}
	state := conn.ConnectionState()
	if state.TLS.Version != tls.VersionTLS13 ||
		state.TLS.NegotiatedProtocol != "h3" ||
		state.TLS.DidResume ||
		state.Used0RTT ||
		state.Version != quic.Version1 ||
		!state.SupportsDatagrams.Remote ||
		!state.SupportsDatagrams.Local {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeGeneralProtocolError), "transport attestation failed")
		closeTransport()
		return nil, nil, nil, nil, &securityPolicyError{code: "transport_attestation_failed", message: "negotiated QUIC/TLS transport did not satisfy the required HTTP/3 datagram profile"}
	}

	http3Transport := &http3.Transport{
		EnableDatagrams:    true,
		DisableCompression: true,
	}
	clientConn := http3Transport.NewClientConn(conn)
	settingsCtx, cancelSettings := context.WithTimeout(ctx, time.Duration(c.SettingsTimeoutMs)*time.Millisecond)
	defer cancelSettings()
	select {
	case <-clientConn.ReceivedSettings():
	case <-settingsCtx.Done():
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestCanceled), "settings timeout")
		closeTransport()
		return nil, nil, nil, nil, fmt.Errorf("waiting for HTTP/3 SETTINGS: %w", settingsCtx.Err())
	}
	settings := clientConn.Settings()
	if settings == nil || !settings.EnableDatagrams || !settings.EnableExtendedConnect {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeGeneralProtocolError), "required settings missing")
		closeTransport()
		return nil, nil, nil, nil, &securityPolicyError{code: "settings_capability_missing", message: "server SETTINGS did not enable extended CONNECT and HTTP datagrams"}
	}

	stream, err := clientConn.OpenRequestStream(ctx)
	if err != nil {
		closeTransport()
		return nil, nil, nil, nil, fmt.Errorf("open HTTP/3 request stream: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodConnect, c.Endpoint, nil)
	if err != nil {
		closeTransport()
		return nil, nil, nil, nil, err
	}
	// http3 recognizes a non-HTTP/1.1 CONNECT as RFC 9220 Extended CONNECT and
	// writes :protocol from req.Proto. The request method itself stays CONNECT.
	request.Proto = "ts1"
	request.ProtoMajor = 3
	request.ProtoMinor = 0
	request.Header.Set("Authorization", "Bearer "+c.BearerToken)
	request.Header.Set("User-Agent", "TsubasaSharp-V1-H3Client/1")
	if err := stream.SendRequestHeader(request); err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestCanceled), "request header failed")
		closeTransport()
		return nil, nil, nil, nil, fmt.Errorf("send CONNECT request header: %w", err)
	}
	response, err := stream.ReadResponse()
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestCanceled), "response header failed")
		closeTransport()
		return nil, nil, nil, nil, fmt.Errorf("read response header: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		closeTransport()
		return nil, nil, nil, nil, &httpStatusError{statusCode: response.StatusCode}
	}
	return conn, clientConn, stream, response, nil
}

type securityPolicyError struct {
	code    string
	message string
}

func (e *securityPolicyError) Error() string { return e.message }

type httpStatusError struct{ statusCode int }

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("HTTP/3 lane endpoint returned status %d", e.statusCode)
}

type sendError struct {
	kind string
	code string
	text string
}

func (e *sendError) Error() string { return e.text }

func classifyConnectError(err error) *sendError {
	var status *httpStatusError
	if errors.As(err, &status) {
		switch status.statusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return &sendError{kind: "authentication_failed", code: "bearer_rejected", text: fmt.Sprintf("HTTP/3 lane endpoint returned status %d: bearer admission was rejected", status.statusCode)}
		case http.StatusBadRequest, http.StatusNotFound, http.StatusUpgradeRequired:
			return &sendError{kind: "security_policy", code: "lane_request_rejected", text: fmt.Sprintf("HTTP/3 lane endpoint returned status %d: extended CONNECT/datagram prerequisite was rejected", status.statusCode)}
		default:
			return &sendError{kind: "unavailable", code: "endpoint_status", text: fmt.Sprintf("HTTP/3 lane endpoint returned status %d", status.statusCode)}
		}
	}
	var policy *securityPolicyError
	if errors.As(err, &policy) {
		return &sendError{kind: "security_policy", code: policy.code, text: policy.message}
	}
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	var alertErr tls.AlertError
	if errors.As(err, &certErr) || errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &invalidCert) || errors.As(err, &alertErr) {
		return &sendError{kind: "security_policy", code: "tls_validation_failed", text: "TLS certificate or hostname validation failed against the supplied trust roots"}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &sendError{kind: "unavailable", code: "connect_timeout", text: "the HTTP/3 connection attempt timed out"}
	}
	return &sendError{kind: "unavailable", code: "connect_failed", text: "the HTTP/3 connection could not be established"}
}

type terminalSignal struct {
	reason string
	detail string
}

type event struct {
	kind    byte
	payload []byte
	err     error
}

func main() {
	out := &frameWriter{w: os.Stdout}
	if err := run(out); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "h3-client: fatal setup error")
		os.Exit(1)
	}
}

func run(out *frameWriter) error {
	helloKind, helloPayload, err := readFrame(os.Stdin, maxControlPayload, nil)
	if err != nil || helloKind != frameHello {
		return writeError(out, &sendError{kind: "protocol_error", code: "missing_hello", text: "the helper expected a HELLO frame on stdin"})
	}
	// Install the per-launch IPC key as soon as its syntactically valid value is
	// available, so even a rejected HELLO receives an authenticated error frame.
	var loose helloConfig
	var ipcKey []byte
	if json.Unmarshal(helloPayload, &loose) == nil {
		if candidate, keyErr := decodeIPCKey(loose.IPCKey); keyErr == nil {
			ipcKey = candidate
			out.key = candidate
		}
	}
	var hello helloConfig
	if err := decodeStrict(helloPayload, &hello); err != nil || ipcKey == nil || hello.validate() != nil {
		return writeError(out, &sendError{kind: "configuration_error", code: "invalid_hello", text: "the helper HELLO was invalid or missing required bounded fields"})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	conn, clientConn, stream, response, err := hello.dial(ctx)
	if err != nil {
		_ = writeError(out, classifyConnectError(err))
		return nil
	}
	state := conn.ConnectionState()
	ready := readyMessage{
		TLSVersion:         state.TLS.Version,
		ALPN:               state.TLS.NegotiatedProtocol,
		QUICVersion:        uint32(state.Version),
		DidResume:          state.TLS.DidResume,
		Used0RTT:           state.Used0RTT,
		RemoteDatagrams:    state.SupportsDatagrams.Remote,
		LocalDatagrams:     state.SupportsDatagrams.Local,
		ExtendedConnect:    clientConn.Settings().EnableExtendedConnect,
		MaxPacketSize:      hello.MaxPacketSize,
		DatagramPayloadCap: hello.InitialPacketSize - datagramFrameOverhead,
	}
	if err := out.writeJSON(frameReady, ready); err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestCanceled), "ready write failed")
		return err
	}

	events := make(chan event)
	terminated := make(chan terminalSignal, 1)
	var once sync.Once
	terminate := func(signal terminalSignal) {
		once.Do(func() { terminated <- signal })
	}

	// DATAGRAM frames arrive in bursts that can exceed quic-go's small receive
	// queue. Drain them promptly into our own bounded egress queue so a
	// temporarily slow stdout pipe does not make quic-go discard them while the
	// receive loop is blocked in a synchronous pipe write. This is not a
	// lossless channel: if the queue fills, drop the newest datagram (counted
	// below) and rely on TS1's own retransmission, as for any other H3 datagram
	// loss. Capacity bounds memory to 4096 payloads (at most 8 MiB at MPS 2048).
	outbound := make(chan []byte, 4096)
	var egressDrops atomic.Uint64
	var outboundWG sync.WaitGroup
	outboundWG.Add(1)
	go func() {
		defer outboundWG.Done()
		for datagram := range outbound {
			if err := out.write(frameData, datagram); err != nil {
				terminate(terminalSignal{reason: "local_close", detail: "parent IPC output closed"})
				for range outbound {
				}
				return
			}
		}
	}()

	// The single stdin reader owns all inbound IPC reads after HELLO. It hands
	// complete TS1 payloads to the main loop; the main loop is the only caller
	// of SendDatagram, preserving input order on the datagram stream.
	go func() {
		for {
			kind, payload, err := readFrame(os.Stdin, maxControlPayload, ipcKey)
			if err != nil {
				events <- event{err: err}
				return
			}
			events <- event{kind: kind, payload: payload}
		}
	}()
	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		for {
			datagram, err := stream.ReceiveDatagram(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				terminate(terminalSignal{reason: classifyStreamError(err), detail: "HTTP/3 datagram receive ended"})
				return
			}
			if len(datagram) > hello.MaxPacketSize {
				terminate(terminalSignal{reason: "protocol_error", detail: fmt.Sprintf("peer datagram payload %d exceeds negotiated TS1 carrier payload %d", len(datagram), hello.MaxPacketSize)})
				return
			}
			select {
			case outbound <- datagram:
			default:
				egressDrops.Add(1)
			}
		}
	}()
	go func() {
		var buf [1]byte
		for {
			n, err := response.Body.Read(buf[:])
			if n > 0 {
				terminate(terminalSignal{reason: "protocol_error", detail: "peer wrote bytes on the ts1 response stream instead of using HTTP Datagrams"})
				return
			}
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
					terminate(terminalSignal{reason: "peer_close", detail: "peer ended the HTTP/3 ts1 request stream"})
				} else if h3ErrorIsRequestCanceled(err) {
					terminate(terminalSignal{reason: "peer_close", detail: "peer reset the HTTP/3 ts1 request stream"})
				} else {
					terminate(terminalSignal{reason: classifyStreamError(err), detail: "HTTP/3 response stream failed"})
				}
				return
			}
		}
	}()

	var signal terminalSignal
loop:
	for {
		select {
		case signal = <-terminated:
			break loop
		case ev := <-events:
			if ev.err != nil {
				signal = terminalSignal{reason: "local_close", detail: "parent IPC input closed"}
				break loop
			}
			if ev.kind == frameData {
				if len(ev.payload) > hello.MaxPacketSize {
					signal = terminalSignal{reason: "protocol_error", detail: fmt.Sprintf("parent datagram payload %d exceeds negotiated TS1 carrier payload %d", len(ev.payload), hello.MaxPacketSize)}
					break loop
				}
				if err := stream.SendDatagram(ev.payload); err != nil {
					var tooLarge *quic.DatagramTooLargeError
					if errors.As(err, &tooLarge) {
						signal = terminalSignal{reason: "protocol_error", detail: fmt.Sprintf("peer QUIC datagram capacity %d cannot carry the admitted TS1 payload", tooLarge.MaxDatagramPayloadSize)}
					} else {
						signal = terminalSignal{reason: classifyStreamError(err), detail: "HTTP/3 datagram send failed"}
					}
					break loop
				}
				continue
			}
			if ev.kind == frameAbort {
				signal = terminalSignal{reason: "local_close", detail: "local owner aborted the HTTP/3 carrier"}
				break loop
			}
			signal = terminalSignal{reason: "protocol_error", detail: "unexpected IPC frame after HELLO"}
			break loop
		}
	}

	cancel()
	<-receiveDone
	close(outbound)
	outboundWG.Wait()
	stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	_ = clientConn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "client closing")
	_ = conn.CloseWithError(quic.ApplicationErrorCode(0), "client closing")
	_ = response.Body.Close()
	detail := signal.detail
	if drops := egressDrops.Load(); drops > 0 {
		detail = fmt.Sprintf("%s (helper egress queue dropped %d datagram(s))", detail, drops)
	}
	return out.writeJSON(frameClosed, closedMessage{Reason: signal.reason, Detail: detail})
}

func h3ErrorIsRequestCanceled(err error) bool {
	var h3err *http3.Error
	return errors.As(err, &h3err) && h3err.ErrorCode == http3.ErrCodeRequestCanceled
}

func classifyStreamError(err error) string {
	var h3err *http3.Error
	if errors.As(err, &h3err) {
		if h3err.ErrorCode == http3.ErrCodeNoError || h3err.ErrorCode == http3.ErrCodeRequestCanceled {
			return "peer_close"
		}
		return "protocol_error"
	}
	if errors.Is(err, io.EOF) {
		return "peer_close"
	}
	return "transport_failure"
}

func writeError(out *frameWriter, send *sendError) error {
	return out.writeJSON(frameError, errorMessage{Kind: send.kind, Code: send.code, Message: send.text})
}
