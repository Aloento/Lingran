// Package localtrust defines the pre-shared, per-launch authentication protocol
// for the two loopback hops used by h3-edge. It is deliberately small: standard
// HMAC-SHA256, 256-bit random keys and nonces, and domain-separated labels.
// This is an authenticated local channel, not encryption or an OS peer boundary.
package localtrust

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

const (
	KeySize        = 32
	NonceSize      = 32
	ProofSize      = 32
	CapabilitySize = 32
	ChallengeTTL   = 5 // seconds, enforced by servers
)

// EnvKey is the only source of the Go edge's local trust key: an environment
// variable, never a command-line flag. It is canonical unpadded base64url of
// 32 CSPRNG bytes and must be shared with the local .NET bridge's H3LocalTrust.
const EnvKey = "H3_EDGE_LOCAL_TRUST_KEY"

// HTTP headers used by the introspection preflight/authenticate exchange.
const (
	HeaderPhase       = "X-Tsubasa-Local-Phase"
	HeaderNonce       = "X-Tsubasa-Local-Nonce"
	HeaderServerNonce = "X-Tsubasa-Local-Server-Nonce"
	HeaderProof       = "X-Tsubasa-Local-Proof"
	PhaseChallenge    = "challenge"
	PhaseAuthenticate = "authenticate"
	// PhaseRevalidate proves that an already-authenticated bearer is still
	// active without minting another single-use fabric capability.
	PhaseRevalidate  = "revalidate"
	HeaderCapability = "fabricCapability"
)

// Domain-separated HMAC input labels. Changing a label is a protocol change.
const (
	labelIntrospectChallenge          = "tsubasa-h3/local/introspect/challenge/v1"
	labelIntrospectReply              = "tsubasa-h3/local/introspect/reply/v1"
	labelIntrospectAuth               = "tsubasa-h3/local/introspect/authenticate/v1"
	labelIntrospectResponse           = "tsubasa-h3/local/introspect/response/v1"
	labelIntrospectRevalidate         = "tsubasa-h3/local/introspect/revalidate/v1"
	labelIntrospectRevalidateResponse = "tsubasa-h3/local/introspect/revalidate/response/v1"
	labelFabricHello                  = "tsubasa-h3/local/fabric/hello/v1"
	labelFabricChallenge              = "tsubasa-h3/local/fabric/challenge/v1"
)

// NewKey returns a fresh random 256-bit local trust key.
func NewKey() ([]byte, error) {
	b := make([]byte, KeySize)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate local trust key")
	}
	return b, nil
}

// ValidKey reports whether b is a non-all-zero 32-byte key.
func ValidKey(b []byte) bool {
	if len(b) != KeySize {
		return false
	}
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc != 0
}

// ParseKey decodes a canonical unpadded base64url 256-bit key.
func ParseKey(text string) ([]byte, error) {
	if len(text) != 43 {
		return nil, fmt.Errorf("local trust key must be 32 bytes in base64url without padding")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || len(b) != KeySize || Encode(b) != text || !ValidKey(b) {
		return nil, fmt.Errorf("local trust key must be 32 bytes in base64url without padding")
	}
	return b, nil
}

// Encode returns canonical unpadded base64url.
func Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeExact decodes canonical unpadded base64url into exactly n bytes.
func DecodeExact(text string, n int) ([]byte, error) {
	if n < 1 || len(text) != base64.RawURLEncoding.EncodedLen(n) {
		return nil, errors.New("invalid base64url field length")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || len(b) != n || Encode(b) != text {
		return nil, errors.New("invalid base64url field")
	}
	return b, nil
}

// Random returns n CSPRNG bytes.
func Random(n int) ([]byte, error) {
	if n < 1 {
		return nil, errors.New("invalid random byte count")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate random bytes")
	}
	return b, nil
}

func sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func pathDigest(path string) []byte { return sum([]byte("POST\n" + path)) }

func mac(key []byte, label string, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(label))
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

// Equal performs an HMAC comparison in constant time.
func Equal(a, b []byte) bool { return hmac.Equal(a, b) }

// IntrospectChallengeRequest signs the client nonce for the preflight request.
func IntrospectChallengeRequest(key []byte, path string, clientNonce []byte) []byte {
	return mac(key, labelIntrospectChallenge, pathDigest(path), clientNonce)
}

// IntrospectChallengeReply signs the server challenge shown to the client.
func IntrospectChallengeReply(key []byte, path string, clientNonce, serverNonce []byte) []byte {
	return mac(key, labelIntrospectReply, pathDigest(path), clientNonce, serverNonce)
}

// IntrospectAuthenticateRequest binds the preflight challenge and the complete
// opaque Authorization field value to the second request.
func IntrospectAuthenticateRequest(key []byte, path string, clientNonce, serverNonce, authNonce []byte, authorization string) []byte {
	return mac(key, labelIntrospectAuth, pathDigest(path), clientNonce, serverNonce, authNonce, sum([]byte(authorization)))
}

// IntrospectResponse signs the complete body of an authenticated 200 response.
func IntrospectResponse(key []byte, path string, clientNonce, serverNonce, authNonce, body []byte) []byte {
	return mac(key, labelIntrospectResponse, pathDigest(path), clientNonce, serverNonce, authNonce, sum(body))
}

// IntrospectRevalidateRequest signs the second request of a liveness recheck.
// Its label is distinct from initial authentication, so a proof for one phase
// cannot be replayed as the other.
func IntrospectRevalidateRequest(key []byte, path string, clientNonce, serverNonce, authNonce []byte, authorization string) []byte {
	return mac(key, labelIntrospectRevalidate, pathDigest(path), clientNonce, serverNonce, authNonce, sum([]byte(authorization)))
}

// IntrospectRevalidateResponse signs the complete body of a successful
// revalidation response. That body intentionally has no fabric capability.
func IntrospectRevalidateResponse(key []byte, path string, clientNonce, serverNonce, authNonce, body []byte) []byte {
	return mac(key, labelIntrospectRevalidateResponse, pathDigest(path), clientNonce, serverNonce, authNonce, sum(body))
}

// FabricHello signs the client nonce that opens the fabric handshake.
func FabricHello(key, clientNonce []byte) []byte {
	return mac(key, labelFabricHello, clientNonce)
}

// FabricChallenge signs both nonces that prove the fabric server.
func FabricChallenge(key, clientNonce, serverNonce []byte) []byte {
	return mac(key, labelFabricChallenge, clientNonce, serverNonce)
}
