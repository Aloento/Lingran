package localtrust

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func seq(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func wantHex(t *testing.T, text string) []byte {
	t.Helper()
	b, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func nonCanonicalTail(text string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, text[len(text)-1])
	if i < 0 || i >= len(alphabet)-1 {
		panic("test helper: unexpected final base64url character")
	}
	// The final character of a 32-byte raw encoding carries two data bits
	// and four zero padding bits. The next alphabet symbol decodes to the
	// same bytes with different low bits, so a canonical decoder must reject it.
	return text[:len(text)-1] + string(alphabet[i+1])
}

func TestKeyEncodingValidation(t *testing.T) {
	for i := 0; i < 8; i++ {
		key, err := NewKey()
		if err != nil {
			t.Fatal(err)
		}
		if !ValidKey(key) || len(key) != KeySize {
			t.Fatal("NewKey did not return a valid key")
		}
		text := Encode(key)
		if len(text) != 43 || strings.ContainsAny(text, "=+/ ") {
			t.Fatalf("non-canonical key encoding %q", text)
		}
		parsed, err := ParseKey(text)
		if err != nil || !bytes.Equal(parsed, key) {
			t.Fatalf("ParseKey roundtrip: %v", err)
		}
	}
	key, _ := NewKey()
	canonical := Encode(key)
	for i, bad := range []string{
		"",
		canonical[:42],
		canonical + "A",
		canonical + "=",
		"+" + canonical[1:],
		canonical[:42] + "/",
		nonCanonicalTail(canonical),
		Encode(make([]byte, KeySize)),
	} {
		if _, err := ParseKey(bad); err == nil {
			t.Fatalf("case %d: ParseKey accepted %q", i, bad)
		}
	}
	for i, bad := range [][]byte{nil, {1}, make([]byte, KeySize), make([]byte, KeySize+1)} {
		if ValidKey(bad) {
			t.Fatalf("case %d: ValidKey accepted invalid key", i)
		}
	}
}

func TestDecodeExactCanonical(t *testing.T) {
	value, err := Random(NonceSize)
	if err != nil {
		t.Fatal(err)
	}
	text := Encode(value)
	got, err := DecodeExact(text, NonceSize)
	if err != nil || !bytes.Equal(got, value) {
		t.Fatalf("roundtrip: %v", err)
	}
	for i, tc := range []struct {
		text string
		n    int
	}{
		{text, NonceSize - 1},
		{text, NonceSize + 1},
		{text, 0},
		{text + "=", NonceSize},
		{text + "A", NonceSize},
		{"+" + text[1:], NonceSize},
		{nonCanonicalTail(text), NonceSize},
		{" " + text[1:], NonceSize},
		{"", 32},
	} {
		if _, err := DecodeExact(tc.text, tc.n); err == nil {
			t.Fatalf("case %d: DecodeExact accepted %q (%d)", i, tc.text, tc.n)
		}
	}
}

func TestProofSyntheticVectors(t *testing.T) {
	// Fixed, synthetic inputs supplied only to lock the wire-level HMAC
	// construction. They are not credentials or a deployable trust key.
	key := seq(0, 32)
	c1, s1, c2 := seq(0x20, 32), seq(0x40, 32), seq(0x60, 32)
	const path = "/introspect"
	const auth = "Bearer synthetic-vector"
	body := []byte("{\"active\":true}")
	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{"introspect challenge", IntrospectChallengeRequest(key, path, c1), "d478d6f723928fa7dac37a31415c5ae098654445c32e82bbd86baceb4b973838"},
		{"introspect reply", IntrospectChallengeReply(key, path, c1, s1), "fffe4755d91e87402e3d5441657e93c0f3dd9cd5f22ce4db2fe12f978009419f"},
		{"introspect authenticate", IntrospectAuthenticateRequest(key, path, c1, s1, c2, auth), "68dbeef4ff545bfa893c22fa217912017a6f87c583b4b9693d7bec62edaade70"},
		{"introspect response", IntrospectResponse(key, path, c1, s1, c2, body), "a9539e25495219f98cbd0cc31d715677f247bce49b6549b4010a4acb41a4669d"},
		{"fabric hello", FabricHello(key, c1), "da0bcf12bf1a7ee9c311041a127b6eaeea93619ae76de4a27622ab6cc6c5e80f"},
		{"fabric challenge", FabricChallenge(key, c1, s1), "77004380043a0dfafdd72d7b958f317219ccb47678a19134561db9930ea031d2"},
	}
	for _, tc := range cases {
		if !bytes.Equal(tc.got, wantHex(t, tc.want)) {
			t.Fatalf("%s vector mismatch: %x", tc.name, tc.got)
		}
	}
}

func TestProofsBindKeyAndEveryField(t *testing.T) {
	key := seq(0, 32)
	otherKey := append([]byte(nil), key...)
	otherKey[0] ^= 0x01
	c1, s1, c2 := seq(0x20, 32), seq(0x40, 32), seq(0x60, 32)
	base := IntrospectAuthenticateRequest(key, "/introspect", c1, s1, c2, "Bearer synthetic")
	mutate := func(b []byte, at int) []byte { c := append([]byte(nil), b...); c[at] ^= 0x01; return c }
	variants := [][]byte{
		IntrospectAuthenticateRequest(otherKey, "/introspect", c1, s1, c2, "Bearer synthetic"),
		IntrospectAuthenticateRequest(key, "/other", c1, s1, c2, "Bearer synthetic"),
		IntrospectAuthenticateRequest(key, "/introspect", mutate(c1, 0), s1, c2, "Bearer synthetic"),
		IntrospectAuthenticateRequest(key, "/introspect", c1, mutate(s1, 0), c2, "Bearer synthetic"),
		IntrospectAuthenticateRequest(key, "/introspect", c1, s1, mutate(c2, 0), "Bearer synthetic"),
		IntrospectAuthenticateRequest(key, "/introspect", c1, s1, c2, "Bearer synthetic!"),
	}
	for i, v := range variants {
		if Equal(base, v) {
			t.Fatalf("variant %d collided with the base proof", i)
		}
	}
	if Equal(IntrospectChallengeReply(key, "/introspect", c1, s1), IntrospectChallengeRequest(key, "/introspect", c1)) {
		t.Fatal("domain separation failed between request and reply")
	}
	if Equal(FabricHello(key, c1), FabricChallenge(key, c1, s1)) {
		t.Fatal("domain separation failed between fabric hello and challenge")
	}
	if Equal(base, mutate(base, 31)) {
		t.Fatal("Equal accepted a modified proof")
	}
}
