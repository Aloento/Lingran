package fabric

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	cases := []Frame{
		{Type: FrameOpen, Payload: []byte(`{"x":1}`)},
		{Type: FrameData, Payload: []byte{0x00}},
		{Type: FrameData, Payload: bytes.Repeat([]byte{0xab}, 1000)},
		{Type: FrameData, Payload: bytes.Repeat([]byte{0xcd}, MaxFramePayload)},
		{Type: FrameClose},
	}
	for i, want := range cases {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, want); err != nil {
			t.Fatalf("case %d: WriteFrame: %v", i, err)
		}
		got, err := ReadFrame(&buf, MaxFramePayload)
		if err != nil {
			t.Fatalf("case %d: ReadFrame: %v", i, err)
		}
		if got.Type != want.Type || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("case %d: got type=%d len=%d, want type=%d len=%d", i, got.Type, len(got.Payload), want.Type, len(want.Payload))
		}
		if buf.Len() != 0 {
			t.Fatalf("case %d: trailing bytes", i)
		}
	}
}

func TestWriteFrameConcurrentScratchBuffers(t *testing.T) {
	const writers = 8
	const frames = 100
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for worker := 0; worker < writers; worker++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < frames; i++ {
				payload := bytes.Repeat([]byte{byte(id + i)}, 1+(id*37+i)%MaxFramePayload)
				var buf bytes.Buffer
				if err := WriteFrame(&buf, Frame{Type: FrameData, Payload: payload}); err != nil {
					errs <- err
					return
				}
				raw := buf.Bytes()
				if len(raw) != HeaderSize+len(payload) || !bytes.Equal(raw[HeaderSize:], payload) {
					errs <- errors.New("encoded bytes alias another writer or have the wrong length")
					return
				}
				// The scratch buffer must only be reused after this Write returned;
				// retaining the encoded bytes above must not corrupt them.
				got, err := ReadFrame(bytes.NewReader(raw), MaxFramePayload)
				if err != nil || got.Type != FrameData || !bytes.Equal(got.Payload, payload) {
					errs <- errors.New("encoded frame did not round-trip")
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestReadFrameMalformed(t *testing.T) {
	valid := func() []byte {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, Frame{Type: FrameData, Payload: []byte("abc")}); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"short header", []byte{1, 2, 0}},
		{"short payload", valid()[:9]},
		{"version", func() []byte { b := valid(); b[0] = 2; return b }()},
		{"reserved low", func() []byte { b := valid(); b[2] = 1; return b }()},
		{"reserved high", func() []byte { b := valid(); b[3] = 1; return b }()},
		{"unknown type", func() []byte { b := valid(); b[1] = 4; return b }()},
		{"zero data", []byte{1, 2, 0, 0, 0, 0, 0, 0}},
		{"oversize", []byte{1, 2, 0, 0, 0, 0, 0x08, 0x01}},
		{"close with payload", append([]byte{1, 3, 0, 0, 0, 0, 0, 1}, 0)},
		{"open oversize", []byte{1, 1, 0, 0, 0, 0, 0x04, 0x01}},
		{"open empty", []byte{1, 1, 0, 0, 0, 0, 0, 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadFrame(bytes.NewReader(tc.raw), MaxFramePayload)
			if tc.name == "empty" {
				if !errors.Is(err, io.EOF) {
					t.Fatalf("want EOF, got %v", err)
				}
				return
			}
			if !errors.Is(err, ErrProtocol) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("want protocol or unexpected EOF, got %v", err)
			}
		})
	}
	// A DATA frame within the wire maximum but above the per-lane bound is rejected.
	buf := []byte{1, 2, 0, 0, 0, 0, 0, 5}
	if _, err := ReadFrame(bytes.NewReader(append(buf, 1, 2, 3, 4, 5)), 4); !errors.Is(err, ErrProtocol) {
		t.Fatalf("want protocol error, got %v", err)
	}
	// A frame larger than the uint32 header range is not representable; ensure the
	// decoder never allocates before checking the bound.
	huge := make([]byte, 8)
	huge[0], huge[1] = 1, 2
	binary.BigEndian.PutUint32(huge[4:8], 0xffffffff)
	if _, err := ReadFrame(bytes.NewReader(huge), MaxFramePayload); !errors.Is(err, ErrProtocol) {
		t.Fatalf("want protocol error for huge length, got %v", err)
	}
}

func TestWriteFrameRejects(t *testing.T) {
	bad := []Frame{
		{Type: 0},
		{Type: 4},
		{Type: FrameData},
		{Type: FrameData, Payload: make([]byte, MaxFramePayload+1)},
		{Type: FrameOpen},
		{Type: FrameOpen, Payload: make([]byte, MaxOpenPayload+1)},
		{Type: FrameClose, Payload: []byte{1}},
	}
	for i, f := range bad {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, f); !errors.Is(err, ErrProtocol) {
			t.Fatalf("case %d: want ErrProtocol, got %v", i, err)
		}
		if buf.Len() != 0 {
			t.Fatalf("case %d: wrote partial frame", i)
		}
	}
}

func TestOpenRoundTripAndValidation(t *testing.T) {
	o, err := NewOpen("11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 1200)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.LaneID) != 32 || strings.ToLower(o.LaneID) != o.LaneID {
		t.Fatalf("unexpected lane id %q", o.LaneID)
	}
	b, err := o.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("Bearer")) {
		t.Fatalf("OPEN must not contain credential material")
	}
	got, err := ParseOpen(b)
	if err != nil || got != o {
		t.Fatalf("roundtrip mismatch: %v %+v", err, got)
	}
	bad := []Open{
		{Version: 2, LaneID: o.LaneID, Subject: o.Subject, TokenID: o.TokenID, MaxDatagramPayload: 1200},
		{Version: 1, LaneID: strings.ToUpper(o.LaneID), Subject: o.Subject, TokenID: o.TokenID, MaxDatagramPayload: 1200},
		{Version: 1, LaneID: "xyz", Subject: o.Subject, TokenID: o.TokenID, MaxDatagramPayload: 1200},
		{Version: 1, LaneID: o.LaneID, Subject: "", TokenID: o.TokenID, MaxDatagramPayload: 1200},
		{Version: 1, LaneID: o.LaneID, Subject: "has space", TokenID: o.TokenID, MaxDatagramPayload: 1200},
		{Version: 1, LaneID: o.LaneID, Subject: strings.Repeat("a", 129), TokenID: o.TokenID, MaxDatagramPayload: 1200},
		{Version: 1, LaneID: o.LaneID, Subject: o.Subject, TokenID: "", MaxDatagramPayload: 1200},
		{Version: 1, LaneID: o.LaneID, Subject: o.Subject, TokenID: o.TokenID, MaxDatagramPayload: 0},
		{Version: 1, LaneID: o.LaneID, Subject: o.Subject, TokenID: o.TokenID, MaxDatagramPayload: MaxFramePayload + 1},
	}
	for i, b := range bad {
		if err := b.Validate(); err == nil {
			t.Fatalf("case %d: Validate accepted invalid OPEN", i)
		}
	}
	for _, raw := range []string{
		`{"version":1,"laneId":"` + o.LaneID + `","subject":"s","tokenId":"t","maxDatagramPayload":1,"extra":1}`,
		`{"version":1,"laneId":"` + o.LaneID + `","subject":"s","tokenId":"t","maxDatagramPayload":1} {}`,
		`{"version":1,"laneId":"` + o.LaneID + `","subject":"s","tokenId":"t"}`,
		`[]`,
	} {
		if _, err := ParseOpen([]byte(raw)); err == nil {
			t.Fatalf("ParseOpen accepted %s", raw)
		}
	}
	if _, err := ParseOpen([]byte(`{"version":1,"laneId":"` + o.LaneID + `","subject":"s","tokenId":"t","maxDatagramPayload":1,"extra":1}`)); !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("want unknown field error, got %v", err)
	}
}
