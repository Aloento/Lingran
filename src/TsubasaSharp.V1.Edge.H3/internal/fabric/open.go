package fabric

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Open is the JSON payload of the first edge-to-fabric frame. It identifies the
// authenticated lane without carrying the bearer secret, token label or peer IP.
type Open struct {
	Version            int    `json:"version"`
	LaneID             string `json:"laneId"`
	Subject            string `json:"subject"`
	TokenID            string `json:"tokenId"`
	MaxDatagramPayload int    `json:"maxDatagramPayload"`
}

// NewLaneID returns a fresh random lowercase 32-hex-character lane identifier.
func NewLaneID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate lane id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// NewOpen builds a validated OPEN record for a lane.
func NewOpen(subject, tokenID string, maxDatagramPayload int) (Open, error) {
	id, err := NewLaneID()
	if err != nil {
		return Open{}, err
	}
	o := Open{Version: Version, LaneID: id, Subject: subject, TokenID: tokenID, MaxDatagramPayload: maxDatagramPayload}
	if err := o.Validate(); err != nil {
		return Open{}, err
	}
	return o, nil
}

func validIdentityField(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Validate checks every OPEN invariant. The same rules are specified for the
// .NET adapter in PROTOCOL.md.
func (o Open) Validate() error {
	if o.Version != Version {
		return fmt.Errorf("unsupported open version %d", o.Version)
	}
	if len(o.LaneID) != 32 || o.LaneID != strings.ToLower(o.LaneID) {
		return fmt.Errorf("laneId must be 32 lowercase hex characters")
	}
	if _, err := hex.DecodeString(o.LaneID); err != nil {
		return fmt.Errorf("laneId must be 32 lowercase hex characters")
	}
	if !validIdentityField(o.Subject) {
		return fmt.Errorf("invalid subject")
	}
	if !validIdentityField(o.TokenID) {
		return fmt.Errorf("invalid tokenId")
	}
	if o.MaxDatagramPayload < 1 || o.MaxDatagramPayload > MaxFramePayload {
		return fmt.Errorf("maxDatagramPayload out of range")
	}
	return nil
}

// Marshal validates and encodes OPEN as compact JSON.
func (o Open) Marshal() ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxOpenPayload {
		return nil, fmt.Errorf("OPEN payload too large")
	}
	return b, nil
}

// ParseOpen decodes and validates an OPEN frame payload strictly.
func ParseOpen(payload []byte) (Open, error) {
	if len(payload) == 0 || len(payload) > MaxOpenPayload {
		return Open{}, fmt.Errorf("OPEN payload size out of range")
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	var o Open
	if err := dec.Decode(&o); err != nil {
		return Open{}, fmt.Errorf("decode OPEN: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return Open{}, fmt.Errorf("decode OPEN: trailing data")
	}
	if err := o.Validate(); err != nil {
		return Open{}, err
	}
	return o, nil
}
