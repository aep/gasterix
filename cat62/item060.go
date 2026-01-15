package cat62

import "encoding/binary"

// TrackMode3ACode represents I062/060 - Track Mode 3/A Code.
// Mode-3/A code converted into octal representation.
// Format: 2-octet fixed length
type TrackMode3ACode struct {
	V      bool   // Code validated (false=validated, true=not validated)
	G      bool   // Garbled code
	CH     bool   // Change in Mode 3/A (true=changed)
	Code   uint16 // Mode-3/A reply in octal (12 bits: A4A2A1 B4B2B1 C4C2C1 D4D2D1)
}

// DecodeTrackMode3ACode decodes I062/060 from bytes.
func DecodeTrackMode3ACode(data []byte) (*TrackMode3ACode, error) {
	if len(data) < 2 {
		return nil, ErrDataTooShort
	}
	val := binary.BigEndian.Uint16(data[:2])
	return &TrackMode3ACode{
		V:    val&0x8000 != 0,
		G:    val&0x4000 != 0,
		CH:   val&0x2000 != 0,
		Code: val & 0x0FFF,
	}, nil
}

// Encode encodes I062/060 to bytes.
func (t *TrackMode3ACode) Encode() []byte {
	var val uint16 = t.Code & 0x0FFF
	if t.V {
		val |= 0x8000
	}
	if t.G {
		val |= 0x4000
	}
	if t.CH {
		val |= 0x2000
	}
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, val)
	return buf
}

// Len returns the encoded length.
func (t *TrackMode3ACode) Len() int {
	return 2
}

// OctalString returns the Mode 3/A code as an octal string (e.g., "7700").
func (t *TrackMode3ACode) OctalString() string {
	return octalString(t.Code)
}

func octalString(code uint16) string {
	a := (code >> 9) & 0x7
	b := (code >> 6) & 0x7
	c := (code >> 3) & 0x7
	d := code & 0x7
	return string([]byte{'0' + byte(a), '0' + byte(b), '0' + byte(c), '0' + byte(d)})
}
