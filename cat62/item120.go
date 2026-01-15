package cat62

import "encoding/binary"

// TrackMode2Code represents I062/120 - Track Mode 2 Code.
// Mode-2 code in octal representation.
// Format: 2-octet fixed length
type TrackMode2Code struct {
	Code uint16 // Mode-2 reply in octal (12 bits)
}

// DecodeTrackMode2Code decodes I062/120 from bytes.
func DecodeTrackMode2Code(data []byte) (*TrackMode2Code, error) {
	if len(data) < 2 {
		return nil, ErrDataTooShort
	}
	return &TrackMode2Code{
		Code: binary.BigEndian.Uint16(data[:2]) & 0x0FFF,
	}, nil
}

// Encode encodes I062/120 to bytes.
func (t *TrackMode2Code) Encode() []byte {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, t.Code&0x0FFF)
	return buf
}

// Len returns the encoded length.
func (t *TrackMode2Code) Len() int {
	return 2
}

// OctalString returns the Mode 2 code as an octal string (e.g., "7700").
func (t *TrackMode2Code) OctalString() string {
	return octalString(t.Code)
}
