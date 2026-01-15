package block

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Encode encodes a category and records into an ASTERIX Data Block.
// Returns the encoded bytes: CAT (1) + LEN (2) + Records data.
func Encode(category uint8, records []Record) ([]byte, error) {
	// Calculate total length
	recordsLen := 0
	for _, r := range records {
		recordsLen += len(r.FSPEC) + len(r.Data)
	}

	totalLen := HeaderSize + recordsLen
	if totalLen > MaxBlockLength {
		return nil, fmt.Errorf("%w: total length %d exceeds maximum %d",
			ErrInvalidLength, totalLen, MaxBlockLength)
	}

	// Allocate buffer
	buf := make([]byte, totalLen)

	// Write header
	buf[0] = category
	binary.BigEndian.PutUint16(buf[1:3], uint16(totalLen))

	// Write records
	offset := HeaderSize
	for _, r := range records {
		copy(buf[offset:], r.FSPEC)
		offset += len(r.FSPEC)
		copy(buf[offset:], r.Data)
		offset += len(r.Data)
	}

	return buf, nil
}

// Encoder writes ASTERIX Data Blocks to an output stream.
type Encoder struct {
	w io.Writer
}

// NewEncoder returns a new encoder that writes to w.
func NewEncoder(w io.Writer) *Encoder {
	return &Encoder{w: w}
}

// Encode writes an ASTERIX block to the stream.
func (e *Encoder) Encode(category uint8, records []Record) error {
	data, err := Encode(category, records)
	if err != nil {
		return err
	}
	_, err = e.w.Write(data)
	return err
}
