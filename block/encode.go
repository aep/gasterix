package block

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Encode encodes the DataBlock to bytes.
// Returns the encoded bytes.
func (b *DataBlock) Encode() ([]byte, error) {
	// Calculate total length
	recordsLen := 0
	for _, r := range b.Records {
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
	buf[0] = b.Category
	binary.BigEndian.PutUint16(buf[1:3], uint16(totalLen))

	// Write records
	offset := HeaderSize
	for _, r := range b.Records {
		copy(buf[offset:], r.FSPEC)
		offset += len(r.FSPEC)
		copy(buf[offset:], r.Data)
		offset += len(r.Data)
	}

	return buf, nil
}

// Length returns the total encoded length of this block.
func (b *DataBlock) Length() int {
	length := HeaderSize
	for _, r := range b.Records {
		length += len(r.FSPEC) + len(r.Data)
	}
	return length
}

// String returns a human-readable representation of the DataBlock.
func (b *DataBlock) String() string {
	return fmt.Sprintf("DataBlock{CAT=%d, LEN=%d, Records=%d}",
		b.Category, b.Length(), len(b.Records))
}

// Clone creates a deep copy of the DataBlock.
func (b *DataBlock) Clone() *DataBlock {
	clone := &DataBlock{
		Category: b.Category,
		Records:  make([]Record, len(b.Records)),
	}
	for i, r := range b.Records {
		clone.Records[i] = *r.Clone()
	}
	return clone
}

// Encoder writes ASTERIX Data Blocks to an output stream.
type Encoder struct {
	w io.Writer
}

// NewEncoder returns a new encoder that writes to w.
func NewEncoder(w io.Writer) *Encoder {
	return &Encoder{w: w}
}

// Encode writes the ASTERIX block to the stream.
func (e *Encoder) Encode(block *DataBlock) error {
	data, err := block.Encode()
	if err != nil {
		return err
	}
	_, err = e.w.Write(data)
	return err
}
