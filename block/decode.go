package block

import (
	"encoding/binary"
	"fmt"
	"io"
)

// RawBlock represents a decoded ASTERIX block envelope.
// The Data field contains the raw record bytes which must be
// parsed by a category-specific decoder.
type RawBlock struct {
	Category uint8  // ASTERIX category (0-255)
	Data     []byte // Raw record data (unparsed)
}

// Decode decodes a single ASTERIX Data Block envelope from the given bytes.
// Returns the decoded block (category + raw data) and the number of bytes consumed.
// The raw data must be parsed by a category-specific decoder.
func Decode(data []byte) (*RawBlock, int, error) {
	if len(data) < HeaderSize {
		return nil, 0, fmt.Errorf("%w: need at least %d bytes for header, got %d",
			ErrDataTooShort, HeaderSize, len(data))
	}

	cat := data[0]
	length := binary.BigEndian.Uint16(data[1:3])

	if length < MinBlockLength {
		return nil, 0, fmt.Errorf("%w: length %d is less than minimum %d",
			ErrInvalidLength, length, MinBlockLength)
	}

	if int(length) > len(data) {
		return nil, 0, fmt.Errorf("%w: length %d exceeds available data %d",
			ErrInvalidLength, length, len(data))
	}

	// Extract raw record data (everything after header)
	recordData := make([]byte, int(length)-HeaderSize)
	copy(recordData, data[HeaderSize:length])

	block := &RawBlock{
		Category: cat,
		Data:     recordData,
	}

	return block, int(length), nil
}

// DecodeAll decodes all ASTERIX Data Block envelopes from a byte slice.
// Multiple blocks can be concatenated in a single buffer.
func DecodeAll(data []byte) ([]*RawBlock, error) {
	var blocks []*RawBlock
	offset := 0

	for offset < len(data) {
		block, consumed, err := Decode(data[offset:])
		if err != nil {
			return blocks, fmt.Errorf("at offset %d: %w", offset, err)
		}
		blocks = append(blocks, block)
		offset += consumed
	}

	return blocks, nil
}

// Decoder reads ASTERIX Data Block envelopes from an input stream.
type Decoder struct {
	r   io.Reader
	err error
}

// NewDecoder returns a new decoder that reads from r.
func NewDecoder(r io.Reader) *Decoder {
	return &Decoder{r: r}
}

// Decode reads and returns the next ASTERIX block envelope from the stream.
// Returns io.EOF when there are no more blocks.
func (d *Decoder) Decode() (*RawBlock, error) {
	if d.err != nil {
		return nil, d.err
	}

	// Read header
	header := make([]byte, HeaderSize)
	_, err := io.ReadFull(d.r, header)
	if err != nil {
		d.err = err
		return nil, err
	}

	length := binary.BigEndian.Uint16(header[1:3])
	if length < MinBlockLength {
		d.err = fmt.Errorf("%w: length %d is less than minimum %d",
			ErrInvalidLength, length, MinBlockLength)
		return nil, d.err
	}

	// Read remaining data
	remaining := int(length) - HeaderSize
	data := make([]byte, length)
	copy(data, header)

	if remaining > 0 {
		_, err = io.ReadFull(d.r, data[HeaderSize:])
		if err != nil {
			d.err = err
			return nil, err
		}
	}

	block, _, err := Decode(data)
	if err != nil {
		d.err = err
		return nil, err
	}

	return block, nil
}
