package block

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Decode decodes a single ASTERIX Data Block from the given bytes.
// Returns the decoded block and the number of bytes consumed.
func Decode(data []byte) (*DataBlock, int, error) {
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

	block := &DataBlock{
		Category: cat,
	}

	// Parse records from the remaining data
	recordsData := data[HeaderSize:length]
	if err := block.parseRecords(recordsData); err != nil {
		return nil, 0, fmt.Errorf("failed to parse records: %w", err)
	}

	return block, int(length), nil
}

// parseRecords parses records from raw bytes.
// Note: Without UAP knowledge, we cannot determine record boundaries in
// multi-record blocks. This implementation treats all data as belonging
// to potentially multiple records by looking for FSPEC patterns.
func (b *DataBlock) parseRecords(data []byte) error {
	if len(data) == 0 {
		return nil // Empty records section is valid
	}

	offset := 0
	for offset < len(data) {
		record, consumed, err := decodeRecord(data[offset:])
		if err != nil {
			return fmt.Errorf("at offset %d: %w", offset, err)
		}
		if consumed == 0 {
			return fmt.Errorf("at offset %d: no progress made", offset)
		}
		b.Records = append(b.Records, *record)
		offset += consumed
	}

	return nil
}

// decodeRecord decodes a single record.
// Without UAP, we consume all remaining data as one record.
func decodeRecord(data []byte) (*Record, int, error) {
	if len(data) == 0 {
		return nil, 0, ErrDataTooShort
	}

	record := &Record{}
	offset := 0

	// Parse FSPEC (Field Specification)
	// FSPEC uses FX (Field Extension) mechanism: bit 0 of each byte
	// indicates if another FSPEC byte follows (1=continue, 0=end)
	for {
		if offset >= len(data) {
			return nil, 0, fmt.Errorf("%w: unexpected end while parsing FSPEC", ErrInvalidFSPEC)
		}

		fspecByte := data[offset]
		record.FSPEC = append(record.FSPEC, fspecByte)
		offset++

		// Check FX bit (bit 0) - if 0, this is the last FSPEC byte
		if fspecByte&0x01 == 0 {
			break
		}
	}

	// Remaining data is the record payload
	// Without UAP, we take all remaining data
	record.Data = make([]byte, len(data)-offset)
	copy(record.Data, data[offset:])

	return record, len(data), nil
}

// DecodeAll decodes all ASTERIX Data Blocks from a byte slice.
// Multiple blocks can be concatenated in a single buffer.
func DecodeAll(data []byte) ([]*DataBlock, error) {
	var blocks []*DataBlock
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

// Decoder reads ASTERIX Data Blocks from an input stream.
type Decoder struct {
	r   io.Reader
	buf []byte
	err error
}

// NewDecoder returns a new decoder that reads from r.
func NewDecoder(r io.Reader) *Decoder {
	return &Decoder{r: r}
}

// Decode reads and returns the next ASTERIX block from the stream.
// Returns io.EOF when there are no more blocks.
func (d *Decoder) Decode() (*DataBlock, error) {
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
