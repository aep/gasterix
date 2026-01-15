// Package gasterix provides a unified API for encoding and decoding ASTERIX data.
// It coordinates the block-level parsing with category-specific decoders.
package gasterix

import (
	"fmt"
	"io"

	"github.com/aep/gasterix/block"
	"github.com/aep/gasterix/cat62"
)

// Block represents a decoded ASTERIX data block with typed records.
type Block struct {
	Category uint8
	Records  []any // Category-specific record types (e.g., *cat62.Track)
}

// Decode decodes a single ASTERIX block from raw bytes.
// Returns the decoded block and the number of bytes consumed.
func Decode(data []byte) (*Block, int, error) {
	rawBlk, consumed, err := block.Decode(data)
	if err != nil {
		return nil, 0, err
	}

	blk, err := decodeRawBlock(rawBlk)
	if err != nil {
		return nil, 0, err
	}

	return blk, consumed, nil
}

// DecodeAll decodes all ASTERIX blocks from raw bytes.
func DecodeAll(data []byte) ([]*Block, error) {
	rawBlocks, err := block.DecodeAll(data)
	if err != nil {
		return nil, err
	}

	blocks := make([]*Block, len(rawBlocks))
	for i, rawBlk := range rawBlocks {
		blk, err := decodeRawBlock(rawBlk)
		if err != nil {
			return nil, fmt.Errorf("block %d: %w", i, err)
		}
		blocks[i] = blk
	}

	return blocks, nil
}

// decodeRawBlock converts a RawBlock into a typed Block.
func decodeRawBlock(rawBlk *block.RawBlock) (*Block, error) {
	blk := &Block{
		Category: rawBlk.Category,
	}

	switch rawBlk.Category {
	case cat62.Category:
		tracks, err := cat62.DecodeRecords(rawBlk.Data)
		if err != nil {
			return nil, err
		}
		blk.Records = make([]any, len(tracks))
		for i, t := range tracks {
			blk.Records[i] = t
		}

	default:
		return nil, fmt.Errorf("unsupported category: %d", rawBlk.Category)
	}

	return blk, nil
}

// Encode encodes a Block into raw bytes.
func Encode(blk *Block) ([]byte, error) {
	switch blk.Category {
	case cat62.Category:
		tracks := make([]*cat62.Track, len(blk.Records))
		for i, r := range blk.Records {
			t, ok := r.(*cat62.Track)
			if !ok {
				return nil, fmt.Errorf("record %d: expected *cat62.Track, got %T", i, r)
			}
			tracks[i] = t
		}
		return cat62.EncodeBlock(tracks)

	default:
		return nil, fmt.Errorf("unsupported category: %d", blk.Category)
	}
}

// Decoder reads ASTERIX blocks from an input stream.
type Decoder struct {
	dec *block.Decoder
}

// NewDecoder returns a new decoder that reads from r.
func NewDecoder(r io.Reader) *Decoder {
	return &Decoder{dec: block.NewDecoder(r)}
}

// Decode reads and returns the next ASTERIX block from the stream.
// Returns io.EOF when there are no more blocks.
func (d *Decoder) Decode() (*Block, error) {
	rawBlk, err := d.dec.Decode()
	if err != nil {
		return nil, err
	}
	return decodeRawBlock(rawBlk)
}

// Encoder writes ASTERIX blocks to an output stream.
type Encoder struct {
	w io.Writer
}

// NewEncoder returns a new encoder that writes to w.
func NewEncoder(w io.Writer) *Encoder {
	return &Encoder{w: w}
}

// Encode writes an ASTERIX block to the stream.
func (e *Encoder) Encode(blk *Block) error {
	data, err := Encode(blk)
	if err != nil {
		return err
	}
	_, err = e.w.Write(data)
	return err
}

// Cat62Tracks is a helper to extract *cat62.Track records from a Block.
// Returns nil if the block is not category 62.
func (b *Block) Cat62Tracks() []*cat62.Track {
	if b.Category != cat62.Category {
		return nil
	}
	tracks := make([]*cat62.Track, len(b.Records))
	for i, r := range b.Records {
		tracks[i] = r.(*cat62.Track)
	}
	return tracks
}
