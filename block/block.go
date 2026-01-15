// Package block implements ASTERIX Data Block envelope encoding and decoding.
// It handles the block header (CAT + LEN) but does not parse individual records,
// as that requires category-specific UAP knowledge.
package block

import "errors"

// Common errors
var (
	ErrDataTooShort  = errors.New("data too short")
	ErrInvalidLength = errors.New("invalid length field")
	ErrInvalidFSPEC  = errors.New("invalid FSPEC")
)

// HeaderSize is the size of the ASTERIX block header (CAT + LEN)
const HeaderSize = 3

// MaxBlockLength is the maximum possible length of an ASTERIX block
const MaxBlockLength = 65535

// MinBlockLength is the minimum valid length (header only, no records)
const MinBlockLength = HeaderSize

// Record represents a single ASTERIX Data Record for encoding.
// Each record contains:
//   - FSPEC: Field Specification (variable length, FX-extended)
//   - Data: Raw data bytes for the fields indicated by FSPEC
type Record struct {
	FSPEC []byte // Field Specification bytes (includes FX bits)
	Data  []byte // Raw data following FSPEC
}
