// Package block implements ASTERIX Data Block encoding and decoding.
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

// DataBlock represents an ASTERIX Data Block.
// A Data Block consists of:
//   - CAT: 1 byte category identifier (0-255)
//   - LEN: 2 bytes total length (including CAT and LEN, big-endian)
//   - One or more Data Records
type DataBlock struct {
	Category uint8    // ASTERIX category (0-255)
	Records  []Record // Data records contained in this block
}

// Record represents a single ASTERIX Data Record within a Data Block.
// Each record contains:
//   - FSPEC: Field Specification (variable length, FX-extended)
//   - Data: Raw data bytes for the fields indicated by FSPEC
type Record struct {
	FSPEC []byte // Field Specification bytes (includes FX bits)
	Data  []byte // Raw data following FSPEC
}
