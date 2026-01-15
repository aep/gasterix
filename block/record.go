package block

import "fmt"

// Encode encodes the Record to bytes (FSPEC + Data).
func (r *Record) Encode() []byte {
	buf := make([]byte, len(r.FSPEC)+len(r.Data))
	copy(buf, r.FSPEC)
	copy(buf[len(r.FSPEC):], r.Data)
	return buf
}

// Length returns the encoded length of this record.
func (r *Record) Length() int {
	return len(r.FSPEC) + len(r.Data)
}

// FRNs returns the Field Reference Numbers indicated as present in the FSPEC.
// FRNs are 1-indexed (FRN 1 is bit 7 of first FSPEC byte).
func (r *Record) FRNs() []int {
	var frns []int
	for i, fspecByte := range r.FSPEC {
		baseFRN := i * 7
		for bit := 7; bit >= 1; bit-- {
			if fspecByte&(1<<bit) != 0 {
				frn := baseFRN + (8 - bit)
				frns = append(frns, frn)
			}
		}
	}
	return frns
}

// HasFRN returns true if the given FRN is present in the FSPEC.
func (r *Record) HasFRN(frn int) bool {
	if frn < 1 {
		return false
	}

	// Calculate which FSPEC byte and bit
	fspecIndex := (frn - 1) / 7
	bitPosition := 7 - ((frn - 1) % 7)

	if fspecIndex >= len(r.FSPEC) {
		return false
	}

	return r.FSPEC[fspecIndex]&(1<<bitPosition) != 0
}

// SetFRN sets or clears a FRN in the FSPEC.
// This will extend the FSPEC if necessary.
func (r *Record) SetFRN(frn int, present bool) error {
	if frn < 1 || frn > MaxBlockLength {
		return fmt.Errorf("invalid FRN: %d", frn)
	}

	// Calculate which FSPEC byte and bit
	fspecIndex := (frn - 1) / 7
	bitPosition := 7 - ((frn - 1) % 7)

	// Extend FSPEC if necessary
	for len(r.FSPEC) <= fspecIndex {
		if len(r.FSPEC) > 0 {
			// Set FX bit on previous byte
			r.FSPEC[len(r.FSPEC)-1] |= 0x01
		}
		r.FSPEC = append(r.FSPEC, 0x00)
	}

	if present {
		r.FSPEC[fspecIndex] |= (1 << bitPosition)
	} else {
		r.FSPEC[fspecIndex] &^= (1 << bitPosition)
	}

	return nil
}

// ValidateFSPEC checks if the FSPEC is well-formed.
func (r *Record) ValidateFSPEC() error {
	if len(r.FSPEC) == 0 {
		return fmt.Errorf("%w: empty FSPEC", ErrInvalidFSPEC)
	}

	// Check that all bytes except the last have FX bit set
	for i := 0; i < len(r.FSPEC)-1; i++ {
		if r.FSPEC[i]&0x01 == 0 {
			return fmt.Errorf("%w: FX bit not set at byte %d", ErrInvalidFSPEC, i)
		}
	}

	// Check that last byte has FX bit clear
	if r.FSPEC[len(r.FSPEC)-1]&0x01 != 0 {
		return fmt.Errorf("%w: FX bit set on last byte", ErrInvalidFSPEC)
	}

	return nil
}

// String returns a human-readable representation of the Record.
func (r *Record) String() string {
	return fmt.Sprintf("Record{FSPEC=%x, FRNs=%v, DataLen=%d}",
		r.FSPEC, r.FRNs(), len(r.Data))
}

// Clone creates a deep copy of the Record.
func (r *Record) Clone() *Record {
	clone := &Record{
		FSPEC: make([]byte, len(r.FSPEC)),
		Data:  make([]byte, len(r.Data)),
	}
	copy(clone.FSPEC, r.FSPEC)
	copy(clone.Data, r.Data)
	return clone
}
