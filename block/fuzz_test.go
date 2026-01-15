package block

import (
	"bytes"
	"testing"
)

// FuzzDecode tests the Decode function with random inputs to ensure it doesn't panic
func FuzzDecode(f *testing.F) {
	// Add seed corpus from real test vectors
	for _, blocks := range testVectors {
		for _, data := range blocks {
			f.Add(data)
		}
	}

	// Add edge cases as seeds
	f.Add([]byte{})
	f.Add([]byte{48})
	f.Add([]byte{48, 0})
	f.Add([]byte{48, 0, 3})
	f.Add([]byte{48, 0, 5, 0x80, 0xAA})
	f.Add([]byte{48, 0, 8, 0xFF, 0x80, 0x01, 0x02, 0x03})
	f.Add([]byte{0xFF, 0xFF, 0xFF})
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{48, 0, 100}) // length exceeds data
	f.Add([]byte{48, 0, 5, 0x01, 0x01}) // endless FX
	f.Add([]byte{48, 0, 10, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00}) // long FSPEC

	f.Fuzz(func(t *testing.T, data []byte) {
		// The function should not panic regardless of input
		blk, consumed, err := Decode(data)

		// If no error, verify basic invariants
		if err == nil {
			if blk == nil {
				t.Error("Decode returned nil block with nil error")
			}
			if consumed <= 0 {
				t.Errorf("Decode returned non-positive consumed: %d", consumed)
			}
			if consumed > len(data) {
				t.Errorf("Decode consumed %d bytes but only %d available", consumed, len(data))
			}

			// Verify round-trip: encode the raw data as a single record
			records := []Record{{FSPEC: []byte{}, Data: blk.Data}}
			encoded, encErr := Encode(blk.Category, records)
			if encErr == nil {
				// Verify category matches
				if encoded[0] != blk.Category {
					t.Errorf("Encoded category %d != original %d", encoded[0], blk.Category)
				}
			}
		}
	})
}

// FuzzDecodeAll tests the DecodeAll function with random inputs
func FuzzDecodeAll(f *testing.F) {
	// Add seed corpus - concatenated blocks
	var allBlocks []byte
	for _, blocks := range testVectors {
		for _, data := range blocks {
			allBlocks = append(allBlocks, data...)
		}
	}
	f.Add(allBlocks)

	// Add individual blocks
	for _, blocks := range testVectors {
		for _, data := range blocks {
			f.Add(data)
		}
	}

	// Add edge cases
	f.Add([]byte{})
	f.Add([]byte{48, 0, 3, 62, 0, 3}) // two minimal blocks
	f.Add([]byte{48, 0, 5, 0x80, 0xAA, 34, 0, 5, 0xC0, 0xBB})

	f.Fuzz(func(t *testing.T, data []byte) {
		// The function should not panic regardless of input
		blocks, err := DecodeAll(data)

		// If no error, verify basic invariants
		if err == nil {
			// All returned blocks should be valid
			for i, blk := range blocks {
				if blk == nil {
					t.Errorf("Block %d is nil", i)
				}
			}
		}
	})
}

// FuzzFSPEC tests FSPEC parsing with random inputs
func FuzzFSPEC(f *testing.F) {
	// Add seed corpus
	f.Add([]byte{0x80})
	f.Add([]byte{0xFE})
	f.Add([]byte{0xFF, 0x80})
	f.Add([]byte{0x01, 0x01, 0x80})
	f.Add([]byte{0x00})
	f.Add([]byte{0xAA})
	f.Add([]byte{0x55})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0x80})

	f.Fuzz(func(t *testing.T, fspec []byte) {
		if len(fspec) == 0 {
			return
		}

		r := &Record{FSPEC: fspec}

		// FRNs() should not panic
		frns := r.FRNs()

		// HasFRN should not panic
		for _, frn := range frns {
			if !r.HasFRN(frn) {
				t.Errorf("HasFRN(%d) returned false for FRN in FRNs()", frn)
			}
		}

		// ValidateFSPEC should not panic
		_ = r.ValidateFSPEC()

		// Clone should not panic
		clone := r.Clone()
		if !bytes.Equal(clone.FSPEC, r.FSPEC) {
			t.Error("Clone FSPEC mismatch")
		}
	})
}

// FuzzSetFRN tests SetFRN with random inputs
func FuzzSetFRN(f *testing.F) {
	// Add seed corpus
	f.Add(1, true)
	f.Add(7, true)
	f.Add(8, true)
	f.Add(14, true)
	f.Add(15, true)
	f.Add(1, false)
	f.Add(0, true)
	f.Add(-1, true)
	f.Add(100, true)

	f.Fuzz(func(t *testing.T, frn int, present bool) {
		r := &Record{FSPEC: []byte{0x00}}

		// SetFRN should not panic
		err := r.SetFRN(frn, present)

		// If successful and FRN is valid, verify HasFRN
		if err == nil && frn > 0 {
			if r.HasFRN(frn) != present {
				t.Errorf("HasFRN(%d) = %v after SetFRN(%d, %v)", frn, r.HasFRN(frn), frn, present)
			}
		}
	})
}

// FuzzEncode tests Encode with random inputs
func FuzzEncode(f *testing.F) {
	// Add seed corpus
	f.Add(uint8(48), []byte{0x80}, []byte{0xAA})
	f.Add(uint8(62), []byte{0xFF, 0x80}, []byte{0x01, 0x02, 0x03})
	f.Add(uint8(0), []byte{0xFE}, []byte{})
	f.Add(uint8(255), []byte{0x01, 0x01, 0x80}, []byte{0xDD, 0xEE})

	f.Fuzz(func(t *testing.T, cat uint8, fspec []byte, data []byte) {
		// Limit sizes to prevent OOM
		if len(fspec) > 100 || len(data) > 10000 {
			return
		}

		records := []Record{{FSPEC: fspec, Data: data}}

		// Encode should not panic
		encoded, err := Encode(cat, records)

		// If successful, verify decode works
		if err == nil {
			blk, _, decErr := Decode(encoded)
			if decErr != nil {
				t.Errorf("Decode failed after successful Encode: %v", decErr)
			} else if blk.Category != cat {
				t.Errorf("Category mismatch: encoded %d, decoded %d", cat, blk.Category)
			}
		}
	})
}

// FuzzRecordEncode tests Record.Encode with random inputs
func FuzzRecordEncode(f *testing.F) {
	// Add seed corpus
	f.Add([]byte{0x80}, []byte{0xAA})
	f.Add([]byte{0xFF, 0x80}, []byte{0x01, 0x02, 0x03})
	f.Add([]byte{}, []byte{0xAA, 0xBB})
	f.Add([]byte{0xFE}, []byte{})
	f.Add([]byte(nil), []byte(nil))

	f.Fuzz(func(t *testing.T, fspec []byte, data []byte) {
		r := &Record{FSPEC: fspec, Data: data}

		// Encode should not panic
		encoded := r.Encode()

		// Verify length
		expectedLen := len(fspec) + len(data)
		if len(encoded) != expectedLen {
			t.Errorf("Encode length %d != expected %d", len(encoded), expectedLen)
		}

		// Verify Length() method
		if r.Length() != expectedLen {
			t.Errorf("Length() %d != expected %d", r.Length(), expectedLen)
		}
	})
}

// FuzzStreamDecoder tests the streaming Decoder with random inputs
func FuzzStreamDecoder(f *testing.F) {
	// Add seed corpus
	for _, blocks := range testVectors {
		for _, data := range blocks {
			f.Add(data)
		}
	}

	f.Add([]byte{48, 0, 5, 0x80, 0xAA, 62, 0, 5, 0xC0, 0xBB})
	f.Add([]byte{})
	f.Add([]byte{48})
	f.Add([]byte{48, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		dec := NewDecoder(bytes.NewReader(data))

		// Read all blocks - should not panic
		for {
			blk, err := dec.Decode()
			if err != nil {
				break
			}
			if blk == nil {
				t.Error("Decode returned nil block with nil error")
				break
			}
		}
	})
}

// FuzzStreamEncoder tests the streaming Encoder with random inputs
func FuzzStreamEncoder(f *testing.F) {
	// Add seed corpus
	f.Add(uint8(48), []byte{0x80}, []byte{0xAA})
	f.Add(uint8(62), []byte{0xFF, 0x80}, []byte{0x01, 0x02})

	f.Fuzz(func(t *testing.T, cat uint8, fspec []byte, data []byte) {
		// Limit sizes
		if len(fspec) > 100 || len(data) > 10000 {
			return
		}

		var buf bytes.Buffer
		enc := NewEncoder(&buf)

		// Encode should not panic
		err := enc.Encode(cat, []Record{{FSPEC: fspec, Data: data}})

		// If successful, verify decode works
		if err == nil && buf.Len() > 0 {
			dec := NewDecoder(bytes.NewReader(buf.Bytes()))
			blk, decErr := dec.Decode()
			if decErr != nil {
				t.Errorf("Decode failed after successful Encode: %v", decErr)
			} else if blk.Category != cat {
				t.Errorf("Category mismatch: encoded %d, decoded %d", cat, blk.Category)
			}
		}
	})
}
