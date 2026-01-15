package block

import (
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
		block, consumed, err := Decode(data)

		// If no error, verify basic invariants
		if err == nil {
			if block == nil {
				t.Error("Decode returned nil block with nil error")
			}
			if consumed <= 0 {
				t.Errorf("Decode returned non-positive consumed: %d", consumed)
			}
			if consumed > len(data) {
				t.Errorf("Decode consumed %d bytes but only %d available", consumed, len(data))
			}

			// Verify round-trip doesn't panic
			encoded, encErr := block.Encode()
			if encErr == nil && len(encoded) != consumed {
				// Encoded length should match consumed
				t.Errorf("Encoded length %d != consumed %d", len(encoded), consumed)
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
			for i, block := range blocks {
				if block == nil {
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
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0x80})

	f.Fuzz(func(t *testing.T, fspec []byte) {
		if len(fspec) == 0 {
			return
		}

		r := &Record{FSPEC: fspec}

		// FRNs() should not panic
		frns := r.FRNs()

		// HasFRN should not panic for any FRN
		for frn := -10; frn < 100; frn++ {
			r.HasFRN(frn)
		}

		// Verify FRNs are consistent with HasFRN
		for _, frn := range frns {
			if !r.HasFRN(frn) {
				t.Errorf("FRN %d in FRNs() but HasFRN returns false", frn)
			}
		}

		// ValidateFSPEC should not panic
		r.ValidateFSPEC()
	})
}

// FuzzSetFRN tests SetFRN with random inputs
func FuzzSetFRN(f *testing.F) {
	f.Add([]byte{0x00}, 1, true)
	f.Add([]byte{0x80}, 1, false)
	f.Add([]byte{0x00}, 8, true)
	f.Add([]byte{0x00}, 15, true)
	f.Add([]byte{0xFF, 0xFF, 0x80}, 7, false)

	f.Fuzz(func(t *testing.T, initial []byte, frn int, present bool) {
		if len(initial) == 0 {
			initial = []byte{0x00}
		}

		r := &Record{FSPEC: make([]byte, len(initial))}
		copy(r.FSPEC, initial)

		// SetFRN should not panic
		err := r.SetFRN(frn, present)

		// If successful, verify the FRN was set/cleared correctly
		if err == nil && frn > 0 {
			if r.HasFRN(frn) != present {
				t.Errorf("SetFRN(%d, %v) but HasFRN returns %v", frn, present, !present)
			}
		}
	})
}

// FuzzEncode tests encoding with random block data
func FuzzEncode(f *testing.F) {
	f.Add(uint8(48), []byte{0x80}, []byte{0xAA})
	f.Add(uint8(62), []byte{0xFF, 0x80}, []byte{0x01, 0x02, 0x03})
	f.Add(uint8(0), []byte{0x00}, []byte{})
	f.Add(uint8(255), []byte{0xFE}, []byte{0x01, 0x02, 0x03, 0x04, 0x05})

	f.Fuzz(func(t *testing.T, cat uint8, fspec []byte, data []byte) {
		if len(fspec) == 0 {
			fspec = []byte{0x00}
		}

		block := &DataBlock{
			Category: cat,
			Records: []Record{
				{FSPEC: fspec, Data: data},
			},
		}

		// Encode should not panic
		encoded, err := block.Encode()

		// If encoding succeeded, verify we can decode it back
		if err == nil && len(encoded) > 0 {
			decoded, _, decErr := Decode(encoded)
			if decErr != nil {
				// Some encoded data may not be valid for decoding
				// (e.g., if FSPEC is malformed)
				return
			}

			if decoded.Category != cat {
				t.Errorf("Category mismatch after round-trip: %d != %d", decoded.Category, cat)
			}
		}
	})
}

// FuzzEncodeMultipleRecords tests encoding blocks with multiple records
func FuzzEncodeMultipleRecords(f *testing.F) {
	// Seeds with varying record structures
	f.Add(uint8(48), []byte{0x80, 0xAA, 0xC0, 0xBB, 0xCC}) // 2 records worth of data
	f.Add(uint8(62), []byte{0xFF, 0x80, 0x11, 0x22, 0x80, 0x33})
	f.Add(uint8(0), []byte{0x80})
	f.Add(uint8(255), []byte{0xFE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})

	f.Fuzz(func(t *testing.T, cat uint8, rawData []byte) {
		if len(rawData) == 0 {
			return
		}

		// Build variable number of records from raw data
		var records []Record
		offset := 0
		recordNum := 0
		maxRecords := 10 // Limit to prevent excessive memory usage

		for offset < len(rawData) && recordNum < maxRecords {
			// Use first byte to determine FSPEC length (1-3 bytes)
			fspecLen := int(rawData[offset]%3) + 1
			offset++

			if offset+fspecLen > len(rawData) {
				break
			}

			fspec := make([]byte, fspecLen)
			copy(fspec, rawData[offset:offset+fspecLen])
			// Ensure last FSPEC byte has FX=0
			fspec[len(fspec)-1] &= 0xFE
			// Ensure intermediate bytes have FX=1
			for i := 0; i < len(fspec)-1; i++ {
				fspec[i] |= 0x01
			}
			offset += fspecLen

			// Use remaining bytes for data (variable length)
			dataLen := 0
			if offset < len(rawData) {
				dataLen = int(rawData[offset]) % 50 // Limit data size
				offset++
			}

			if offset+dataLen > len(rawData) {
				dataLen = len(rawData) - offset
			}

			data := make([]byte, dataLen)
			if dataLen > 0 {
				copy(data, rawData[offset:offset+dataLen])
				offset += dataLen
			}

			records = append(records, Record{FSPEC: fspec, Data: data})
			recordNum++
		}

		if len(records) == 0 {
			return
		}

		block := &DataBlock{
			Category: cat,
			Records:  records,
		}

		// Encode should not panic
		encoded, err := block.Encode()

		if err == nil {
			// Verify length calculation matches
			if len(encoded) != block.Length() {
				t.Errorf("Encoded length %d != Length() %d", len(encoded), block.Length())
			}

			// Verify header is correct
			if len(encoded) >= 3 {
				if encoded[0] != cat {
					t.Errorf("Category byte mismatch: %d != %d", encoded[0], cat)
				}
				headerLen := int(encoded[1])<<8 | int(encoded[2])
				if headerLen != len(encoded) {
					t.Errorf("Header length %d != actual %d", headerLen, len(encoded))
				}
			}

			// Decode should not panic
			Decode(encoded)
		}
	})
}

// FuzzRecordEncode tests Record.Encode() directly
func FuzzRecordEncode(f *testing.F) {
	f.Add([]byte{0x80}, []byte{0xAA})
	f.Add([]byte{0xFF, 0x80}, []byte{0x11, 0x22, 0x33})
	f.Add([]byte{}, []byte{0xAA, 0xBB})
	f.Add([]byte{0xFE}, []byte{})
	f.Add([]byte(nil), []byte(nil))
	f.Add([]byte{0x01, 0x01, 0x80}, []byte{0xDD, 0xEE, 0xFF})

	f.Fuzz(func(t *testing.T, fspec []byte, data []byte) {
		r := &Record{FSPEC: fspec, Data: data}

		// Encode should not panic
		encoded := r.Encode()

		// Verify length
		expectedLen := len(fspec) + len(data)
		if len(encoded) != expectedLen {
			t.Errorf("Encoded length %d != expected %d", len(encoded), expectedLen)
		}

		// Verify Length() method
		if r.Length() != expectedLen {
			t.Errorf("Length() %d != expected %d", r.Length(), expectedLen)
		}

		// Verify FSPEC is at the beginning
		if len(fspec) > 0 && len(encoded) >= len(fspec) {
			for i := 0; i < len(fspec); i++ {
				if encoded[i] != fspec[i] {
					t.Errorf("FSPEC byte %d mismatch: %x != %x", i, encoded[i], fspec[i])
				}
			}
		}

		// Verify Data follows FSPEC
		if len(data) > 0 && len(encoded) >= len(fspec)+len(data) {
			for i := 0; i < len(data); i++ {
				if encoded[len(fspec)+i] != data[i] {
					t.Errorf("Data byte %d mismatch: %x != %x", i, encoded[len(fspec)+i], data[i])
				}
			}
		}
	})
}

// FuzzEncodeEdgeCases tests encoder with edge case inputs
func FuzzEncodeEdgeCases(f *testing.F) {
	// Test with nil records
	f.Add(uint8(48), uint8(0))
	// Test with many records
	f.Add(uint8(62), uint8(100))
	// Test category boundaries
	f.Add(uint8(0), uint8(1))
	f.Add(uint8(255), uint8(1))

	f.Fuzz(func(t *testing.T, cat uint8, numRecords uint8) {
		// Test empty records slice
		blockEmpty := &DataBlock{
			Category: cat,
			Records:  []Record{},
		}
		encodedEmpty, errEmpty := blockEmpty.Encode()
		if errEmpty != nil {
			t.Errorf("Empty records should encode: %v", errEmpty)
		}
		if len(encodedEmpty) != HeaderSize {
			t.Errorf("Empty block should be %d bytes, got %d", HeaderSize, len(encodedEmpty))
		}

		// Test nil records slice
		blockNil := &DataBlock{
			Category: cat,
			Records:  nil,
		}
		encodedNil, errNil := blockNil.Encode()
		if errNil != nil {
			t.Errorf("Nil records should encode: %v", errNil)
		}
		if len(encodedNil) != HeaderSize {
			t.Errorf("Nil records block should be %d bytes, got %d", HeaderSize, len(encodedNil))
		}

		// Build block with specified number of records (limit to prevent OOM)
		actualRecords := int(numRecords)
		if actualRecords > 50 {
			actualRecords = 50
		}

		records := make([]Record, actualRecords)
		for i := 0; i < actualRecords; i++ {
			records[i] = Record{
				FSPEC: []byte{0x80},
				Data:  []byte{byte(i)},
			}
		}

		block := &DataBlock{
			Category: cat,
			Records:  records,
		}

		// Should not panic
		encoded, err := block.Encode()

		if err == nil {
			// Verify we can calculate length
			expectedLen := HeaderSize + actualRecords*2 // Each record is 2 bytes (FSPEC + Data)
			if len(encoded) != expectedLen {
				t.Errorf("Expected %d bytes, got %d", expectedLen, len(encoded))
			}
		}
	})
}

// FuzzClone tests cloning with random data
func FuzzClone(f *testing.F) {
	f.Add(uint8(48), []byte{0x80}, []byte{0xAA, 0xBB})
	f.Add(uint8(62), []byte{0xFF, 0xFF, 0x80}, []byte{})

	f.Fuzz(func(t *testing.T, cat uint8, fspec []byte, data []byte) {
		if len(fspec) == 0 {
			fspec = []byte{0x00}
		}

		original := &DataBlock{
			Category: cat,
			Records: []Record{
				{FSPEC: fspec, Data: data},
			},
		}

		// Clone should not panic
		clone := original.Clone()

		// Verify deep copy
		if clone.Category != original.Category {
			t.Error("Category mismatch after clone")
		}

		if len(clone.Records) != len(original.Records) {
			t.Error("Record count mismatch after clone")
		}

		// Modify clone and verify original unchanged
		if len(clone.Records) > 0 && len(clone.Records[0].FSPEC) > 0 {
			originalFspec := original.Records[0].FSPEC[0]
			clone.Records[0].FSPEC[0] ^= 0xFF
			if original.Records[0].FSPEC[0] != originalFspec {
				t.Error("Clone modification affected original")
			}
		}
	})
}
