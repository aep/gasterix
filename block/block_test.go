package block

import (
	"bytes"
	"reflect"
	"testing"
)

// Real test vectors extracted from sample.pcap
var testVectors = map[uint8][][]byte{
	65: { // SDPS Service Status Messages
		{0x41, 0x00, 0x0c, 0xf4, 0x93, 0x64, 0x01, 0x02, 0x37, 0x8d, 0xa6, 0x00},
		{0x41, 0x00, 0x0c, 0xdc, 0x01, 0x02, 0x02, 0x37, 0x8d, 0xc0, 0x00, 0x04},
	},
	0: { // Computer System Status
		{0x00, 0x00, 0x1d, 0xf0, 0x01, 0x02, 0x37, 0x8d, 0xc0, 0x00, 0x06, 0x93, 0xa8, 0x18, 0x32, 0x08,
			0x18, 0x93, 0x17, 0x18, 0x93, 0x19, 0x18, 0x22, 0x1a, 0x18, 0x32, 0x0c, 0x18},
	},
	3: { // Reserved
		{0x03, 0x00, 0x17, 0xfd, 0x12, 0x01, 0x02, 0x01, 0x83, 0xff, 0x83, 0x03, 0x73, 0x00, 0x2a, 0x8d,
			0x16, 0x00, 0x3d, 0xcc, 0x0f, 0xcf, 0x20},
		{0x03, 0x00, 0x1a, 0xfd, 0xd2, 0x01, 0x02, 0x01, 0xde, 0x10, 0x6f, 0x10, 0x00, 0x01, 0x2c, 0x40,
			0xe2, 0x00, 0x40, 0xe8, 0x00, 0x66, 0x00, 0x0e, 0x00, 0x20},
	},
	62: { // System Track Data
		{0x3e, 0x00, 0x26, 0x97, 0x5d, 0x20, 0x01, 0x02, 0x37, 0x8d, 0xc0, 0xff, 0xe3, 0xbe, 0x00, 0xc7,
			0x9f, 0xff, 0xfb, 0xff, 0xee, 0x0f, 0xcf, 0x21, 0x01, 0x10, 0x8d, 0x16, 0x00, 0x2a, 0x01, 0x83,
			0x01, 0x01, 0x01, 0x18, 0x00, 0x3d},
	},
	63: { // Sensor Status Messages
		{0x3f, 0x00, 0x0c, 0xb8, 0x01, 0x02, 0x37, 0x8d, 0xc0, 0x93, 0xa8, 0x0e},
	},
	4: { // Safety Net Messages
		{0x04, 0x00, 0x0e, 0xf2, 0x01, 0x04, 0x01, 0x01, 0x01, 0x02, 0x37, 0x90, 0x26, 0x02},
	},
	48: { // Monoradar Target Reports (Transmission)
		{0x30, 0x00, 0x3e, 0xff, 0xff, 0x02, 0x93, 0x19, 0x37, 0x8d, 0x56, 0xa0, 0x32, 0x63, 0x20, 0x8c,
			0x0e, 0xd9, 0x04, 0xd8, 0x60, 0x02, 0xbe, 0x49, 0xd0, 0xa9, 0x3c, 0xb1, 0x13, 0x2a, 0x08, 0x20,
			0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x40, 0x00, 0x09, 0xc6, 0x00, 0x3f, 0xf8, 0x00,
			0x60, 0x02, 0x2b, 0x12, 0x12, 0x11, 0x8e, 0x07, 0x7c, 0x7a, 0x0c, 0x40, 0x20, 0xe0},
	},
}

func TestDecode(t *testing.T) {
	tests := []struct {
		name        string
		data        []byte
		wantCat     uint8
		wantLen     int
		wantRecords int
		wantErr     bool
	}{
		{
			name:        "simple block with one record",
			data:        []byte{48, 0, 8, 0x80, 0x01, 0x02, 0x03, 0x04},
			wantCat:     48,
			wantLen:     8,
			wantRecords: 1,
			wantErr:     false,
		},
		{
			name:        "block with extended FSPEC",
			data:        []byte{62, 0, 10, 0xFF, 0x80, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE},
			wantCat:     62,
			wantLen:     10,
			wantRecords: 1,
			wantErr:     false,
		},
		{
			name:        "header only block",
			data:        []byte{48, 0, 3},
			wantCat:     48,
			wantLen:     3,
			wantRecords: 0,
			wantErr:     false,
		},
		{
			name:    "too short for header",
			data:    []byte{48, 0},
			wantErr: true,
		},
		{
			name:    "invalid length (too short)",
			data:    []byte{48, 0, 2},
			wantErr: true,
		},
		{
			name:    "length exceeds data",
			data:    []byte{48, 0, 100, 0x80},
			wantErr: true,
		},
		{
			name:    "empty data",
			data:    []byte{},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block, consumed, err := Decode(tt.data)
			if (err != nil) != tt.wantErr {
				t.Errorf("Decode() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr {
				return
			}
			if block.Category != tt.wantCat {
				t.Errorf("Category = %d, want %d", block.Category, tt.wantCat)
			}
			if consumed != tt.wantLen {
				t.Errorf("Consumed = %d, want %d", consumed, tt.wantLen)
			}
			if block.Length() != tt.wantLen {
				t.Errorf("Length() = %d, want %d", block.Length(), tt.wantLen)
			}
			if len(block.Records) != tt.wantRecords {
				t.Errorf("Records count = %d, want %d", len(block.Records), tt.wantRecords)
			}
		})
	}
}

func TestDecodeRealTestVectors(t *testing.T) {
	for cat, blocks := range testVectors {
		for i, data := range blocks {
			t.Run(CategoryName(cat), func(t *testing.T) {
				block, consumed, err := Decode(data)
				if err != nil {
					t.Fatalf("Block %d: Decode() error = %v", i, err)
				}
				if block.Category != cat {
					t.Errorf("Block %d: Category = %d, want %d", i, block.Category, cat)
				}
				if consumed != len(data) {
					t.Errorf("Block %d: Consumed = %d, want %d", i, consumed, len(data))
				}
				if len(block.Records) < 1 {
					t.Errorf("Block %d: Expected at least 1 record, got %d", i, len(block.Records))
				}
			})
		}
	}
}

func TestRoundTrip(t *testing.T) {
	// Test round-trip encoding/decoding
	for cat, blocks := range testVectors {
		for i, originalData := range blocks {
			t.Run(CategoryName(cat), func(t *testing.T) {
				// Decode original
				block, _, err := Decode(originalData)
				if err != nil {
					t.Fatalf("Block %d: Initial decode error: %v", i, err)
				}

				// Encode
				encoded, err := block.Encode()
				if err != nil {
					t.Fatalf("Block %d: Encode error: %v", i, err)
				}

				// Verify length matches
				if len(encoded) != len(originalData) {
					t.Errorf("Block %d: Encoded length %d != original %d", i, len(encoded), len(originalData))
				}

				// Verify bytes match
				if !bytes.Equal(encoded, originalData) {
					t.Errorf("Block %d: Encoded bytes differ from original\n  got:  %x\n  want: %x", i, encoded, originalData)
				}

				// Decode again
				block2, _, err := Decode(encoded)
				if err != nil {
					t.Fatalf("Block %d: Second decode error: %v", i, err)
				}

				// Verify category matches
				if block2.Category != block.Category {
					t.Errorf("Block %d: Category mismatch after round-trip: %d != %d", i, block2.Category, block.Category)
				}

				// Verify record count matches
				if len(block2.Records) != len(block.Records) {
					t.Errorf("Block %d: Record count mismatch after round-trip: %d != %d", i, len(block2.Records), len(block.Records))
				}
			})
		}
	}
}

func TestFSPECParsing(t *testing.T) {
	tests := []struct {
		name     string
		fspec    []byte
		wantFRNs []int
	}{
		{
			name:     "single byte, first FRN",
			fspec:    []byte{0x80}, // bit 7 set
			wantFRNs: []int{1},
		},
		{
			name:     "single byte, all FRNs",
			fspec:    []byte{0xFE}, // bits 7-1 set, FX=0
			wantFRNs: []int{1, 2, 3, 4, 5, 6, 7},
		},
		{
			name:     "two bytes extended",
			fspec:    []byte{0x81, 0x80}, // FRN 1 + FX, then FRN 8
			wantFRNs: []int{1, 8},
		},
		{
			name:     "three bytes extended",
			fspec:    []byte{0x01, 0x01, 0x80}, // FX only, FX only, then FRN 15
			wantFRNs: []int{15},
		},
		{
			name:     "empty FRNs",
			fspec:    []byte{0x00},
			wantFRNs: []int{},
		},
		{
			name:     "alternating bits",
			fspec:    []byte{0xAA}, // bits 7,5,3,1 set (FRN 1,3,5,7)
			wantFRNs: []int{1, 3, 5, 7},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Build a minimal block with this FSPEC
			data := make([]byte, 3+len(tt.fspec))
			data[0] = 48              // category
			data[1] = 0               // LEN high byte
			data[2] = byte(len(data)) // LEN low byte
			copy(data[3:], tt.fspec)

			block, _, err := Decode(data)
			if err != nil {
				t.Fatalf("Decode() error = %v", err)
			}
			if len(block.Records) != 1 {
				t.Fatalf("Expected 1 record, got %d", len(block.Records))
			}

			gotFRNs := block.Records[0].FRNs()
			if len(gotFRNs) == 0 && len(tt.wantFRNs) == 0 {
				// Both empty, that's fine
				return
			}
			if !reflect.DeepEqual(gotFRNs, tt.wantFRNs) {
				t.Errorf("FRNs() = %v, want %v", gotFRNs, tt.wantFRNs)
			}
		})
	}
}

func TestDecodeAll(t *testing.T) {
	// Two blocks concatenated: CAT48 LEN=5 and CAT34 LEN=5
	data := []byte{
		48, 0, 5, 0x80, 0xAA, // Block 1: CAT48, LEN=5, FSPEC=80, 1 byte data
		34, 0, 5, 0xC0, 0xBB, // Block 2: CAT34, LEN=5, FSPEC=C0, 1 byte data
	}

	blocks, err := DecodeAll(data)
	if err != nil {
		t.Fatalf("DecodeAll() error = %v", err)
	}

	if len(blocks) != 2 {
		t.Fatalf("Expected 2 blocks, got %d", len(blocks))
	}

	if blocks[0].Category != 48 {
		t.Errorf("Block 0 Category = %d, want 48", blocks[0].Category)
	}
	if blocks[1].Category != 34 {
		t.Errorf("Block 1 Category = %d, want 34", blocks[1].Category)
	}
}

func TestDecodeAllRealVectors(t *testing.T) {
	// Concatenate all test vectors
	var allData []byte
	var expectedCount int
	for _, blocks := range testVectors {
		for _, data := range blocks {
			allData = append(allData, data...)
			expectedCount++
		}
	}

	blocks, err := DecodeAll(allData)
	if err != nil {
		t.Fatalf("DecodeAll() error = %v", err)
	}

	if len(blocks) != expectedCount {
		t.Errorf("Expected %d blocks, got %d", expectedCount, len(blocks))
	}
}

func TestCategoryName(t *testing.T) {
	tests := []struct {
		cat  uint8
		want string
	}{
		{48, "Monoradar Target Reports (Transmission)"},
		{62, "System Track Data (SDPS)"},
		{65, "SDPS Service Status Messages"},
		{255, "Unknown Category 255"},
		{0, "Computer System Status"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := CategoryName(tt.cat); got != tt.want {
				t.Errorf("CategoryName(%d) = %v, want %v", tt.cat, got, tt.want)
			}
		})
	}
}

func TestHasFRN(t *testing.T) {
	tests := []struct {
		name   string
		fspec  []byte
		frn    int
		hasFRN bool
	}{
		{"FRN 1 present", []byte{0x80}, 1, true},
		{"FRN 1 absent", []byte{0x40}, 1, false},
		{"FRN 7 present", []byte{0x02}, 7, true},
		{"FRN 8 present extended", []byte{0x01, 0x80}, 8, true},
		{"FRN 8 absent extended", []byte{0x01, 0x40}, 8, false},
		{"FRN 14 present", []byte{0x01, 0x02}, 14, true},
		{"FRN 15 present", []byte{0x01, 0x01, 0x80}, 15, true},
		{"FRN out of range", []byte{0x80}, 10, false},
		{"FRN 0 invalid", []byte{0x80}, 0, false},
		{"negative FRN", []byte{0x80}, -1, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Record{FSPEC: tt.fspec}
			if got := r.HasFRN(tt.frn); got != tt.hasFRN {
				t.Errorf("HasFRN(%d) = %v, want %v", tt.frn, got, tt.hasFRN)
			}
		})
	}
}

func TestSetFRN(t *testing.T) {
	tests := []struct {
		name      string
		initial   []byte
		frn       int
		present   bool
		wantFSPEC []byte
		wantErr   bool
	}{
		{
			name:      "set FRN 1",
			initial:   []byte{0x00},
			frn:       1,
			present:   true,
			wantFSPEC: []byte{0x80},
		},
		{
			name:      "clear FRN 1",
			initial:   []byte{0x80},
			frn:       1,
			present:   false,
			wantFSPEC: []byte{0x00},
		},
		{
			name:      "set FRN 8 extends FSPEC",
			initial:   []byte{0x00},
			frn:       8,
			present:   true,
			wantFSPEC: []byte{0x01, 0x80},
		},
		{
			name:      "set FRN 15 extends FSPEC twice",
			initial:   []byte{0x00},
			frn:       15,
			present:   true,
			wantFSPEC: []byte{0x01, 0x01, 0x80},
		},
		{
			name:    "invalid FRN 0",
			initial: []byte{0x00},
			frn:     0,
			present: true,
			wantErr: true,
		},
		{
			name:    "negative FRN",
			initial: []byte{0x00},
			frn:     -1,
			present: true,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Record{FSPEC: make([]byte, len(tt.initial))}
			copy(r.FSPEC, tt.initial)

			err := r.SetFRN(tt.frn, tt.present)
			if (err != nil) != tt.wantErr {
				t.Errorf("SetFRN() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr {
				return
			}

			if !bytes.Equal(r.FSPEC, tt.wantFSPEC) {
				t.Errorf("FSPEC = %x, want %x", r.FSPEC, tt.wantFSPEC)
			}
		})
	}
}

func TestValidateFSPEC(t *testing.T) {
	tests := []struct {
		name    string
		fspec   []byte
		wantErr bool
	}{
		{"valid single byte", []byte{0x80}, false},
		{"valid single byte no FX", []byte{0xFE}, false},
		{"valid extended", []byte{0x81, 0x80}, false},
		{"valid triple extended", []byte{0x01, 0x01, 0x80}, false},
		{"empty FSPEC", []byte{}, true},
		{"FX set on last byte", []byte{0x81}, true},
		{"FX not set on intermediate byte", []byte{0x80, 0x80}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Record{FSPEC: tt.fspec}
			err := r.ValidateFSPEC()
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateFSPEC() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestClone(t *testing.T) {
	original := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0xFF, 0x80}, Data: []byte{1, 2, 3, 4, 5}},
			{FSPEC: []byte{0x80}, Data: []byte{6, 7, 8}},
		},
	}

	clone := original.Clone()

	// Verify it's a deep copy
	if clone == original {
		t.Error("Clone() returned same pointer")
	}
	if clone.Category != original.Category {
		t.Errorf("Category mismatch: %d != %d", clone.Category, original.Category)
	}
	if len(clone.Records) != len(original.Records) {
		t.Errorf("Record count mismatch: %d != %d", len(clone.Records), len(original.Records))
	}

	// Modify clone and verify original unchanged
	clone.Records[0].FSPEC[0] = 0x00
	if original.Records[0].FSPEC[0] == 0x00 {
		t.Error("Modifying clone affected original")
	}
}

func TestRecordClone(t *testing.T) {
	original := &Record{
		FSPEC: []byte{0xFF, 0x80},
		Data:  []byte{1, 2, 3, 4, 5},
	}

	clone := original.Clone()

	if clone == original {
		t.Error("Clone() returned same pointer")
	}
	if !bytes.Equal(clone.FSPEC, original.FSPEC) {
		t.Error("FSPEC not equal after clone")
	}
	if !bytes.Equal(clone.Data, original.Data) {
		t.Error("Data not equal after clone")
	}

	// Modify clone and verify original unchanged
	clone.Data[0] = 0xFF
	if original.Data[0] == 0xFF {
		t.Error("Modifying clone affected original")
	}
}

func TestEncode(t *testing.T) {
	block := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0x80}, Data: []byte{0xAA}},
		},
	}

	encoded, err := block.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	want := []byte{48, 0, 5, 0x80, 0xAA}
	if !bytes.Equal(encoded, want) {
		t.Errorf("Encode() = %x, want %x", encoded, want)
	}
}

func TestEncodeMaxLength(t *testing.T) {
	// Create a block that's too large
	block := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0x80}, Data: make([]byte, MaxBlockLength)},
		},
	}

	_, err := block.Encode()
	if err == nil {
		t.Error("Encode() should fail for block exceeding max length")
	}
}

// Comprehensive encoder tests
func TestEncodeDataBlock(t *testing.T) {
	tests := []struct {
		name    string
		block   *DataBlock
		want    []byte
		wantErr bool
	}{
		{
			name: "simple block single record",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: []byte{0xAA}},
				},
			},
			want: []byte{48, 0, 5, 0x80, 0xAA},
		},
		{
			name: "header only block (no records)",
			block: &DataBlock{
				Category: 62,
				Records:  []Record{},
			},
			want: []byte{62, 0, 3},
		},
		{
			name: "block with multiple records",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: []byte{0xAA}},
					{FSPEC: []byte{0xC0}, Data: []byte{0xBB, 0xCC}},
				},
			},
			want: []byte{48, 0, 8, 0x80, 0xAA, 0xC0, 0xBB, 0xCC},
		},
		{
			name: "block with extended FSPEC",
			block: &DataBlock{
				Category: 62,
				Records: []Record{
					{FSPEC: []byte{0xFF, 0x80}, Data: []byte{0x01, 0x02, 0x03}},
				},
			},
			want: []byte{62, 0, 8, 0xFF, 0x80, 0x01, 0x02, 0x03},
		},
		{
			name: "block with triple-extended FSPEC",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0x01, 0x01, 0x80}, Data: []byte{0xDD}},
				},
			},
			want: []byte{48, 0, 7, 0x01, 0x01, 0x80, 0xDD},
		},
		{
			name: "category 0",
			block: &DataBlock{
				Category: 0,
				Records: []Record{
					{FSPEC: []byte{0xF0}, Data: []byte{0x11, 0x22}},
				},
			},
			want: []byte{0, 0, 6, 0xF0, 0x11, 0x22},
		},
		{
			name: "category 255 (max)",
			block: &DataBlock{
				Category: 255,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: []byte{}},
				},
			},
			want: []byte{255, 0, 4, 0x80},
		},
		{
			name: "record with empty data",
			block: &DataBlock{
				Category: 34,
				Records: []Record{
					{FSPEC: []byte{0xFE}, Data: []byte{}},
				},
			},
			want: []byte{34, 0, 4, 0xFE},
		},
		{
			name: "record with only FSPEC (no data items indicated)",
			block: &DataBlock{
				Category: 65,
				Records: []Record{
					{FSPEC: []byte{0x00}, Data: []byte{}},
				},
			},
			want: []byte{65, 0, 4, 0x00},
		},
		{
			name: "multiple records with varying FSPEC lengths",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: []byte{0x11}},
					{FSPEC: []byte{0xFF, 0x80}, Data: []byte{0x22, 0x33}},
					{FSPEC: []byte{0x01, 0x01, 0x80}, Data: []byte{0x44}},
				},
			},
			// Header(3) + Rec1(1+1) + Rec2(2+2) + Rec3(3+1) = 3+2+4+4 = 13
			want: []byte{48, 0, 13, 0x80, 0x11, 0xFF, 0x80, 0x22, 0x33, 0x01, 0x01, 0x80, 0x44},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.block.Encode()
			if (err != nil) != tt.wantErr {
				t.Errorf("Encode() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr {
				return
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("Encode() = %x, want %x", got, tt.want)
			}
		})
	}
}

func TestEncodeHeaderFormat(t *testing.T) {
	// Test that the header is correctly formatted:
	// - Byte 0: Category
	// - Bytes 1-2: Length (big-endian)

	block := &DataBlock{
		Category: 0xAB,
		Records: []Record{
			{FSPEC: []byte{0x80}, Data: make([]byte, 250)}, // Total: 3 + 1 + 250 = 254
		},
	}

	encoded, err := block.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	// Check category
	if encoded[0] != 0xAB {
		t.Errorf("Category byte = 0x%02x, want 0xAB", encoded[0])
	}

	// Check length (big-endian): 254 = 0x00FE
	if encoded[1] != 0x00 || encoded[2] != 0xFE {
		t.Errorf("Length bytes = 0x%02x%02x, want 0x00FE", encoded[1], encoded[2])
	}

	// Total length should be 254
	if len(encoded) != 254 {
		t.Errorf("Encoded length = %d, want 254", len(encoded))
	}
}

func TestEncodeLargeLength(t *testing.T) {
	// Test encoding with length > 255 (requires both bytes of length field)

	dataSize := 500
	block := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0x80}, Data: make([]byte, dataSize)},
		},
	}

	encoded, err := block.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	expectedLen := HeaderSize + 1 + dataSize // 3 + 1 + 500 = 504
	if len(encoded) != expectedLen {
		t.Errorf("Encoded length = %d, want %d", len(encoded), expectedLen)
	}

	// Verify length field is big-endian: 504 = 0x01F8
	if encoded[1] != 0x01 || encoded[2] != 0xF8 {
		t.Errorf("Length bytes = 0x%02x%02x, want 0x01F8", encoded[1], encoded[2])
	}
}

func TestEncodeMaxValidLength(t *testing.T) {
	// Test encoding at the maximum valid length (65535 bytes)

	// Header = 3 bytes, FSPEC = 1 byte, so data can be up to 65531 bytes
	maxDataSize := MaxBlockLength - HeaderSize - 1
	block := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0x80}, Data: make([]byte, maxDataSize)},
		},
	}

	encoded, err := block.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	if len(encoded) != MaxBlockLength {
		t.Errorf("Encoded length = %d, want %d", len(encoded), MaxBlockLength)
	}

	// Verify length field: 65535 = 0xFFFF
	if encoded[1] != 0xFF || encoded[2] != 0xFF {
		t.Errorf("Length bytes = 0x%02x%02x, want 0xFFFF", encoded[1], encoded[2])
	}
}

func TestEncodeExceedsMaxLength(t *testing.T) {
	// Test that encoding fails when block would exceed max length

	tests := []struct {
		name  string
		block *DataBlock
	}{
		{
			name: "single record too large",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: make([]byte, MaxBlockLength)},
				},
			},
		},
		{
			name: "multiple records exceed max",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: make([]byte, 30000)},
					{FSPEC: []byte{0x80}, Data: make([]byte, 30000)},
					{FSPEC: []byte{0x80}, Data: make([]byte, 30000)},
				},
			},
		},
		{
			name: "just over max length",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: make([]byte, MaxBlockLength-HeaderSize)},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.block.Encode()
			if err == nil {
				t.Error("Encode() should fail for block exceeding max length")
			}
		})
	}
}

func TestRecordEncode(t *testing.T) {
	tests := []struct {
		name   string
		record *Record
		want   []byte
	}{
		{
			name:   "simple record",
			record: &Record{FSPEC: []byte{0x80}, Data: []byte{0xAA}},
			want:   []byte{0x80, 0xAA},
		},
		{
			name:   "extended FSPEC",
			record: &Record{FSPEC: []byte{0xFF, 0x80}, Data: []byte{0x11, 0x22, 0x33}},
			want:   []byte{0xFF, 0x80, 0x11, 0x22, 0x33},
		},
		{
			name:   "FSPEC only (no data)",
			record: &Record{FSPEC: []byte{0xFE}, Data: []byte{}},
			want:   []byte{0xFE},
		},
		{
			name:   "empty FSPEC with data",
			record: &Record{FSPEC: []byte{}, Data: []byte{0xAA, 0xBB}},
			want:   []byte{0xAA, 0xBB},
		},
		{
			name:   "triple extended FSPEC",
			record: &Record{FSPEC: []byte{0x01, 0x01, 0x80}, Data: []byte{0xDD, 0xEE}},
			want:   []byte{0x01, 0x01, 0x80, 0xDD, 0xEE},
		},
		{
			name:   "nil data",
			record: &Record{FSPEC: []byte{0x80}, Data: nil},
			want:   []byte{0x80},
		},
		{
			name:   "nil FSPEC",
			record: &Record{FSPEC: nil, Data: []byte{0xAA}},
			want:   []byte{0xAA},
		},
		{
			name:   "both nil",
			record: &Record{FSPEC: nil, Data: nil},
			want:   []byte{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.record.Encode()
			if !bytes.Equal(got, tt.want) {
				t.Errorf("Encode() = %x, want %x", got, tt.want)
			}
		})
	}
}

func TestEncodeDecodeRoundTripSingleRecord(t *testing.T) {
	// Test that encoding then decoding produces the same result
	// Note: Only single-record blocks can round-trip perfectly because
	// the decoder cannot determine record boundaries without UAP.

	tests := []struct {
		name  string
		block *DataBlock
	}{
		{
			name: "simple block",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: []byte{0xAA}},
				},
			},
		},
		{
			name: "extended FSPEC",
			block: &DataBlock{
				Category: 34,
				Records: []Record{
					{FSPEC: []byte{0xFF, 0xFF, 0x80}, Data: []byte{0xAA, 0xBB, 0xCC, 0xDD}},
				},
			},
		},
		{
			name: "empty records",
			block: &DataBlock{
				Category: 65,
				Records:  []Record{},
			},
		},
		{
			name: "category 0",
			block: &DataBlock{
				Category: 0,
				Records: []Record{
					{FSPEC: []byte{0xF0}, Data: []byte{0x12, 0x34}},
				},
			},
		},
		{
			name: "category 255",
			block: &DataBlock{
				Category: 255,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: []byte{0xFF}},
				},
			},
		},
		{
			name: "large data",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0xFF, 0x80}, Data: make([]byte, 1000)},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Encode
			encoded, err := tt.block.Encode()
			if err != nil {
				t.Fatalf("Encode() error = %v", err)
			}

			// Decode
			decoded, consumed, err := Decode(encoded)
			if err != nil {
				t.Fatalf("Decode() error = %v", err)
			}

			// Verify consumed all bytes
			if consumed != len(encoded) {
				t.Errorf("Consumed %d bytes, but encoded %d bytes", consumed, len(encoded))
			}

			// Verify category
			if decoded.Category != tt.block.Category {
				t.Errorf("Category = %d, want %d", decoded.Category, tt.block.Category)
			}

			// Verify record count
			if len(decoded.Records) != len(tt.block.Records) {
				t.Errorf("Record count = %d, want %d", len(decoded.Records), len(tt.block.Records))
				return
			}

			// Verify each record
			for i, rec := range decoded.Records {
				origRec := tt.block.Records[i]
				if !bytes.Equal(rec.FSPEC, origRec.FSPEC) {
					t.Errorf("Record %d FSPEC = %x, want %x", i, rec.FSPEC, origRec.FSPEC)
				}
				if !bytes.Equal(rec.Data, origRec.Data) {
					t.Errorf("Record %d Data = %x, want %x", i, rec.Data, origRec.Data)
				}
			}

			// Re-encode and compare
			reencoded, err := decoded.Encode()
			if err != nil {
				t.Fatalf("Re-encode error = %v", err)
			}
			if !bytes.Equal(reencoded, encoded) {
				t.Errorf("Re-encoded bytes differ:\n  got:  %x\n  want: %x", reencoded, encoded)
			}
		})
	}
}

func TestEncodeMultipleRecordsPreservesBytes(t *testing.T) {
	// When encoding multiple records, the decoder (without UAP) will treat
	// them as a single record. This test verifies the raw bytes are preserved.

	block := &DataBlock{
		Category: 62,
		Records: []Record{
			{FSPEC: []byte{0xFE}, Data: []byte{0x11, 0x22}},
			{FSPEC: []byte{0xFF, 0x80}, Data: []byte{0x33, 0x44, 0x55}},
		},
	}

	// Encode
	encoded, err := block.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	// Decode - will get single record containing all data
	decoded, consumed, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}

	if consumed != len(encoded) {
		t.Errorf("Consumed %d bytes, but encoded %d bytes", consumed, len(encoded))
	}

	if decoded.Category != block.Category {
		t.Errorf("Category = %d, want %d", decoded.Category, block.Category)
	}

	// Decoder will parse first FSPEC, then treat rest as data
	// First record FSPEC is 0xFE (FX=0, so single byte)
	// The decoder will see FSPEC=0xFE and treat the rest as Data
	if len(decoded.Records) != 1 {
		t.Errorf("Expected 1 record (decoder limitation), got %d", len(decoded.Records))
	}

	// The total data should match (FSPEC + Data from both records merged)
	// Original: Rec1(0xFE, 0x11, 0x22) + Rec2(0xFF, 0x80, 0x33, 0x44, 0x55)
	// After decode: FSPEC=0xFE, Data=0x11, 0x22, 0xFF, 0x80, 0x33, 0x44, 0x55
	expectedFSPEC := []byte{0xFE}
	expectedData := []byte{0x11, 0x22, 0xFF, 0x80, 0x33, 0x44, 0x55}

	if !bytes.Equal(decoded.Records[0].FSPEC, expectedFSPEC) {
		t.Errorf("FSPEC = %x, want %x", decoded.Records[0].FSPEC, expectedFSPEC)
	}
	if !bytes.Equal(decoded.Records[0].Data, expectedData) {
		t.Errorf("Data = %x, want %x", decoded.Records[0].Data, expectedData)
	}
}

func TestEncodeAllCategories(t *testing.T) {
	// Test encoding with all possible category values
	for cat := 0; cat <= 255; cat++ {
		block := &DataBlock{
			Category: uint8(cat),
			Records: []Record{
				{FSPEC: []byte{0x80}, Data: []byte{0xAA}},
			},
		}

		encoded, err := block.Encode()
		if err != nil {
			t.Errorf("Category %d: Encode() error = %v", cat, err)
			continue
		}

		if encoded[0] != uint8(cat) {
			t.Errorf("Category %d: encoded[0] = %d", cat, encoded[0])
		}

		// Verify round-trip
		decoded, _, err := Decode(encoded)
		if err != nil {
			t.Errorf("Category %d: Decode() error = %v", cat, err)
			continue
		}
		if decoded.Category != uint8(cat) {
			t.Errorf("Category %d: decoded.Category = %d", cat, decoded.Category)
		}
	}
}

func TestEncodeLengthCalculation(t *testing.T) {
	// Test that Length() method matches actual encoded length

	tests := []struct {
		name  string
		block *DataBlock
	}{
		{
			name:  "empty block",
			block: &DataBlock{Category: 48, Records: []Record{}},
		},
		{
			name: "single record",
			block: &DataBlock{
				Category: 48,
				Records:  []Record{{FSPEC: []byte{0x80}, Data: []byte{0xAA}}},
			},
		},
		{
			name: "multiple records",
			block: &DataBlock{
				Category: 48,
				Records: []Record{
					{FSPEC: []byte{0x80}, Data: []byte{0xAA}},
					{FSPEC: []byte{0xFF, 0x80}, Data: []byte{0xBB, 0xCC}},
					{FSPEC: []byte{0x01, 0x01, 0x80}, Data: []byte{0xDD}},
				},
			},
		},
		{
			name: "large data",
			block: &DataBlock{
				Category: 48,
				Records:  []Record{{FSPEC: []byte{0x80}, Data: make([]byte, 5000)}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expectedLen := tt.block.Length()
			encoded, err := tt.block.Encode()
			if err != nil {
				t.Fatalf("Encode() error = %v", err)
			}
			if len(encoded) != expectedLen {
				t.Errorf("Length() = %d, but encoded length = %d", expectedLen, len(encoded))
			}
		})
	}
}

func TestEncodeRecordOrder(t *testing.T) {
	// Verify records are encoded in the correct order

	block := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0x11}, Data: []byte{0xAA}},
			{FSPEC: []byte{0x22}, Data: []byte{0xBB}},
			{FSPEC: []byte{0x33}, Data: []byte{0xCC}},
		},
	}

	encoded, err := block.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	// Expected: CAT(48) + LEN(0,9) + Rec1(0x11,0xAA) + Rec2(0x22,0xBB) + Rec3(0x33,0xCC)
	want := []byte{48, 0, 9, 0x11, 0xAA, 0x22, 0xBB, 0x33, 0xCC}
	if !bytes.Equal(encoded, want) {
		t.Errorf("Encode() = %x, want %x", encoded, want)
	}
}

func TestEncodeDoesNotMutateInput(t *testing.T) {
	// Verify that Encode() doesn't modify the input block

	originalFSPEC := []byte{0x80, 0x00}
	originalData := []byte{0xAA, 0xBB, 0xCC}

	block := &DataBlock{
		Category: 48,
		Records: []Record{
			{
				FSPEC: append([]byte{}, originalFSPEC...),
				Data:  append([]byte{}, originalData...),
			},
		},
	}

	_, err := block.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	// Verify FSPEC wasn't mutated
	if !bytes.Equal(block.Records[0].FSPEC, originalFSPEC) {
		t.Errorf("FSPEC was mutated: %x != %x", block.Records[0].FSPEC, originalFSPEC)
	}

	// Verify Data wasn't mutated
	if !bytes.Equal(block.Records[0].Data, originalData) {
		t.Errorf("Data was mutated: %x != %x", block.Records[0].Data, originalData)
	}
}

func TestRecordLength(t *testing.T) {
	r := &Record{
		FSPEC: []byte{0xFF, 0x80},
		Data:  []byte{1, 2, 3, 4, 5},
	}

	if got := r.Length(); got != 7 {
		t.Errorf("Length() = %d, want 7", got)
	}
}

func TestDataBlockLength(t *testing.T) {
	block := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0x80}, Data: []byte{0xAA}},
			{FSPEC: []byte{0xC0}, Data: []byte{0xBB, 0xCC}},
		},
	}

	// Header (3) + Record1 (1+1) + Record2 (1+2) = 8
	if got := block.Length(); got != 8 {
		t.Errorf("Length() = %d, want 8", got)
	}
}

func TestString(t *testing.T) {
	block := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0x80}, Data: []byte{0xAA}},
		},
	}

	str := block.String()
	if str == "" {
		t.Error("String() returned empty string")
	}
	// Just verify it doesn't panic and produces some output
	t.Logf("DataBlock.String() = %s", str)

	recStr := block.Records[0].String()
	if recStr == "" {
		t.Error("Record.String() returned empty string")
	}
	t.Logf("Record.String() = %s", recStr)
}

func TestDecodeEdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{
			name:    "nil data",
			data:    nil,
			wantErr: true,
		},
		{
			name:    "single byte",
			data:    []byte{48},
			wantErr: true,
		},
		{
			name:    "two bytes",
			data:    []byte{48, 0},
			wantErr: true,
		},
		{
			name:    "length field is zero",
			data:    []byte{48, 0, 0},
			wantErr: true,
		},
		{
			name:    "length field is 1",
			data:    []byte{48, 0, 1},
			wantErr: true,
		},
		{
			name:    "length field is 2",
			data:    []byte{48, 0, 2},
			wantErr: true,
		},
		{
			name:    "valid minimum block (header only)",
			data:    []byte{48, 0, 3},
			wantErr: false,
		},
		{
			name:    "max category",
			data:    []byte{255, 0, 3},
			wantErr: false,
		},
		{
			name:    "FSPEC with endless FX",
			data:    []byte{48, 0, 5, 0x01, 0x01}, // FX bits set but no terminator
			wantErr: true,
		},
		{
			name:    "large valid length",
			data:    append([]byte{48, 0x01, 0x00}, make([]byte, 253)...), // LEN=256
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := Decode(tt.data)
			if (err != nil) != tt.wantErr {
				t.Errorf("Decode() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestDecodeAllEdgeCases(t *testing.T) {
	tests := []struct {
		name       string
		data       []byte
		wantBlocks int
		wantErr    bool
	}{
		{
			name:       "empty data",
			data:       []byte{},
			wantBlocks: 0,
			wantErr:    false,
		},
		{
			name:       "partial block",
			data:       []byte{48, 0},
			wantBlocks: 0,
			wantErr:    true,
		},
		{
			name:       "first block bad length",
			data:       []byte{48, 0, 100},
			wantBlocks: 0,
			wantErr:    true,
		},
		{
			name:       "second block truncated",
			data:       []byte{48, 0, 3, 62, 0},
			wantBlocks: 1,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blocks, err := DecodeAll(tt.data)
			if (err != nil) != tt.wantErr {
				t.Errorf("DecodeAll() error = %v, wantErr %v", err, tt.wantErr)
			}
			if len(blocks) != tt.wantBlocks {
				t.Errorf("DecodeAll() returned %d blocks, want %d", len(blocks), tt.wantBlocks)
			}
		})
	}
}

func TestEncoder(t *testing.T) {
	block := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0x80}, Data: []byte{0xAA, 0xBB}},
		},
	}

	var buf bytes.Buffer
	enc := NewEncoder(&buf)

	err := enc.Encode(block)
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	// Verify output
	expected := []byte{48, 0, 6, 0x80, 0xAA, 0xBB}
	if !bytes.Equal(buf.Bytes(), expected) {
		t.Errorf("Encode() = %x, want %x", buf.Bytes(), expected)
	}
}

func TestEncoderMultipleBlocks(t *testing.T) {
	blocks := []*DataBlock{
		{Category: 48, Records: []Record{{FSPEC: []byte{0x80}, Data: []byte{0xAA}}}},
		{Category: 62, Records: []Record{{FSPEC: []byte{0xC0}, Data: []byte{0xBB}}}},
	}

	var buf bytes.Buffer
	enc := NewEncoder(&buf)

	for _, block := range blocks {
		if err := enc.Encode(block); err != nil {
			t.Fatalf("Encode() error = %v", err)
		}
	}

	// Verify concatenated output
	expected := []byte{
		48, 0, 5, 0x80, 0xAA, // Block 1
		62, 0, 5, 0xC0, 0xBB, // Block 2
	}
	if !bytes.Equal(buf.Bytes(), expected) {
		t.Errorf("Encode() = %x, want %x", buf.Bytes(), expected)
	}
}

func TestDecoder(t *testing.T) {
	data := []byte{48, 0, 6, 0x80, 0xAA, 0xBB}
	dec := NewDecoder(bytes.NewReader(data))

	block, err := dec.Decode()
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}

	if block.Category != 48 {
		t.Errorf("Category = %d, want 48", block.Category)
	}
	if len(block.Records) != 1 {
		t.Fatalf("Records = %d, want 1", len(block.Records))
	}
	if !bytes.Equal(block.Records[0].FSPEC, []byte{0x80}) {
		t.Errorf("FSPEC = %x, want 80", block.Records[0].FSPEC)
	}
	if !bytes.Equal(block.Records[0].Data, []byte{0xAA, 0xBB}) {
		t.Errorf("Data = %x, want AABB", block.Records[0].Data)
	}
}

func TestDecoderMultipleBlocks(t *testing.T) {
	data := []byte{
		48, 0, 5, 0x80, 0xAA, // Block 1
		62, 0, 5, 0xC0, 0xBB, // Block 2
	}
	dec := NewDecoder(bytes.NewReader(data))

	// Read first block
	block1, err := dec.Decode()
	if err != nil {
		t.Fatalf("Decode() block 1 error = %v", err)
	}
	if block1.Category != 48 {
		t.Errorf("Block 1 Category = %d, want 48", block1.Category)
	}

	// Read second block
	block2, err := dec.Decode()
	if err != nil {
		t.Fatalf("Decode() block 2 error = %v", err)
	}
	if block2.Category != 62 {
		t.Errorf("Block 2 Category = %d, want 62", block2.Category)
	}

	// Should return EOF
	_, err = dec.Decode()
	if err == nil {
		t.Error("Decode() should return error at end of stream")
	}
}

func TestDecoderEOF(t *testing.T) {
	dec := NewDecoder(bytes.NewReader([]byte{}))

	_, err := dec.Decode()
	if err == nil {
		t.Error("Decode() should return error on empty input")
	}
}

func TestEncoderDecoderRoundTrip(t *testing.T) {
	original := &DataBlock{
		Category: 48,
		Records: []Record{
			{FSPEC: []byte{0xFF, 0x80}, Data: []byte{0x01, 0x02, 0x03, 0x04, 0x05}},
		},
	}

	// Encode
	var buf bytes.Buffer
	enc := NewEncoder(&buf)
	if err := enc.Encode(original); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	// Decode
	dec := NewDecoder(bytes.NewReader(buf.Bytes()))
	decoded, err := dec.Decode()
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}

	// Verify
	if decoded.Category != original.Category {
		t.Errorf("Category = %d, want %d", decoded.Category, original.Category)
	}
	if len(decoded.Records) != len(original.Records) {
		t.Fatalf("Records = %d, want %d", len(decoded.Records), len(original.Records))
	}
	if !bytes.Equal(decoded.Records[0].FSPEC, original.Records[0].FSPEC) {
		t.Errorf("FSPEC = %x, want %x", decoded.Records[0].FSPEC, original.Records[0].FSPEC)
	}
	if !bytes.Equal(decoded.Records[0].Data, original.Records[0].Data) {
		t.Errorf("Data = %x, want %x", decoded.Records[0].Data, original.Records[0].Data)
	}
}

