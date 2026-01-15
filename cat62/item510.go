package cat62

// ComposedTrackEntry represents a single entry in the composed track number.
type ComposedTrackEntry struct {
	SystemUnitID uint8  // System Unit Identification
	TrackNumber  uint16 // System Track Number (15 bits)
}

// ComposedTrackNumber represents I062/510 - Composed Track Number.
// Identification of a system track from multiple cooperating units.
// Format: Extendible data item, comprising 3-octet parts with FX extension.
// First part is the Master Track Number, followed by Slave Track Numbers.
type ComposedTrackNumber struct {
	MasterTrack ComposedTrackEntry   // Master track number
	SlaveTracks []ComposedTrackEntry // Slave track numbers (optional)
}

// DecodeComposedTrackNumber decodes I062/510 from bytes.
// Returns the ComposedTrackNumber and the number of bytes consumed.
func DecodeComposedTrackNumber(data []byte) (*ComposedTrackNumber, int, error) {
	if len(data) < 3 {
		return nil, 0, ErrDataTooShort
	}

	t := &ComposedTrackNumber{}
	offset := 0

	// Read master track
	t.MasterTrack = ComposedTrackEntry{
		SystemUnitID: data[offset],
		TrackNumber:  uint16(data[offset+1])<<7 | uint16(data[offset+2]>>1),
	}
	fx := data[offset+2] & 0x01
	offset += 3

	// Read slave tracks
	for fx != 0 {
		if len(data) < offset+3 {
			return nil, 0, ErrDataTooShort
		}
		entry := ComposedTrackEntry{
			SystemUnitID: data[offset],
			TrackNumber:  uint16(data[offset+1])<<7 | uint16(data[offset+2]>>1),
		}
		t.SlaveTracks = append(t.SlaveTracks, entry)
		fx = data[offset+2] & 0x01
		offset += 3
	}

	return t, offset, nil
}

// Encode encodes I062/510 to bytes.
func (t *ComposedTrackNumber) Encode() []byte {
	var buf []byte

	// Encode master track
	hasSlave := len(t.SlaveTracks) > 0
	b := make([]byte, 3)
	b[0] = t.MasterTrack.SystemUnitID
	b[1] = byte(t.MasterTrack.TrackNumber >> 7)
	b[2] = byte(t.MasterTrack.TrackNumber<<1) & 0xFE
	if hasSlave {
		b[2] |= 0x01
	}
	buf = append(buf, b...)

	// Encode slave tracks
	for i, slave := range t.SlaveTracks {
		b := make([]byte, 3)
		b[0] = slave.SystemUnitID
		b[1] = byte(slave.TrackNumber >> 7)
		b[2] = byte(slave.TrackNumber<<1) & 0xFE
		if i < len(t.SlaveTracks)-1 {
			b[2] |= 0x01
		}
		buf = append(buf, b...)
	}

	return buf
}

// Len returns the encoded length.
func (t *ComposedTrackNumber) Len() int {
	return 3 + len(t.SlaveTracks)*3
}
