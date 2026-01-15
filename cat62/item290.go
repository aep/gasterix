package cat62

import "encoding/binary"

// SystemTrackUpdateAges represents I062/290 - System Track Update Ages.
// Ages of the last plot/local track/target report update for each sensor type.
// Format: Compound Data Item with FX-extended primary subfield
type SystemTrackUpdateAges struct {
	TrackAge *uint8  // SF1: Track age (LSB = 1/4 s, max 63.75s)
	PSRAge   *uint8  // SF2: PSR age (LSB = 1/4 s, max 63.75s)
	SSRAge   *uint8  // SF3: SSR age (LSB = 1/4 s, max 63.75s)
	MDSAge   *uint8  // SF4: Mode S age (LSB = 1/4 s, max 63.75s)
	ADSAge   *uint16 // SF5: ADS-C age (LSB = 1/4 s, max 16383.75s) - 2 bytes!
	ESAge    *uint8  // SF6: ADS-B Extended Squitter age (LSB = 1/4 s)
	VDLAge   *uint8  // SF7: ADS-B VDL Mode 4 age (LSB = 1/4 s)
	UATAge   *uint8  // SF8: ADS-B UAT age (LSB = 1/4 s)
	LOPAge   *uint8  // SF9: Loop age (LSB = 1/4 s)
	MLTAge   *uint8  // SF10: Multilateration age (LSB = 1/4 s)
}

const trackAgeLSB = 0.25 // seconds per LSB

// DecodeSystemTrackUpdateAges decodes I062/290 from bytes.
// Returns the SystemTrackUpdateAges and the number of bytes consumed.
func DecodeSystemTrackUpdateAges(data []byte) (*SystemTrackUpdateAges, int, error) {
	if len(data) < 1 {
		return nil, 0, ErrDataTooShort
	}

	t := &SystemTrackUpdateAges{}
	offset := 0

	// Read primary subfield (FX extended)
	var primary uint16
	b := data[offset]
	primary = uint16(b) << 8
	offset++

	// Check for extension
	if b&0x01 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		b = data[offset]
		primary |= uint16(b)
		offset++
	}

	// Now read subfields based on primary subfield bits
	// Subfield 1: Track age (bit 16)
	if primary&0x8000 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		t.TrackAge = &v
		offset++
	}

	// Subfield 2: PSR age (bit 15)
	if primary&0x4000 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		t.PSRAge = &v
		offset++
	}

	// Subfield 3: SSR age (bit 14)
	if primary&0x2000 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		t.SSRAge = &v
		offset++
	}

	// Subfield 4: Mode S age (bit 13)
	if primary&0x1000 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		t.MDSAge = &v
		offset++
	}

	// Subfield 5: ADS-C age (bit 12) - 2 bytes!
	if primary&0x0800 != 0 {
		if len(data) <= offset+1 {
			return nil, 0, ErrDataTooShort
		}
		v := binary.BigEndian.Uint16(data[offset : offset+2])
		t.ADSAge = &v
		offset += 2
	}

	// Subfield 6: ES age (bit 11)
	if primary&0x0400 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		t.ESAge = &v
		offset++
	}

	// Subfield 7: VDL age (bit 10)
	if primary&0x0200 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		t.VDLAge = &v
		offset++
	}

	// Subfield 8: UAT age (bit 8)
	if primary&0x0080 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		t.UATAge = &v
		offset++
	}

	// Subfield 9: Loop age (bit 7)
	if primary&0x0040 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		t.LOPAge = &v
		offset++
	}

	// Subfield 10: MLT age (bit 6)
	if primary&0x0020 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		t.MLTAge = &v
		offset++
	}

	return t, offset, nil
}

// Encode encodes I062/290 to bytes.
func (t *SystemTrackUpdateAges) Encode() []byte {
	var buf []byte

	// Build primary subfield
	var primary uint16

	if t.TrackAge != nil {
		primary |= 0x8000
	}
	if t.PSRAge != nil {
		primary |= 0x4000
	}
	if t.SSRAge != nil {
		primary |= 0x2000
	}
	if t.MDSAge != nil {
		primary |= 0x1000
	}
	if t.ADSAge != nil {
		primary |= 0x0800
	}
	if t.ESAge != nil {
		primary |= 0x0400
	}
	if t.VDLAge != nil {
		primary |= 0x0200
	}

	// Check if we need the second octet of primary subfield
	needSecondOctet := t.UATAge != nil || t.LOPAge != nil || t.MLTAge != nil

	if t.UATAge != nil {
		primary |= 0x0080
	}
	if t.LOPAge != nil {
		primary |= 0x0040
	}
	if t.MLTAge != nil {
		primary |= 0x0020
	}

	// Write primary subfield
	firstByte := byte(primary >> 8)
	if needSecondOctet {
		firstByte |= 0x01 // Set FX bit
	}
	buf = append(buf, firstByte)

	if needSecondOctet {
		buf = append(buf, byte(primary))
	}

	// Write subfields in order
	if t.TrackAge != nil {
		buf = append(buf, *t.TrackAge)
	}
	if t.PSRAge != nil {
		buf = append(buf, *t.PSRAge)
	}
	if t.SSRAge != nil {
		buf = append(buf, *t.SSRAge)
	}
	if t.MDSAge != nil {
		buf = append(buf, *t.MDSAge)
	}
	if t.ADSAge != nil {
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, *t.ADSAge)
		buf = append(buf, b...)
	}
	if t.ESAge != nil {
		buf = append(buf, *t.ESAge)
	}
	if t.VDLAge != nil {
		buf = append(buf, *t.VDLAge)
	}
	if t.UATAge != nil {
		buf = append(buf, *t.UATAge)
	}
	if t.LOPAge != nil {
		buf = append(buf, *t.LOPAge)
	}
	if t.MLTAge != nil {
		buf = append(buf, *t.MLTAge)
	}

	return buf
}

// Len returns the encoded length.
func (t *SystemTrackUpdateAges) Len() int {
	return len(t.Encode())
}

// TrackAgeSeconds returns the track age in seconds.
func (t *SystemTrackUpdateAges) TrackAgeSeconds() *float64 {
	if t.TrackAge == nil {
		return nil
	}
	v := float64(*t.TrackAge) * trackAgeLSB
	return &v
}

// PSRAgeSeconds returns the PSR age in seconds.
func (t *SystemTrackUpdateAges) PSRAgeSeconds() *float64 {
	if t.PSRAge == nil {
		return nil
	}
	v := float64(*t.PSRAge) * trackAgeLSB
	return &v
}

// SSRAgeSeconds returns the SSR age in seconds.
func (t *SystemTrackUpdateAges) SSRAgeSeconds() *float64 {
	if t.SSRAge == nil {
		return nil
	}
	v := float64(*t.SSRAge) * trackAgeLSB
	return &v
}

// MDSAgeSeconds returns the Mode S age in seconds.
func (t *SystemTrackUpdateAges) MDSAgeSeconds() *float64 {
	if t.MDSAge == nil {
		return nil
	}
	v := float64(*t.MDSAge) * trackAgeLSB
	return &v
}

// ADSAgeSeconds returns the ADS-C age in seconds.
func (t *SystemTrackUpdateAges) ADSAgeSeconds() *float64 {
	if t.ADSAge == nil {
		return nil
	}
	v := float64(*t.ADSAge) * trackAgeLSB
	return &v
}
