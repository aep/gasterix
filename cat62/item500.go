package cat62

import "encoding/binary"

// EstimatedAccuracies represents I062/500 - Estimated Accuracies.
// Overview of all important accuracies (standard deviations).
// Format: Compound Data Item with FX-extended primary subfield
type EstimatedAccuracies struct {
	// SF1: Estimated Accuracy Of Track Position (Cartesian)
	// X and Y components, LSB = 0.5m
	APC *struct {
		X uint16
		Y uint16
	}

	// SF2: XY Covariance Component (signed, LSB = 0.5m)
	COV *int16

	// SF3: Estimated Accuracy Of Track Position (WGS-84)
	// Latitude and Longitude components, LSB = 180/2^25 degrees
	APW *struct {
		Lat uint16
		Lon uint16
	}

	// SF4: Estimated Accuracy Of Calculated Track Geometric Altitude
	// LSB = 6.25 ft
	AGA *uint8

	// SF5: Estimated Accuracy Of Calculated Track Barometric Altitude
	// LSB = 1/4 FL
	ABA *uint8

	// SF6: Estimated Accuracy Of Track Velocity (Cartesian)
	// X and Y components, LSB = 0.25 m/s
	ATV *struct {
		X uint8
		Y uint8
	}

	// SF7: Estimated Accuracy Of Acceleration (Cartesian)
	// X and Y components, LSB = 0.25 m/s²
	AA *struct {
		X uint8
		Y uint8
	}

	// SF8: Estimated Accuracy Of Rate Of Climb/Descent
	// LSB = 6.25 feet/minute
	ARC *uint8
}

// DecodeEstimatedAccuracies decodes I062/500 from bytes.
// Returns the EstimatedAccuracies and the number of bytes consumed.
func DecodeEstimatedAccuracies(data []byte) (*EstimatedAccuracies, int, error) {
	if len(data) < 1 {
		return nil, 0, ErrDataTooShort
	}

	e := &EstimatedAccuracies{}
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

	// SF1: APC - Position accuracy Cartesian (4 bytes)
	if primary&0x8000 != 0 {
		if len(data) < offset+4 {
			return nil, 0, ErrDataTooShort
		}
		e.APC = &struct{ X, Y uint16 }{
			X: binary.BigEndian.Uint16(data[offset : offset+2]),
			Y: binary.BigEndian.Uint16(data[offset+2 : offset+4]),
		}
		offset += 4
	}

	// SF2: COV - XY Covariance (2 bytes)
	if primary&0x4000 != 0 {
		if len(data) < offset+2 {
			return nil, 0, ErrDataTooShort
		}
		v := int16(binary.BigEndian.Uint16(data[offset : offset+2]))
		e.COV = &v
		offset += 2
	}

	// SF3: APW - Position accuracy WGS-84 (4 bytes)
	if primary&0x2000 != 0 {
		if len(data) < offset+4 {
			return nil, 0, ErrDataTooShort
		}
		e.APW = &struct{ Lat, Lon uint16 }{
			Lat: binary.BigEndian.Uint16(data[offset : offset+2]),
			Lon: binary.BigEndian.Uint16(data[offset+2 : offset+4]),
		}
		offset += 4
	}

	// SF4: AGA - Geometric altitude accuracy (1 byte)
	if primary&0x1000 != 0 {
		if len(data) < offset+1 {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		e.AGA = &v
		offset++
	}

	// SF5: ABA - Barometric altitude accuracy (1 byte)
	if primary&0x0800 != 0 {
		if len(data) < offset+1 {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		e.ABA = &v
		offset++
	}

	// SF6: ATV - Velocity accuracy (2 bytes)
	if primary&0x0400 != 0 {
		if len(data) < offset+2 {
			return nil, 0, ErrDataTooShort
		}
		e.ATV = &struct{ X, Y uint8 }{
			X: data[offset],
			Y: data[offset+1],
		}
		offset += 2
	}

	// SF7: AA - Acceleration accuracy (2 bytes)
	if primary&0x0200 != 0 {
		if len(data) < offset+2 {
			return nil, 0, ErrDataTooShort
		}
		e.AA = &struct{ X, Y uint8 }{
			X: data[offset],
			Y: data[offset+1],
		}
		offset += 2
	}

	// SF8: ARC - Rate of climb/descent accuracy (1 byte)
	if primary&0x0080 != 0 {
		if len(data) < offset+1 {
			return nil, 0, ErrDataTooShort
		}
		v := data[offset]
		e.ARC = &v
		offset++
	}

	return e, offset, nil
}

// Encode encodes I062/500 to bytes.
func (e *EstimatedAccuracies) Encode() []byte {
	var buf []byte

	// Build primary subfield
	var primary uint16

	if e.APC != nil {
		primary |= 0x8000
	}
	if e.COV != nil {
		primary |= 0x4000
	}
	if e.APW != nil {
		primary |= 0x2000
	}
	if e.AGA != nil {
		primary |= 0x1000
	}
	if e.ABA != nil {
		primary |= 0x0800
	}
	if e.ATV != nil {
		primary |= 0x0400
	}
	if e.AA != nil {
		primary |= 0x0200
	}

	// Check if we need the second octet of primary subfield
	needSecondOctet := e.ARC != nil

	if e.ARC != nil {
		primary |= 0x0080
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
	if e.APC != nil {
		b := make([]byte, 4)
		binary.BigEndian.PutUint16(b[0:2], e.APC.X)
		binary.BigEndian.PutUint16(b[2:4], e.APC.Y)
		buf = append(buf, b...)
	}
	if e.COV != nil {
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(*e.COV))
		buf = append(buf, b...)
	}
	if e.APW != nil {
		b := make([]byte, 4)
		binary.BigEndian.PutUint16(b[0:2], e.APW.Lat)
		binary.BigEndian.PutUint16(b[2:4], e.APW.Lon)
		buf = append(buf, b...)
	}
	if e.AGA != nil {
		buf = append(buf, *e.AGA)
	}
	if e.ABA != nil {
		buf = append(buf, *e.ABA)
	}
	if e.ATV != nil {
		buf = append(buf, e.ATV.X, e.ATV.Y)
	}
	if e.AA != nil {
		buf = append(buf, e.AA.X, e.AA.Y)
	}
	if e.ARC != nil {
		buf = append(buf, *e.ARC)
	}

	return buf
}

// Len returns the encoded length.
func (e *EstimatedAccuracies) Len() int {
	return len(e.Encode())
}

// Position accuracy helper methods

// APCMeters returns the position accuracy (Cartesian) in meters.
func (e *EstimatedAccuracies) APCMeters() (x, y *float64) {
	if e.APC == nil {
		return nil, nil
	}
	xv := float64(e.APC.X) * 0.5
	yv := float64(e.APC.Y) * 0.5
	return &xv, &yv
}

// AGAFeet returns the geometric altitude accuracy in feet.
func (e *EstimatedAccuracies) AGAFeet() *float64 {
	if e.AGA == nil {
		return nil
	}
	v := float64(*e.AGA) * 6.25
	return &v
}

// ABAFlightLevel returns the barometric altitude accuracy in flight levels.
func (e *EstimatedAccuracies) ABAFlightLevel() *float64 {
	if e.ABA == nil {
		return nil
	}
	v := float64(*e.ABA) / 4.0
	return &v
}
