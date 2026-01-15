package cat62

import "encoding/binary"

// CalculatedTrackGeometricAltitude represents I062/130 - Calculated Track Geometric Altitude.
// Vertical distance between the target and the projection of its position
// on the earth's ellipsoid, as defined by WGS84.
// Format: 2-octet fixed length
// LSB = 6.25 ft, Range: -1500 ft to 150000 ft
type CalculatedTrackGeometricAltitude struct {
	Altitude int16 // Altitude in 6.25 ft units
}

const geometricAltitudeLSB = 6.25 // feet

// DecodeCalculatedTrackGeometricAltitude decodes I062/130 from bytes.
func DecodeCalculatedTrackGeometricAltitude(data []byte) (*CalculatedTrackGeometricAltitude, error) {
	if len(data) < 2 {
		return nil, ErrDataTooShort
	}
	return &CalculatedTrackGeometricAltitude{
		Altitude: int16(binary.BigEndian.Uint16(data[:2])),
	}, nil
}

// Encode encodes I062/130 to bytes.
func (c *CalculatedTrackGeometricAltitude) Encode() []byte {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, uint16(c.Altitude))
	return buf
}

// Len returns the encoded length.
func (c *CalculatedTrackGeometricAltitude) Len() int {
	return 2
}

// AltitudeFeet returns the altitude in feet.
func (c *CalculatedTrackGeometricAltitude) AltitudeFeet() float64 {
	return float64(c.Altitude) * geometricAltitudeLSB
}

// SetFromFeet sets the altitude from feet.
func (c *CalculatedTrackGeometricAltitude) SetFromFeet(feet float64) {
	c.Altitude = int16(feet / geometricAltitudeLSB)
}

// CalculatedTrackBarometricAltitude represents I062/135 - Calculated Track Barometric Altitude.
// Calculated Barometric Altitude of the track.
// Format: 2-octet fixed length
// LSB = 1/4 FL = 25 ft, Range: -15 FL to 1500 FL
type CalculatedTrackBarometricAltitude struct {
	QNH      bool  // QNH correction applied
	Altitude int16 // Altitude in 1/4 FL (25 ft) units (15 bits, signed)
}

const barometricAltitudeLSB = 25.0 // feet (1/4 FL)

// DecodeCalculatedTrackBarometricAltitude decodes I062/135 from bytes.
func DecodeCalculatedTrackBarometricAltitude(data []byte) (*CalculatedTrackBarometricAltitude, error) {
	if len(data) < 2 {
		return nil, ErrDataTooShort
	}
	val := binary.BigEndian.Uint16(data[:2])
	alt := int16(val & 0x7FFF)
	// Sign extend from 15 bits
	if alt&0x4000 != 0 {
		alt |= ^0x7FFF
	}
	return &CalculatedTrackBarometricAltitude{
		QNH:      val&0x8000 != 0,
		Altitude: alt,
	}, nil
}

// Encode encodes I062/135 to bytes.
func (c *CalculatedTrackBarometricAltitude) Encode() []byte {
	var val uint16 = uint16(c.Altitude) & 0x7FFF
	if c.QNH {
		val |= 0x8000
	}
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, val)
	return buf
}

// Len returns the encoded length.
func (c *CalculatedTrackBarometricAltitude) Len() int {
	return 2
}

// FlightLevel returns the altitude as a flight level.
func (c *CalculatedTrackBarometricAltitude) FlightLevel() float64 {
	return float64(c.Altitude) / 4.0
}

// AltitudeFeet returns the altitude in feet.
func (c *CalculatedTrackBarometricAltitude) AltitudeFeet() float64 {
	return float64(c.Altitude) * barometricAltitudeLSB
}

// SetFromFlightLevel sets the altitude from a flight level.
func (c *CalculatedTrackBarometricAltitude) SetFromFlightLevel(fl float64) {
	c.Altitude = int16(fl * 4.0)
}

// MeasuredFlightLevel represents I062/136 - Measured Flight Level.
// Last valid and credible flight level used to update the track.
// Format: 2-octet fixed length
// LSB = 1/4 FL, Range: -15 FL to 1500 FL
type MeasuredFlightLevel struct {
	FlightLevel int16 // Flight level in 1/4 FL units
}

// DecodeMeasuredFlightLevel decodes I062/136 from bytes.
func DecodeMeasuredFlightLevel(data []byte) (*MeasuredFlightLevel, error) {
	if len(data) < 2 {
		return nil, ErrDataTooShort
	}
	return &MeasuredFlightLevel{
		FlightLevel: int16(binary.BigEndian.Uint16(data[:2])),
	}, nil
}

// Encode encodes I062/136 to bytes.
func (m *MeasuredFlightLevel) Encode() []byte {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, uint16(m.FlightLevel))
	return buf
}

// Len returns the encoded length.
func (m *MeasuredFlightLevel) Len() int {
	return 2
}

// FL returns the flight level as a float.
func (m *MeasuredFlightLevel) FL() float64 {
	return float64(m.FlightLevel) / 4.0
}

// AltitudeFeet returns the altitude in feet.
func (m *MeasuredFlightLevel) AltitudeFeet() float64 {
	return float64(m.FlightLevel) * barometricAltitudeLSB
}

// SetFromFL sets the flight level from a float.
func (m *MeasuredFlightLevel) SetFromFL(fl float64) {
	m.FlightLevel = int16(fl * 4.0)
}
