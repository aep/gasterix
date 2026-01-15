package cat62

// CalculatedPositionCartesian represents I062/100 - Calculated Track Position (Cartesian).
// Calculated position in Cartesian co-ordinates with a resolution of 0.5m.
// Format: 6-octet fixed length
// X and Y are signed 24-bit integers, LSB = 0.5 m
type CalculatedPositionCartesian struct {
	X int32 // X coordinate in 0.5m units (signed 24-bit, range ±4194 km)
	Y int32 // Y coordinate in 0.5m units (signed 24-bit, range ±4194 km)
}

const cartesianPositionLSB = 0.5 // meters

// DecodeCalculatedPositionCartesian decodes I062/100 from bytes.
func DecodeCalculatedPositionCartesian(data []byte) (*CalculatedPositionCartesian, error) {
	if len(data) < 6 {
		return nil, ErrDataTooShort
	}
	// 24-bit signed values
	x := int32(data[0])<<16 | int32(data[1])<<8 | int32(data[2])
	if x&0x800000 != 0 {
		x |= ^0xFFFFFF // Sign extend
	}
	y := int32(data[3])<<16 | int32(data[4])<<8 | int32(data[5])
	if y&0x800000 != 0 {
		y |= ^0xFFFFFF // Sign extend
	}
	return &CalculatedPositionCartesian{
		X: x,
		Y: y,
	}, nil
}

// Encode encodes I062/100 to bytes.
func (c *CalculatedPositionCartesian) Encode() []byte {
	return []byte{
		byte(c.X >> 16),
		byte(c.X >> 8),
		byte(c.X),
		byte(c.Y >> 16),
		byte(c.Y >> 8),
		byte(c.Y),
	}
}

// Len returns the encoded length.
func (c *CalculatedPositionCartesian) Len() int {
	return 6
}

// XMeters returns the X coordinate in meters.
func (c *CalculatedPositionCartesian) XMeters() float64 {
	return float64(c.X) * cartesianPositionLSB
}

// YMeters returns the Y coordinate in meters.
func (c *CalculatedPositionCartesian) YMeters() float64 {
	return float64(c.Y) * cartesianPositionLSB
}

// SetFromMeters sets the position from meters.
func (c *CalculatedPositionCartesian) SetFromMeters(x, y float64) {
	c.X = int32(x / cartesianPositionLSB)
	c.Y = int32(y / cartesianPositionLSB)
}
