package cat62

import "encoding/binary"

// CalculatedVelocityCartesian represents I062/185 - Calculated Track Velocity (Cartesian).
// Calculated track velocity expressed in Cartesian co-ordinates.
// Format: 4-octet fixed length
// LSB = 0.25 m/s, Range: -8192 m/s to 8191.75 m/s
type CalculatedVelocityCartesian struct {
	Vx int16 // X component of velocity in 0.25 m/s units
	Vy int16 // Y component of velocity in 0.25 m/s units
}

const velocityLSB = 0.25 // m/s

// DecodeCalculatedVelocityCartesian decodes I062/185 from bytes.
func DecodeCalculatedVelocityCartesian(data []byte) (*CalculatedVelocityCartesian, error) {
	if len(data) < 4 {
		return nil, ErrDataTooShort
	}
	return &CalculatedVelocityCartesian{
		Vx: int16(binary.BigEndian.Uint16(data[0:2])),
		Vy: int16(binary.BigEndian.Uint16(data[2:4])),
	}, nil
}

// Encode encodes I062/185 to bytes.
func (c *CalculatedVelocityCartesian) Encode() []byte {
	buf := make([]byte, 4)
	binary.BigEndian.PutUint16(buf[0:2], uint16(c.Vx))
	binary.BigEndian.PutUint16(buf[2:4], uint16(c.Vy))
	return buf
}

// Len returns the encoded length.
func (c *CalculatedVelocityCartesian) Len() int {
	return 4
}

// VxMetersPerSecond returns the X velocity in m/s.
func (c *CalculatedVelocityCartesian) VxMetersPerSecond() float64 {
	return float64(c.Vx) * velocityLSB
}

// VyMetersPerSecond returns the Y velocity in m/s.
func (c *CalculatedVelocityCartesian) VyMetersPerSecond() float64 {
	return float64(c.Vy) * velocityLSB
}

// SetFromMetersPerSecond sets the velocity from m/s.
func (c *CalculatedVelocityCartesian) SetFromMetersPerSecond(vx, vy float64) {
	c.Vx = int16(vx / velocityLSB)
	c.Vy = int16(vy / velocityLSB)
}
