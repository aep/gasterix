package cat62

// CalculatedAccelerationCartesian represents I062/210 - Calculated Acceleration (Cartesian).
// Calculated Acceleration of the target expressed in Cartesian co-ordinates.
// Format: 2-octet fixed length
// LSB = 0.25 m/s²
type CalculatedAccelerationCartesian struct {
	Ax int8 // X component of acceleration in 0.25 m/s² units
	Ay int8 // Y component of acceleration in 0.25 m/s² units
}

const accelerationLSB = 0.25 // m/s²

// DecodeCalculatedAccelerationCartesian decodes I062/210 from bytes.
func DecodeCalculatedAccelerationCartesian(data []byte) (*CalculatedAccelerationCartesian, error) {
	if len(data) < 2 {
		return nil, ErrDataTooShort
	}
	return &CalculatedAccelerationCartesian{
		Ax: int8(data[0]),
		Ay: int8(data[1]),
	}, nil
}

// Encode encodes I062/210 to bytes.
func (c *CalculatedAccelerationCartesian) Encode() []byte {
	return []byte{byte(c.Ax), byte(c.Ay)}
}

// Len returns the encoded length.
func (c *CalculatedAccelerationCartesian) Len() int {
	return 2
}

// AxMetersPerSecondSquared returns the X acceleration in m/s².
func (c *CalculatedAccelerationCartesian) AxMetersPerSecondSquared() float64 {
	return float64(c.Ax) * accelerationLSB
}

// AyMetersPerSecondSquared returns the Y acceleration in m/s².
func (c *CalculatedAccelerationCartesian) AyMetersPerSecondSquared() float64 {
	return float64(c.Ay) * accelerationLSB
}

// SetFromMetersPerSecondSquared sets the acceleration from m/s².
func (c *CalculatedAccelerationCartesian) SetFromMetersPerSecondSquared(ax, ay float64) {
	c.Ax = int8(ax / accelerationLSB)
	c.Ay = int8(ay / accelerationLSB)
}
