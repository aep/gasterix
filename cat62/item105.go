package cat62

import "encoding/binary"

// CalculatedPositionWGS84 represents I062/105 - Calculated Position In WGS-84 Co-ordinates.
// Calculated Position in WGS-84 Co-ordinates with a resolution of 180/2^25 degrees.
// Format: 8-octet fixed length
type CalculatedPositionWGS84 struct {
	Latitude  int32 // Latitude in WGS-84, LSB = 180/2^25 degrees
	Longitude int32 // Longitude in WGS-84, LSB = 180/2^25 degrees
}

const wgs84LSB = 180.0 / (1 << 25) // degrees per LSB

// DecodeCalculatedPositionWGS84 decodes I062/105 from bytes.
func DecodeCalculatedPositionWGS84(data []byte) (*CalculatedPositionWGS84, error) {
	if len(data) < 8 {
		return nil, ErrDataTooShort
	}
	return &CalculatedPositionWGS84{
		Latitude:  int32(binary.BigEndian.Uint32(data[0:4])),
		Longitude: int32(binary.BigEndian.Uint32(data[4:8])),
	}, nil
}

// Encode encodes I062/105 to bytes.
func (c *CalculatedPositionWGS84) Encode() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], uint32(c.Latitude))
	binary.BigEndian.PutUint32(buf[4:8], uint32(c.Longitude))
	return buf
}

// Len returns the encoded length.
func (c *CalculatedPositionWGS84) Len() int {
	return 8
}

// LatitudeDegrees returns the latitude in degrees.
func (c *CalculatedPositionWGS84) LatitudeDegrees() float64 {
	return float64(c.Latitude) * wgs84LSB
}

// LongitudeDegrees returns the longitude in degrees.
func (c *CalculatedPositionWGS84) LongitudeDegrees() float64 {
	return float64(c.Longitude) * wgs84LSB
}

// SetFromDegrees sets the position from degrees.
func (c *CalculatedPositionWGS84) SetFromDegrees(lat, lon float64) {
	c.Latitude = int32(lat / wgs84LSB)
	c.Longitude = int32(lon / wgs84LSB)
}
