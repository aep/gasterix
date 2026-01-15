package cat62

import "encoding/binary"

// CalculatedRateOfClimbDescent represents I062/220 - Calculated Rate Of Climb/Descent.
// Calculated rate of Climb/Descent of an aircraft.
// Format: 2-octet fixed length
// LSB = 6.25 feet/minute
// Positive = climb, Negative = descent
type CalculatedRateOfClimbDescent struct {
	Rate int16 // Rate in 6.25 ft/min units
}

const rateOfClimbDescentLSB = 6.25 // feet per minute

// DecodeCalculatedRateOfClimbDescent decodes I062/220 from bytes.
func DecodeCalculatedRateOfClimbDescent(data []byte) (*CalculatedRateOfClimbDescent, error) {
	if len(data) < 2 {
		return nil, ErrDataTooShort
	}
	return &CalculatedRateOfClimbDescent{
		Rate: int16(binary.BigEndian.Uint16(data[:2])),
	}, nil
}

// Encode encodes I062/220 to bytes.
func (c *CalculatedRateOfClimbDescent) Encode() []byte {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, uint16(c.Rate))
	return buf
}

// Len returns the encoded length.
func (c *CalculatedRateOfClimbDescent) Len() int {
	return 2
}

// FeetPerMinute returns the rate in feet per minute.
func (c *CalculatedRateOfClimbDescent) FeetPerMinute() float64 {
	return float64(c.Rate) * rateOfClimbDescentLSB
}

// SetFromFeetPerMinute sets the rate from feet per minute.
func (c *CalculatedRateOfClimbDescent) SetFromFeetPerMinute(fpm float64) {
	c.Rate = int16(fpm / rateOfClimbDescentLSB)
}
