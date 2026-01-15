package cat62

import "time"

// TimeOfTrackInformation represents I062/070 - Time Of Track Information.
// Absolute time stamping of the information provided in the track message,
// in the form of elapsed time since last midnight, expressed as UTC.
// Format: 3-octet fixed length
// LSB = 1/128 s
type TimeOfTrackInformation struct {
	Time uint32 // Time in 1/128 second units (only 24 bits used)
}

const timeOfDayLSB = 1.0 / 128.0 // seconds

// DecodeTimeOfTrackInformation decodes I062/070 from bytes.
func DecodeTimeOfTrackInformation(data []byte) (*TimeOfTrackInformation, error) {
	if len(data) < 3 {
		return nil, ErrDataTooShort
	}
	// 24-bit value, big-endian
	val := uint32(data[0])<<16 | uint32(data[1])<<8 | uint32(data[2])
	return &TimeOfTrackInformation{
		Time: val,
	}, nil
}

// Encode encodes I062/070 to bytes.
func (t *TimeOfTrackInformation) Encode() []byte {
	return []byte{
		byte(t.Time >> 16),
		byte(t.Time >> 8),
		byte(t.Time),
	}
}

// Len returns the encoded length.
func (t *TimeOfTrackInformation) Len() int {
	return 3
}

// Seconds returns the time as seconds since midnight.
func (t *TimeOfTrackInformation) Seconds() float64 {
	return float64(t.Time) * timeOfDayLSB
}

// Duration returns the time as a time.Duration since midnight.
func (t *TimeOfTrackInformation) Duration() time.Duration {
	return time.Duration(float64(t.Time)*timeOfDayLSB*1e9) * time.Nanosecond
}

// SetFromSeconds sets the time from seconds since midnight.
func (t *TimeOfTrackInformation) SetFromSeconds(seconds float64) {
	t.Time = uint32(seconds / timeOfDayLSB)
}
