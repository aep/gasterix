package cat62

// TransversalAcceleration indicates the transversal acceleration state.
type TransversalAcceleration uint8

const (
	TransConstantCourse TransversalAcceleration = 0 // Constant Course
	TransRightTurn      TransversalAcceleration = 1 // Right Turn
	TransLeftTurn       TransversalAcceleration = 2 // Left Turn
	TransUndetermined   TransversalAcceleration = 3 // Undetermined
)

// LongitudinalAcceleration indicates the longitudinal acceleration state.
type LongitudinalAcceleration uint8

const (
	LongConstantSpeed    LongitudinalAcceleration = 0 // Constant Groundspeed
	LongIncreasingSpeed  LongitudinalAcceleration = 1 // Increasing Groundspeed
	LongDecreasingSpeed  LongitudinalAcceleration = 2 // Decreasing Groundspeed
	LongUndetermined     LongitudinalAcceleration = 3 // Undetermined
)

// VerticalRate indicates the vertical rate state.
type VerticalRate uint8

const (
	VertLevel        VerticalRate = 0 // Level
	VertClimb        VerticalRate = 1 // Climb
	VertDescent      VerticalRate = 2 // Descent
	VertUndetermined VerticalRate = 3 // Undetermined
)

// ModeOfMovement represents I062/200 - Mode of Movement.
// Calculated Mode of Movement of a target.
// Format: 1-octet fixed length
type ModeOfMovement struct {
	Transversal  TransversalAcceleration  // Transversal Acceleration (bits 8-7)
	Longitudinal LongitudinalAcceleration // Longitudinal Acceleration (bits 6-5)
	Vertical     VerticalRate             // Vertical Rate (bits 4-3)
	ADF          bool                     // Altitude Discrepancy Flag (bit 2)
}

// DecodeModeOfMovement decodes I062/200 from bytes.
func DecodeModeOfMovement(data []byte) (*ModeOfMovement, error) {
	if len(data) < 1 {
		return nil, ErrDataTooShort
	}
	return &ModeOfMovement{
		Transversal:  TransversalAcceleration((data[0] >> 6) & 0x03),
		Longitudinal: LongitudinalAcceleration((data[0] >> 4) & 0x03),
		Vertical:     VerticalRate((data[0] >> 2) & 0x03),
		ADF:          data[0]&0x02 != 0,
	}, nil
}

// Encode encodes I062/200 to bytes.
func (m *ModeOfMovement) Encode() []byte {
	var val uint8
	val |= uint8(m.Transversal&0x03) << 6
	val |= uint8(m.Longitudinal&0x03) << 4
	val |= uint8(m.Vertical&0x03) << 2
	if m.ADF {
		val |= 0x02
	}
	return []byte{val}
}

// Len returns the encoded length.
func (m *ModeOfMovement) Len() int {
	return 1
}
