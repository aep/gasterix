package cat62

// SourceOfTargetIdentification indicates the source of target identification.
type SourceOfTargetIdentification uint8

const (
	STICallsignDownlinked     SourceOfTargetIdentification = 0 // Callsign or registration downlinked from target
	STICallsignNotDownlinked  SourceOfTargetIdentification = 1 // Callsign not downlinked from target
	STIRegistrationNotDownlinked SourceOfTargetIdentification = 2 // Registration not downlinked from target
	STIInvalid                SourceOfTargetIdentification = 3 // Invalid
)

// TargetIdentification represents I062/245 - Target Identification.
// Target (aircraft or vehicle) identification in 8 characters.
// Format: 7-octet fixed length
// Characters are encoded using ICAO 6-bit encoding.
type TargetIdentification struct {
	STI        SourceOfTargetIdentification // Source of Target Identification
	Callsign   string                       // 8-character callsign
}

// icao6BitToChar converts an ICAO 6-bit character code to ASCII.
var icao6BitToChar = []byte{
	' ', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
	'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', ' ', ' ', ' ', ' ', ' ',
	' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ',
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ' ', ' ', ' ', ' ', ' ', ' ',
}

// charToIcao6Bit converts an ASCII character to ICAO 6-bit encoding.
func charToIcao6Bit(c byte) byte {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A' + 1
	case c >= '0' && c <= '9':
		return c - '0' + 48
	default:
		return 0 // space
	}
}

// DecodeTargetIdentification decodes I062/245 from bytes.
func DecodeTargetIdentification(data []byte) (*TargetIdentification, error) {
	if len(data) < 7 {
		return nil, ErrDataTooShort
	}

	sti := SourceOfTargetIdentification((data[0] >> 6) & 0x03)

	// Extract 8 characters from 48 bits (6 bits each)
	// Bits 48-1 are in bytes 1-6 (after the STI byte)
	chars := make([]byte, 8)
	chars[0] = icao6BitToChar[(data[1]>>2)&0x3F]
	chars[1] = icao6BitToChar[((data[1]&0x03)<<4)|((data[2]>>4)&0x0F)]
	chars[2] = icao6BitToChar[((data[2]&0x0F)<<2)|((data[3]>>6)&0x03)]
	chars[3] = icao6BitToChar[data[3]&0x3F]
	chars[4] = icao6BitToChar[(data[4]>>2)&0x3F]
	chars[5] = icao6BitToChar[((data[4]&0x03)<<4)|((data[5]>>4)&0x0F)]
	chars[6] = icao6BitToChar[((data[5]&0x0F)<<2)|((data[6]>>6)&0x03)]
	chars[7] = icao6BitToChar[data[6]&0x3F]

	return &TargetIdentification{
		STI:      sti,
		Callsign: string(chars),
	}, nil
}

// Encode encodes I062/245 to bytes.
func (t *TargetIdentification) Encode() []byte {
	buf := make([]byte, 7)

	// STI in bits 56-55 (top 2 bits of byte 0)
	buf[0] = byte(t.STI&0x03) << 6

	// Pad or truncate callsign to 8 characters
	cs := t.Callsign
	for len(cs) < 8 {
		cs += " "
	}

	// Encode 8 characters into 48 bits (6 bits each)
	c := make([]byte, 8)
	for i := 0; i < 8; i++ {
		c[i] = charToIcao6Bit(cs[i])
	}

	buf[1] = (c[0] << 2) | (c[1] >> 4)
	buf[2] = (c[1] << 4) | (c[2] >> 2)
	buf[3] = (c[2] << 6) | c[3]
	buf[4] = (c[4] << 2) | (c[5] >> 4)
	buf[5] = (c[5] << 4) | (c[6] >> 2)
	buf[6] = (c[6] << 6) | c[7]

	return buf
}

// Len returns the encoded length.
func (t *TargetIdentification) Len() int {
	return 7
}
