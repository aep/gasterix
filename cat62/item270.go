package cat62

// TargetSizeOrientation represents I062/270 - Target Size & Orientation.
// Target size defined as length and width of the detected target, and orientation.
// Format: Variable length Data Item with FX extensions (1-3 octets)
type TargetSizeOrientation struct {
	Length      *uint8   // Target length in meters (7 bits, optional)
	Orientation *uint8   // Orientation in 360/128 degree units (7 bits, optional)
	Width       *uint8   // Target width in meters (7 bits, optional)
}

const orientationLSB = 360.0 / 128.0 // degrees per LSB (~2.81°)

// DecodeTargetSizeOrientation decodes I062/270 from bytes.
// Returns the TargetSizeOrientation and the number of bytes consumed.
func DecodeTargetSizeOrientation(data []byte) (*TargetSizeOrientation, int, error) {
	if len(data) < 1 {
		return nil, 0, ErrDataTooShort
	}

	t := &TargetSizeOrientation{}
	offset := 0

	// First octet: Length
	b := data[offset]
	length := (b >> 1) & 0x7F
	t.Length = &length
	offset++

	if b&0x01 == 0 {
		return t, offset, nil
	}

	// Second octet: Orientation
	if len(data) <= offset {
		return nil, 0, ErrDataTooShort
	}
	b = data[offset]
	orientation := (b >> 1) & 0x7F
	t.Orientation = &orientation
	offset++

	if b&0x01 == 0 {
		return t, offset, nil
	}

	// Third octet: Width
	if len(data) <= offset {
		return nil, 0, ErrDataTooShort
	}
	b = data[offset]
	width := (b >> 1) & 0x7F
	t.Width = &width
	offset++

	// Skip any future extensions we don't know about
	for b&0x01 != 0 {
		if len(data) <= offset {
			return nil, 0, ErrDataTooShort
		}
		b = data[offset]
		offset++
	}

	return t, offset, nil
}

// Encode encodes I062/270 to bytes.
func (t *TargetSizeOrientation) Encode() []byte {
	var buf []byte

	needWidth := t.Width != nil
	needOrientation := needWidth || t.Orientation != nil

	// Length (required)
	var b byte
	if t.Length != nil {
		b = (*t.Length & 0x7F) << 1
	}
	if needOrientation {
		b |= 0x01
	}
	buf = append(buf, b)

	if !needOrientation {
		return buf
	}

	// Orientation
	b = 0
	if t.Orientation != nil {
		b = (*t.Orientation & 0x7F) << 1
	}
	if needWidth {
		b |= 0x01
	}
	buf = append(buf, b)

	if !needWidth {
		return buf
	}

	// Width
	b = 0
	if t.Width != nil {
		b = (*t.Width & 0x7F) << 1
	}
	buf = append(buf, b)

	return buf
}

// Len returns the encoded length.
func (t *TargetSizeOrientation) Len() int {
	return len(t.Encode())
}

// LengthMeters returns the length in meters.
func (t *TargetSizeOrientation) LengthMeters() *float64 {
	if t.Length == nil {
		return nil
	}
	v := float64(*t.Length)
	return &v
}

// OrientationDegrees returns the orientation in degrees.
func (t *TargetSizeOrientation) OrientationDegrees() *float64 {
	if t.Orientation == nil {
		return nil
	}
	v := float64(*t.Orientation) * orientationLSB
	return &v
}

// WidthMeters returns the width in meters.
func (t *TargetSizeOrientation) WidthMeters() *float64 {
	if t.Width == nil {
		return nil
	}
	v := float64(*t.Width)
	return &v
}
