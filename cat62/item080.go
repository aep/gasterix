package cat62

// AltitudeSource indicates the source of calculated track altitude.
type AltitudeSource uint8

const (
	SRCNoSource       AltitudeSource = 0 // No source
	SRCGNSS           AltitudeSource = 1 // GNSS
	SRC3DRadar        AltitudeSource = 2 // 3D radar
	SRCTriangulation  AltitudeSource = 3 // Triangulation
	SRCHeightCoverage AltitudeSource = 4 // Height from coverage
	SRCSpeedLookup    AltitudeSource = 5 // Speed look-up table
	SRCDefaultHeight  AltitudeSource = 6 // Default height
	SRCMultilateration AltitudeSource = 7 // Multilateration
)

// Mode4Status indicates the Mode 4 interrogation status.
type Mode4Status uint8

const (
	MD4NoInterrogation Mode4Status = 0 // No Mode 4 interrogation
	MD4Friendly        Mode4Status = 1 // Friendly target
	MD4Unknown         Mode4Status = 2 // Unknown target
	MD4NoReply         Mode4Status = 3 // No reply
)

// Mode5Status indicates the Mode 5 interrogation status.
type Mode5Status uint8

const (
	MD5NoInterrogation Mode5Status = 0 // No Mode 5 interrogation
	MD5Friendly        Mode5Status = 1 // Friendly target
	MD5Unknown         Mode5Status = 2 // Unknown target
	MD5NoReply         Mode5Status = 3 // No reply
)

// TrackStatus represents I062/080 - Track Status.
// Status of a track.
// Format: Variable length data item with FX extensions (1-7 octets)
type TrackStatus struct {
	// Octet 1 (mandatory)
	MON bool           // Monosensor track (false=multisensor)
	SPI bool           // SPI present
	MRH bool           // Most Reliable Height: true=geometric, false=barometric
	SRC AltitudeSource // Source of calculated track altitude
	CNF bool           // Confirmed track (false=confirmed, true=tentative)

	// First Extension
	SIM bool // Simulated track
	TSE bool // Last message transmitted to user for the track
	TSB bool // First message transmitted to user for the track
	FPC bool // Flight plan correlated
	AFF bool // ADS-B data inconsistent with other surveillance
	STP bool // Slave Track Promotion
	KOS bool // Background service used (false=complementary)

	// Second Extension
	AMA bool        // Track resulting from amalgamation
	MD4 Mode4Status // Mode 4 interrogation status
	ME  bool        // Military Emergency present
	MI  bool        // Military Identification present
	MD5 Mode5Status // Mode 5 interrogation status

	// Third Extension
	CST bool // Coasting (age of last update > threshold)
	PSR bool // Age of last PSR update > threshold
	SSR bool // Age of last SSR update > threshold
	MDS bool // Age of last Mode S update > threshold
	ADS bool // Age of last ADS-B update > threshold
	SUC bool // Special Used Code
	AAC bool // Assigned Mode A Code Conflict

	// Fourth Extension
	SDS  uint8 // Surveillance Data Status (2 bits)
	EMS  uint8 // Emergency Status (3 bits)
	PFT  bool  // Potential False Track
	FPLT bool  // Flight plan track

	// Fifth Extension
	DUPT bool // Duplicate Mode 3/A Code
	DUPF bool // Duplicate Flight Plan
	DUPM bool // Duplicate Flight Plan due to manual correlation
	SFC  bool // Surface target
	IDD  bool // Duplicate Flight-ID
	IEC  bool // Inconsistent Emergency Code
	MLAT bool // Age of last MLAT update > threshold

	// Sixth Extension
	M5I bool // Age of last Mode 5 interrogation update > threshold

	// Track which extensions are present
	hasExt1 bool
	hasExt2 bool
	hasExt3 bool
	hasExt4 bool
	hasExt5 bool
	hasExt6 bool
}

// DecodeTrackStatus decodes I062/080 from bytes.
// Returns the TrackStatus and the number of bytes consumed.
func DecodeTrackStatus(data []byte) (*TrackStatus, int, error) {
	if len(data) < 1 {
		return nil, 0, ErrDataTooShort
	}

	t := &TrackStatus{}
	offset := 0

	// Octet 1
	b := data[offset]
	t.MON = b&0x80 != 0
	t.SPI = b&0x40 != 0
	t.MRH = b&0x20 != 0
	t.SRC = AltitudeSource((b >> 2) & 0x07)
	t.CNF = b&0x02 != 0
	offset++

	if b&0x01 == 0 {
		return t, offset, nil
	}

	// First Extension
	if len(data) <= offset {
		return nil, 0, ErrDataTooShort
	}
	b = data[offset]
	t.hasExt1 = true
	t.SIM = b&0x80 != 0
	t.TSE = b&0x40 != 0
	t.TSB = b&0x20 != 0
	t.FPC = b&0x10 != 0
	t.AFF = b&0x08 != 0
	t.STP = b&0x04 != 0
	t.KOS = b&0x02 != 0
	offset++

	if b&0x01 == 0 {
		return t, offset, nil
	}

	// Second Extension
	if len(data) <= offset {
		return nil, 0, ErrDataTooShort
	}
	b = data[offset]
	t.hasExt2 = true
	t.AMA = b&0x80 != 0
	t.MD4 = Mode4Status((b >> 5) & 0x03)
	t.ME = b&0x10 != 0
	t.MI = b&0x08 != 0
	t.MD5 = Mode5Status((b >> 1) & 0x03)
	offset++

	if b&0x01 == 0 {
		return t, offset, nil
	}

	// Third Extension
	if len(data) <= offset {
		return nil, 0, ErrDataTooShort
	}
	b = data[offset]
	t.hasExt3 = true
	t.CST = b&0x80 != 0
	t.PSR = b&0x40 != 0
	t.SSR = b&0x20 != 0
	t.MDS = b&0x10 != 0
	t.ADS = b&0x08 != 0
	t.SUC = b&0x04 != 0
	t.AAC = b&0x02 != 0
	offset++

	if b&0x01 == 0 {
		return t, offset, nil
	}

	// Fourth Extension
	if len(data) <= offset {
		return nil, 0, ErrDataTooShort
	}
	b = data[offset]
	t.hasExt4 = true
	t.SDS = (b >> 6) & 0x03
	t.EMS = (b >> 3) & 0x07
	t.PFT = b&0x04 != 0
	t.FPLT = b&0x02 != 0
	offset++

	if b&0x01 == 0 {
		return t, offset, nil
	}

	// Fifth Extension
	if len(data) <= offset {
		return nil, 0, ErrDataTooShort
	}
	b = data[offset]
	t.hasExt5 = true
	t.DUPT = b&0x80 != 0
	t.DUPF = b&0x40 != 0
	t.DUPM = b&0x20 != 0
	t.SFC = b&0x10 != 0
	t.IDD = b&0x08 != 0
	t.IEC = b&0x04 != 0
	t.MLAT = b&0x02 != 0
	offset++

	if b&0x01 == 0 {
		return t, offset, nil
	}

	// Sixth Extension
	if len(data) <= offset {
		return nil, 0, ErrDataTooShort
	}
	b = data[offset]
	t.hasExt6 = true
	t.M5I = b&0x80 != 0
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

// Encode encodes I062/080 to bytes.
func (t *TrackStatus) Encode() []byte {
	var buf []byte

	// Determine how many extensions we need
	needExt6 := t.M5I
	needExt5 := needExt6 || t.DUPT || t.DUPF || t.DUPM || t.SFC || t.IDD || t.IEC || t.MLAT
	needExt4 := needExt5 || t.SDS != 0 || t.EMS != 0 || t.PFT || t.FPLT
	needExt3 := needExt4 || t.CST || t.PSR || t.SSR || t.MDS || t.ADS || t.SUC || t.AAC
	needExt2 := needExt3 || t.AMA || t.MD4 != 0 || t.ME || t.MI || t.MD5 != 0
	needExt1 := needExt2 || t.SIM || t.TSE || t.TSB || t.FPC || t.AFF || t.STP || t.KOS

	// Octet 1
	var b byte
	if t.MON {
		b |= 0x80
	}
	if t.SPI {
		b |= 0x40
	}
	if t.MRH {
		b |= 0x20
	}
	b |= byte(t.SRC&0x07) << 2
	if t.CNF {
		b |= 0x02
	}
	if needExt1 {
		b |= 0x01
	}
	buf = append(buf, b)

	if !needExt1 {
		return buf
	}

	// First Extension
	b = 0
	if t.SIM {
		b |= 0x80
	}
	if t.TSE {
		b |= 0x40
	}
	if t.TSB {
		b |= 0x20
	}
	if t.FPC {
		b |= 0x10
	}
	if t.AFF {
		b |= 0x08
	}
	if t.STP {
		b |= 0x04
	}
	if t.KOS {
		b |= 0x02
	}
	if needExt2 {
		b |= 0x01
	}
	buf = append(buf, b)

	if !needExt2 {
		return buf
	}

	// Second Extension
	b = 0
	if t.AMA {
		b |= 0x80
	}
	b |= byte(t.MD4&0x03) << 5
	if t.ME {
		b |= 0x10
	}
	if t.MI {
		b |= 0x08
	}
	b |= byte(t.MD5&0x03) << 1
	if needExt3 {
		b |= 0x01
	}
	buf = append(buf, b)

	if !needExt3 {
		return buf
	}

	// Third Extension
	b = 0
	if t.CST {
		b |= 0x80
	}
	if t.PSR {
		b |= 0x40
	}
	if t.SSR {
		b |= 0x20
	}
	if t.MDS {
		b |= 0x10
	}
	if t.ADS {
		b |= 0x08
	}
	if t.SUC {
		b |= 0x04
	}
	if t.AAC {
		b |= 0x02
	}
	if needExt4 {
		b |= 0x01
	}
	buf = append(buf, b)

	if !needExt4 {
		return buf
	}

	// Fourth Extension
	b = 0
	b |= (t.SDS & 0x03) << 6
	b |= (t.EMS & 0x07) << 3
	if t.PFT {
		b |= 0x04
	}
	if t.FPLT {
		b |= 0x02
	}
	if needExt5 {
		b |= 0x01
	}
	buf = append(buf, b)

	if !needExt5 {
		return buf
	}

	// Fifth Extension
	b = 0
	if t.DUPT {
		b |= 0x80
	}
	if t.DUPF {
		b |= 0x40
	}
	if t.DUPM {
		b |= 0x20
	}
	if t.SFC {
		b |= 0x10
	}
	if t.IDD {
		b |= 0x08
	}
	if t.IEC {
		b |= 0x04
	}
	if t.MLAT {
		b |= 0x02
	}
	if needExt6 {
		b |= 0x01
	}
	buf = append(buf, b)

	if !needExt6 {
		return buf
	}

	// Sixth Extension
	b = 0
	if t.M5I {
		b |= 0x80
	}
	buf = append(buf, b)

	return buf
}

// Len returns the encoded length.
func (t *TrackStatus) Len() int {
	return len(t.Encode())
}
