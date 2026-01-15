package cat62

import (
	"fmt"

	"github.com/aep/gasterix/block"
)

// ItemSizes defines the size of each fixed-length data item.
// Variable-length items are handled specially in the decoder.
var ItemSizes = map[int]int{
	10:  2, // Data Source Identifier
	15:  1, // Service Identification
	40:  2, // Track Number
	60:  2, // Track Mode 3/A Code
	70:  3, // Time Of Track Information
	100: 6, // Calculated Track Position (Cartesian)
	105: 8, // Calculated Track Position (WGS-84)
	120: 2, // Track Mode 2 Code
	130: 2, // Calculated Track Geometric Altitude
	135: 2, // Calculated Track Barometric Altitude
	136: 2, // Measured Flight Level
	185: 4, // Calculated Track Velocity (Cartesian)
	200: 1, // Mode of Movement
	210: 2, // Calculated Acceleration (Cartesian)
	220: 2, // Calculated Rate Of Climb/Descent
	245: 7, // Target Identification
	300: 1, // Vehicle Fleet Identification
	// Variable length items: 80, 270, 290, 500, 510
}

// DecodeRecords decodes all CAT 062 records from raw bytes.
// This is the main entry point for parsing CAT 062 data from a block.
func DecodeRecords(data []byte) ([]*Track, error) {
	var tracks []*Track
	offset := 0

	for offset < len(data) {
		track, consumed, err := decodeRecord(data[offset:])
		if err != nil {
			return nil, fmt.Errorf("record %d at offset %d: %w", len(tracks), offset, err)
		}
		if consumed == 0 {
			return nil, fmt.Errorf("record %d at offset %d: no progress made", len(tracks), offset)
		}
		tracks = append(tracks, track)
		offset += consumed
	}

	return tracks, nil
}

// decodeRecord decodes a single CAT 062 record from raw bytes.
// Returns the decoded Track and the number of bytes consumed.
func decodeRecord(data []byte) (*Track, int, error) {
	if len(data) == 0 {
		return nil, 0, ErrDataTooShort
	}

	// Parse FSPEC
	fspec, fspecLen, err := parseFSPEC(data)
	if err != nil {
		return nil, 0, err
	}

	// Get list of FRNs present
	frns := fspecToFRNs(fspec)

	// Calculate total data size for this record
	dataSize, err := calculateDataSize(frns, data[fspecLen:])
	if err != nil {
		return nil, 0, err
	}

	totalSize := fspecLen + dataSize
	if totalSize > len(data) {
		return nil, 0, fmt.Errorf("%w: need %d bytes, have %d", ErrDataTooShort, totalSize, len(data))
	}

	// Now decode the track using existing Decode function
	rec := &block.Record{
		FSPEC: fspec,
		Data:  data[fspecLen : fspecLen+dataSize],
	}

	track, err := Decode(rec)
	if err != nil {
		return nil, 0, err
	}

	return track, totalSize, nil
}

// parseFSPEC parses the FSPEC from raw bytes.
// Returns the FSPEC bytes and the number of bytes consumed.
func parseFSPEC(data []byte) ([]byte, int, error) {
	if len(data) == 0 {
		return nil, 0, ErrDataTooShort
	}

	var fspec []byte
	for i := 0; i < len(data); i++ {
		fspec = append(fspec, data[i])
		// Check FX bit (bit 0) - if 0, this is the last FSPEC byte
		if data[i]&0x01 == 0 {
			return fspec, len(fspec), nil
		}
	}

	return nil, 0, fmt.Errorf("%w: FSPEC extends beyond data", ErrInvalidData)
}

// fspecToFRNs converts FSPEC bytes to a list of FRN numbers.
func fspecToFRNs(fspec []byte) []int {
	var frns []int
	for byteIdx, fspecByte := range fspec {
		// Check bits 7-1 (FRN bits, not FX bit)
		for bit := 7; bit >= 1; bit-- {
			if fspecByte&(1<<bit) != 0 {
				// FRN = (byte index * 7) + (8 - bit)
				frn := (byteIdx * 7) + (8 - bit)
				frns = append(frns, frn)
			}
		}
	}
	return frns
}

// calculateDataSize calculates the total size of data items for the given FRNs.
// For variable-length items, it inspects the data to determine the size.
func calculateDataSize(frns []int, data []byte) (int, error) {
	offset := 0

	for _, frn := range frns {
		itemNum, ok := UAP[frn]
		if !ok || itemNum == 0 {
			// Skip spare FRNs or unsupported items
			continue
		}

		// Check for fixed-size item
		if size, ok := ItemSizes[itemNum]; ok {
			offset += size
			continue
		}

		// Handle variable-length items
		var size int
		var err error

		switch itemNum {
		case 80: // Track Status (FX-extended)
			size, err = calculateFXSize(data[offset:])
		case 270: // Target Size & Orientation (FX-extended)
			size, err = calculateFXSize(data[offset:])
		case 290: // System Track Update Ages (compound with varying sub-item sizes)
			size, err = calculateItem290Size(data[offset:])
		case 500: // Estimated Accuracies (compound with varying sub-item sizes)
			size, err = calculateItem500Size(data[offset:])
		case 510: // Composed Track Number (repetitive FX)
			size, err = calculateItem510Size(data[offset:])
		default:
			return 0, fmt.Errorf("unknown variable-length item %d at FRN %d", itemNum, frn)
		}

		if err != nil {
			return 0, fmt.Errorf("calculating size for item %d: %w", itemNum, err)
		}
		offset += size
	}

	return offset, nil
}

// calculateFXSize calculates the size of an FX-extended item.
func calculateFXSize(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, ErrDataTooShort
	}

	size := 0
	for i := 0; i < len(data); i++ {
		size++
		if data[i]&0x01 == 0 {
			return size, nil
		}
	}

	return 0, fmt.Errorf("%w: FX-extended item extends beyond data", ErrInvalidData)
}

// calculateItem290Size calculates the size of I062/290 System Track Update Ages.
// This is a compound item with varying sub-item sizes.
func calculateItem290Size(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, ErrDataTooShort
	}

	// Parse sub-FSPEC (FX-extended)
	subFspec, subFspecLen, err := parseFSPEC(data)
	if err != nil {
		return 0, err
	}

	// Build a 16-bit primary subfield from the FX-extended FSPEC
	var primary uint16
	if len(subFspec) > 0 {
		primary = uint16(subFspec[0]) << 8
	}
	if len(subFspec) > 1 {
		primary |= uint16(subFspec[1])
	}

	// Sub-item sizes for I062/290:
	// SF1-4: 1 byte each (bits 15-12)
	// SF5: 2 bytes (ADS-C age, bit 11)
	// SF6-7: 1 byte each (bits 10-9)
	// SF8-10: 1 byte each (bits 7-5) - note FX bit at position 8
	dataSize := 0

	if primary&0x8000 != 0 {
		dataSize += 1 // SF1: Track age
	}
	if primary&0x4000 != 0 {
		dataSize += 1 // SF2: PSR age
	}
	if primary&0x2000 != 0 {
		dataSize += 1 // SF3: SSR age
	}
	if primary&0x1000 != 0 {
		dataSize += 1 // SF4: Mode S age
	}
	if primary&0x0800 != 0 {
		dataSize += 2 // SF5: ADS-C age (2 bytes!)
	}
	if primary&0x0400 != 0 {
		dataSize += 1 // SF6: ES age
	}
	if primary&0x0200 != 0 {
		dataSize += 1 // SF7: VDL age
	}
	// Note: bit 0x0100 is FX bit
	if primary&0x0080 != 0 {
		dataSize += 1 // SF8: UAT age
	}
	if primary&0x0040 != 0 {
		dataSize += 1 // SF9: Loop age
	}
	if primary&0x0020 != 0 {
		dataSize += 1 // SF10: MLT age
	}

	return subFspecLen + dataSize, nil
}

// calculateItem500Size calculates the size of I062/500 Estimated Accuracies.
// This is a compound item with varying sub-item sizes.
func calculateItem500Size(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, ErrDataTooShort
	}

	// Parse sub-FSPEC (FX-extended)
	subFspec, subFspecLen, err := parseFSPEC(data)
	if err != nil {
		return 0, err
	}

	// Build a 16-bit primary subfield from the FX-extended FSPEC
	var primary uint16
	if len(subFspec) > 0 {
		primary = uint16(subFspec[0]) << 8
	}
	if len(subFspec) > 1 {
		primary |= uint16(subFspec[1])
	}

	// Sub-item sizes for I062/500:
	// SF1 (APC): 4 bytes (X,Y position accuracy)
	// SF2 (COV): 2 bytes (covariance)
	// SF3 (APW): 4 bytes (Lat,Lon accuracy)
	// SF4 (AGA): 1 byte (geometric alt accuracy)
	// SF5 (ABA): 1 byte (barometric alt accuracy)
	// SF6 (ATV): 2 bytes (velocity accuracy)
	// SF7 (AA): 2 bytes (acceleration accuracy)
	// Note: bit 0x0100 is FX bit
	// SF8 (ARC): 1 byte (rate of climb accuracy)
	dataSize := 0

	if primary&0x8000 != 0 {
		dataSize += 4 // SF1: APC
	}
	if primary&0x4000 != 0 {
		dataSize += 2 // SF2: COV
	}
	if primary&0x2000 != 0 {
		dataSize += 4 // SF3: APW
	}
	if primary&0x1000 != 0 {
		dataSize += 1 // SF4: AGA
	}
	if primary&0x0800 != 0 {
		dataSize += 1 // SF5: ABA
	}
	if primary&0x0400 != 0 {
		dataSize += 2 // SF6: ATV
	}
	if primary&0x0200 != 0 {
		dataSize += 2 // SF7: AA
	}
	// Note: bit 0x0100 is FX bit
	if primary&0x0080 != 0 {
		dataSize += 1 // SF8: ARC
	}

	return subFspecLen + dataSize, nil
}

// calculateItem510Size calculates the size of I062/510 Composed Track Number.
// This is a repetitive item with FX extension for each component.
func calculateItem510Size(data []byte) (int, error) {
	if len(data) < 3 {
		return 0, ErrDataTooShort
	}

	// Each component is 3 bytes with FX bit in the last byte
	size := 0
	for {
		if size+3 > len(data) {
			return 0, ErrDataTooShort
		}
		size += 3
		// Check FX bit in byte 3 of each component
		if data[size-1]&0x01 == 0 {
			break
		}
	}

	return size, nil
}

// Decode decodes an ASTERIX CAT 062 record into a Track struct.
// The record must have FSPEC and Data already parsed.
func Decode(rec *block.Record) (*Track, error) {
	track := &Track{}
	data := rec.Data
	offset := 0

	// Get list of FRNs present
	frns := rec.FRNs()

	for _, frn := range frns {
		itemNum, ok := UAP[frn]
		if !ok || itemNum == 0 {
			// Skip spare FRNs or unsupported items
			continue
		}

		// Check if we have enough data
		if offset >= len(data) {
			return nil, fmt.Errorf("unexpected end of data at FRN %d", frn)
		}

		var err error
		var consumed int

		switch itemNum {
		case 10: // Data Source Identifier
			if offset+2 > len(data) {
				return nil, ErrDataTooShort
			}
			track.DataSourceIdentifier, err = DecodeDataSourceIdentifier(data[offset:])
			consumed = 2

		case 15: // Service Identification
			if offset+1 > len(data) {
				return nil, ErrDataTooShort
			}
			track.ServiceIdentification, err = DecodeServiceIdentification(data[offset:])
			consumed = 1

		case 40: // Track Number
			if offset+2 > len(data) {
				return nil, ErrDataTooShort
			}
			track.TrackNumber, err = DecodeTrackNumber(data[offset:])
			consumed = 2

		case 60: // Track Mode 3/A Code
			if offset+2 > len(data) {
				return nil, ErrDataTooShort
			}
			track.TrackMode3ACode, err = DecodeTrackMode3ACode(data[offset:])
			consumed = 2

		case 70: // Time Of Track Information
			if offset+3 > len(data) {
				return nil, ErrDataTooShort
			}
			track.TimeOfTrackInformation, err = DecodeTimeOfTrackInformation(data[offset:])
			consumed = 3

		case 80: // Track Status (variable)
			track.TrackStatus, consumed, err = DecodeTrackStatus(data[offset:])

		case 100: // Calculated Track Position (Cartesian)
			if offset+6 > len(data) {
				return nil, ErrDataTooShort
			}
			track.CalculatedPositionCartesian, err = DecodeCalculatedPositionCartesian(data[offset:])
			consumed = 6

		case 105: // Calculated Track Position (WGS-84)
			if offset+8 > len(data) {
				return nil, ErrDataTooShort
			}
			track.CalculatedPositionWGS84, err = DecodeCalculatedPositionWGS84(data[offset:])
			consumed = 8

		case 120: // Track Mode 2 Code
			if offset+2 > len(data) {
				return nil, ErrDataTooShort
			}
			track.TrackMode2Code, err = DecodeTrackMode2Code(data[offset:])
			consumed = 2

		case 130: // Calculated Track Geometric Altitude
			if offset+2 > len(data) {
				return nil, ErrDataTooShort
			}
			track.CalculatedTrackGeometricAltitude, err = DecodeCalculatedTrackGeometricAltitude(data[offset:])
			consumed = 2

		case 135: // Calculated Track Barometric Altitude
			if offset+2 > len(data) {
				return nil, ErrDataTooShort
			}
			track.CalculatedTrackBarometricAltitude, err = DecodeCalculatedTrackBarometricAltitude(data[offset:])
			consumed = 2

		case 136: // Measured Flight Level
			if offset+2 > len(data) {
				return nil, ErrDataTooShort
			}
			track.MeasuredFlightLevel, err = DecodeMeasuredFlightLevel(data[offset:])
			consumed = 2

		case 185: // Calculated Track Velocity (Cartesian)
			if offset+4 > len(data) {
				return nil, ErrDataTooShort
			}
			track.CalculatedVelocityCartesian, err = DecodeCalculatedVelocityCartesian(data[offset:])
			consumed = 4

		case 200: // Mode of Movement
			if offset+1 > len(data) {
				return nil, ErrDataTooShort
			}
			track.ModeOfMovement, err = DecodeModeOfMovement(data[offset:])
			consumed = 1

		case 210: // Calculated Acceleration (Cartesian)
			if offset+2 > len(data) {
				return nil, ErrDataTooShort
			}
			track.CalculatedAccelerationCartesian, err = DecodeCalculatedAccelerationCartesian(data[offset:])
			consumed = 2

		case 220: // Calculated Rate Of Climb/Descent
			if offset+2 > len(data) {
				return nil, ErrDataTooShort
			}
			track.CalculatedRateOfClimbDescent, err = DecodeCalculatedRateOfClimbDescent(data[offset:])
			consumed = 2

		case 245: // Target Identification
			if offset+7 > len(data) {
				return nil, ErrDataTooShort
			}
			track.TargetIdentification, err = DecodeTargetIdentification(data[offset:])
			consumed = 7

		case 270: // Target Size & Orientation (variable)
			track.TargetSizeOrientation, consumed, err = DecodeTargetSizeOrientation(data[offset:])

		case 290: // System Track Update Ages (variable)
			track.SystemTrackUpdateAges, consumed, err = DecodeSystemTrackUpdateAges(data[offset:])

		case 300: // Vehicle Fleet Identification
			if offset+1 > len(data) {
				return nil, ErrDataTooShort
			}
			track.VehicleFleetIdentification, err = DecodeVehicleFleetIdentification(data[offset:])
			consumed = 1

		case 500: // Estimated Accuracies (variable)
			track.EstimatedAccuracies, consumed, err = DecodeEstimatedAccuracies(data[offset:])

		case 510: // Composed Track Number (variable)
			track.ComposedTrackNumber, consumed, err = DecodeComposedTrackNumber(data[offset:])

		default:
			// Unsupported item - we can't skip it without knowing its size
			return nil, fmt.Errorf("unsupported data item %d at FRN %d", itemNum, frn)
		}

		if err != nil {
			return nil, fmt.Errorf("error decoding item %d: %w", itemNum, err)
		}

		offset += consumed
	}

	return track, nil
}

// DecodeBlock decodes all CAT 062 records from a RawBlock.
func DecodeBlock(blk *block.RawBlock) ([]*Track, error) {
	if blk.Category != Category {
		return nil, fmt.Errorf("expected category %d, got %d", Category, blk.Category)
	}

	return DecodeRecords(blk.Data)
}
