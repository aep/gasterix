package cat62

import "github.com/aep/gasterix/block"

// Encode encodes a Track into an ASTERIX record (FSPEC + Data).
func (t *Track) Encode() *block.Record {
	rec := &block.Record{}

	// Build data and FSPEC based on which fields are present
	var data []byte

	// FRN 1: I062/010 - Data Source Identifier
	if t.DataSourceIdentifier != nil {
		rec.SetFRN(1, true)
		data = append(data, t.DataSourceIdentifier.Encode()...)
	}

	// FRN 3: I062/015 - Service Identification
	if t.ServiceIdentification != nil {
		rec.SetFRN(3, true)
		data = append(data, t.ServiceIdentification.Encode()...)
	}

	// FRN 4: I062/070 - Time Of Track Information
	if t.TimeOfTrackInformation != nil {
		rec.SetFRN(4, true)
		data = append(data, t.TimeOfTrackInformation.Encode()...)
	}

	// FRN 5: I062/105 - Calculated Track Position (WGS-84)
	if t.CalculatedPositionWGS84 != nil {
		rec.SetFRN(5, true)
		data = append(data, t.CalculatedPositionWGS84.Encode()...)
	}

	// FRN 6: I062/100 - Calculated Track Position (Cartesian)
	if t.CalculatedPositionCartesian != nil {
		rec.SetFRN(6, true)
		data = append(data, t.CalculatedPositionCartesian.Encode()...)
	}

	// FRN 7: I062/185 - Calculated Track Velocity (Cartesian)
	if t.CalculatedVelocityCartesian != nil {
		rec.SetFRN(7, true)
		data = append(data, t.CalculatedVelocityCartesian.Encode()...)
	}

	// FRN 8: I062/210 - Calculated Acceleration (Cartesian)
	if t.CalculatedAccelerationCartesian != nil {
		rec.SetFRN(8, true)
		data = append(data, t.CalculatedAccelerationCartesian.Encode()...)
	}

	// FRN 9: I062/060 - Track Mode 3/A Code
	if t.TrackMode3ACode != nil {
		rec.SetFRN(9, true)
		data = append(data, t.TrackMode3ACode.Encode()...)
	}

	// FRN 10: I062/245 - Target Identification
	if t.TargetIdentification != nil {
		rec.SetFRN(10, true)
		data = append(data, t.TargetIdentification.Encode()...)
	}

	// FRN 12: I062/040 - Track Number
	if t.TrackNumber != nil {
		rec.SetFRN(12, true)
		data = append(data, t.TrackNumber.Encode()...)
	}

	// FRN 13: I062/080 - Track Status
	if t.TrackStatus != nil {
		rec.SetFRN(13, true)
		data = append(data, t.TrackStatus.Encode()...)
	}

	// FRN 14: I062/290 - System Track Update Ages
	if t.SystemTrackUpdateAges != nil {
		rec.SetFRN(14, true)
		data = append(data, t.SystemTrackUpdateAges.Encode()...)
	}

	// FRN 15: I062/200 - Mode of Movement
	if t.ModeOfMovement != nil {
		rec.SetFRN(15, true)
		data = append(data, t.ModeOfMovement.Encode()...)
	}

	// FRN 17: I062/136 - Measured Flight Level
	if t.MeasuredFlightLevel != nil {
		rec.SetFRN(17, true)
		data = append(data, t.MeasuredFlightLevel.Encode()...)
	}

	// FRN 18: I062/130 - Calculated Track Geometric Altitude
	if t.CalculatedTrackGeometricAltitude != nil {
		rec.SetFRN(18, true)
		data = append(data, t.CalculatedTrackGeometricAltitude.Encode()...)
	}

	// FRN 19: I062/135 - Calculated Track Barometric Altitude
	if t.CalculatedTrackBarometricAltitude != nil {
		rec.SetFRN(19, true)
		data = append(data, t.CalculatedTrackBarometricAltitude.Encode()...)
	}

	// FRN 20: I062/220 - Calculated Rate Of Climb/Descent
	if t.CalculatedRateOfClimbDescent != nil {
		rec.SetFRN(20, true)
		data = append(data, t.CalculatedRateOfClimbDescent.Encode()...)
	}

	// FRN 22: I062/270 - Target Size & Orientation
	if t.TargetSizeOrientation != nil {
		rec.SetFRN(22, true)
		data = append(data, t.TargetSizeOrientation.Encode()...)
	}

	// FRN 23: I062/300 - Vehicle Fleet Identification
	if t.VehicleFleetIdentification != nil {
		rec.SetFRN(23, true)
		data = append(data, t.VehicleFleetIdentification.Encode()...)
	}

	// FRN 25: I062/120 - Track Mode 2 Code
	if t.TrackMode2Code != nil {
		rec.SetFRN(25, true)
		data = append(data, t.TrackMode2Code.Encode()...)
	}

	// FRN 26: I062/510 - Composed Track Number
	if t.ComposedTrackNumber != nil {
		rec.SetFRN(26, true)
		data = append(data, t.ComposedTrackNumber.Encode()...)
	}

	// FRN 27: I062/500 - Estimated Accuracies
	if t.EstimatedAccuracies != nil {
		rec.SetFRN(27, true)
		data = append(data, t.EstimatedAccuracies.Encode()...)
	}

	rec.Data = data
	return rec
}

// EncodeRecords encodes a slice of Tracks into Records.
func EncodeRecords(tracks []*Track) []block.Record {
	records := make([]block.Record, len(tracks))
	for i, track := range tracks {
		records[i] = *track.Encode()
	}
	return records
}

// EncodeBlock encodes a slice of Tracks into a complete ASTERIX block.
func EncodeBlock(tracks []*Track) ([]byte, error) {
	records := EncodeRecords(tracks)
	return block.Encode(Category, records)
}
