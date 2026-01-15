// Package cat62 implements ASTERIX Category 062 - SDPS Track Messages.
package cat62

import "errors"

// Category is the ASTERIX category number for SDPS Track Messages.
const Category = 62

// Common errors
var (
	ErrDataTooShort = errors.New("data too short")
	ErrInvalidData  = errors.New("invalid data")
)

// UAP defines the User Application Profile for CAT 062.
// Maps FRN (Field Reference Number) to data item numbers.
var UAP = map[int]int{
	1:  10,  // I062/010 Data Source Identifier
	2:  0,   // Spare
	3:  15,  // I062/015 Service Identification
	4:  70,  // I062/070 Time Of Track Information
	5:  105, // I062/105 Calculated Track Position (WGS-84)
	6:  100, // I062/100 Calculated Track Position (Cartesian)
	7:  185, // I062/185 Calculated Track Velocity (Cartesian)
	8:  210, // I062/210 Calculated Acceleration (Cartesian)
	9:  60,  // I062/060 Track Mode 3/A Code
	10: 245, // I062/245 Target Identification
	// 11: 380 - Aircraft Derived Data (not supported)
	12: 40,  // I062/040 Track Number
	13: 80,  // I062/080 Track Status
	14: 290, // I062/290 System Track Update Ages
	15: 200, // I062/200 Mode of Movement
	// 16: 295 - Track Data Ages (not supported)
	17: 136, // I062/136 Measured Flight Level
	18: 130, // I062/130 Calculated Track Geometric Altitude
	19: 135, // I062/135 Calculated Track Barometric Altitude
	20: 220, // I062/220 Calculated Rate Of Climb/Descent
	// 21: 390 - Flight Plan Related Data (not supported)
	22: 270, // I062/270 Target Size & Orientation
	23: 300, // I062/300 Vehicle Fleet Identification
	// 24: 110 - Mode 5 Data reports (not supported)
	25: 120, // I062/120 Track Mode 2 Code
	26: 510, // I062/510 Composed Track Number
	27: 500, // I062/500 Estimated Accuracies
	// 28: 340 - Measured Information (not supported)
	// 29-33: Spare
	// 34: RE Reserved Expansion Field
	// 35: SP Special Purpose Indicator
}

// Track represents a decoded CAT 062 track message.
type Track struct {
	// FRN 1: I062/010 - Data Source Identifier (mandatory)
	DataSourceIdentifier *DataSourceIdentifier

	// FRN 3: I062/015 - Service Identification
	ServiceIdentification *ServiceIdentification

	// FRN 4: I062/070 - Time Of Track Information (mandatory)
	TimeOfTrackInformation *TimeOfTrackInformation

	// FRN 5: I062/105 - Calculated Track Position (WGS-84)
	CalculatedPositionWGS84 *CalculatedPositionWGS84

	// FRN 6: I062/100 - Calculated Track Position (Cartesian)
	CalculatedPositionCartesian *CalculatedPositionCartesian

	// FRN 7: I062/185 - Calculated Track Velocity (Cartesian)
	CalculatedVelocityCartesian *CalculatedVelocityCartesian

	// FRN 8: I062/210 - Calculated Acceleration (Cartesian)
	CalculatedAccelerationCartesian *CalculatedAccelerationCartesian

	// FRN 9: I062/060 - Track Mode 3/A Code
	TrackMode3ACode *TrackMode3ACode

	// FRN 10: I062/245 - Target Identification
	TargetIdentification *TargetIdentification

	// FRN 12: I062/040 - Track Number (mandatory)
	TrackNumber *TrackNumber

	// FRN 13: I062/080 - Track Status (mandatory)
	TrackStatus *TrackStatus

	// FRN 14: I062/290 - System Track Update Ages
	SystemTrackUpdateAges *SystemTrackUpdateAges

	// FRN 15: I062/200 - Mode of Movement
	ModeOfMovement *ModeOfMovement

	// FRN 17: I062/136 - Measured Flight Level
	MeasuredFlightLevel *MeasuredFlightLevel

	// FRN 18: I062/130 - Calculated Track Geometric Altitude
	CalculatedTrackGeometricAltitude *CalculatedTrackGeometricAltitude

	// FRN 19: I062/135 - Calculated Track Barometric Altitude
	CalculatedTrackBarometricAltitude *CalculatedTrackBarometricAltitude

	// FRN 20: I062/220 - Calculated Rate Of Climb/Descent
	CalculatedRateOfClimbDescent *CalculatedRateOfClimbDescent

	// FRN 22: I062/270 - Target Size & Orientation
	TargetSizeOrientation *TargetSizeOrientation

	// FRN 23: I062/300 - Vehicle Fleet Identification
	VehicleFleetIdentification *VehicleFleetIdentification

	// FRN 25: I062/120 - Track Mode 2 Code
	TrackMode2Code *TrackMode2Code

	// FRN 26: I062/510 - Composed Track Number
	ComposedTrackNumber *ComposedTrackNumber

	// FRN 27: I062/500 - Estimated Accuracies
	EstimatedAccuracies *EstimatedAccuracies
}
