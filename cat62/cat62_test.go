package cat62

import (
	"bytes"
	"testing"

	"github.com/aep/gasterix/block"
)

func TestDataSourceIdentifier(t *testing.T) {
	// Test decoding
	data := []byte{0x12, 0x34}
	dsi, err := DecodeDataSourceIdentifier(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dsi.SAC != 0x12 {
		t.Errorf("SAC: got %d, want %d", dsi.SAC, 0x12)
	}
	if dsi.SIC != 0x34 {
		t.Errorf("SIC: got %d, want %d", dsi.SIC, 0x34)
	}

	// Test encoding
	encoded := dsi.Encode()
	if !bytes.Equal(encoded, data) {
		t.Errorf("Encode: got %x, want %x", encoded, data)
	}
}

func TestTrackNumber(t *testing.T) {
	data := []byte{0x01, 0x23}
	tn, err := DecodeTrackNumber(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tn.Number != 0x0123 {
		t.Errorf("Number: got %d, want %d", tn.Number, 0x0123)
	}

	encoded := tn.Encode()
	if !bytes.Equal(encoded, data) {
		t.Errorf("Encode: got %x, want %x", encoded, data)
	}
}

func TestTimeOfTrackInformation(t *testing.T) {
	// Test at ~1 second (128 units)
	data := []byte{0x00, 0x00, 0x80}
	tod, err := DecodeTimeOfTrackInformation(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tod.Time != 128 {
		t.Errorf("Time: got %d, want %d", tod.Time, 128)
	}
	seconds := tod.Seconds()
	if seconds != 1.0 {
		t.Errorf("Seconds: got %f, want %f", seconds, 1.0)
	}

	encoded := tod.Encode()
	if !bytes.Equal(encoded, data) {
		t.Errorf("Encode: got %x, want %x", encoded, data)
	}
}

func TestTrackMode3ACode(t *testing.T) {
	// Test squawk 7700 (emergency): A=7, B=7, C=0, D=0
	// Binary: 111 111 000 000 = 0x0FC0
	data := []byte{0x0F, 0xC0}
	code, err := DecodeTrackMode3ACode(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code.V || code.G || code.CH {
		t.Error("unexpected flags set")
	}
	octal := code.OctalString()
	if octal != "7700" {
		t.Errorf("OctalString: got %s, want 7700", octal)
	}

	encoded := code.Encode()
	if !bytes.Equal(encoded, data) {
		t.Errorf("Encode: got %x, want %x", encoded, data)
	}
}

func TestCalculatedPositionWGS84(t *testing.T) {
	// Test encoding/decoding roundtrip
	pos := &CalculatedPositionWGS84{}
	pos.SetFromDegrees(51.5074, -0.1278) // London

	encoded := pos.Encode()
	decoded, err := DecodeCalculatedPositionWGS84(encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Check within 1m accuracy (LSB is ~0.6m)
	latDiff := decoded.LatitudeDegrees() - 51.5074
	if latDiff < -0.00001 || latDiff > 0.00001 {
		t.Errorf("Latitude: got %f, want ~51.5074", decoded.LatitudeDegrees())
	}
	lonDiff := decoded.LongitudeDegrees() - (-0.1278)
	if lonDiff < -0.00001 || lonDiff > 0.00001 {
		t.Errorf("Longitude: got %f, want ~-0.1278", decoded.LongitudeDegrees())
	}
}

func TestCalculatedPositionCartesian(t *testing.T) {
	pos := &CalculatedPositionCartesian{}
	pos.SetFromMeters(10000.5, -5000.0)

	encoded := pos.Encode()
	decoded, err := DecodeCalculatedPositionCartesian(encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Check within LSB accuracy (0.5m)
	if decoded.XMeters() != 10000.5 {
		t.Errorf("X: got %f, want 10000.5", decoded.XMeters())
	}
	if decoded.YMeters() != -5000.0 {
		t.Errorf("Y: got %f, want -5000.0", decoded.YMeters())
	}
}

func TestTrackStatus(t *testing.T) {
	// Test minimal track status (1 byte)
	data := []byte{0x80} // MON=1, rest=0, no FX
	status, n, err := DecodeTrackStatus(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 1 {
		t.Errorf("bytes consumed: got %d, want 1", n)
	}
	if !status.MON {
		t.Error("MON should be true")
	}

	encoded := status.Encode()
	if !bytes.Equal(encoded, data) {
		t.Errorf("Encode: got %x, want %x", encoded, data)
	}

	// Test with extensions
	data2 := []byte{0x81, 0x80} // MON=1, FX=1, SIM=1
	status2, n2, err := DecodeTrackStatus(data2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n2 != 2 {
		t.Errorf("bytes consumed: got %d, want 2", n2)
	}
	if !status2.MON {
		t.Error("MON should be true")
	}
	if !status2.SIM {
		t.Error("SIM should be true")
	}

	encoded2 := status2.Encode()
	if !bytes.Equal(encoded2, data2) {
		t.Errorf("Encode: got %x, want %x", encoded2, data2)
	}
}

func TestTargetIdentification(t *testing.T) {
	// Create target ID with callsign
	tid := &TargetIdentification{
		STI:      STICallsignDownlinked,
		Callsign: "BAW123  ",
	}

	encoded := tid.Encode()
	decoded, err := DecodeTargetIdentification(encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decoded.STI != STICallsignDownlinked {
		t.Errorf("STI: got %d, want %d", decoded.STI, STICallsignDownlinked)
	}
	if decoded.Callsign != "BAW123  " {
		t.Errorf("Callsign: got %q, want %q", decoded.Callsign, "BAW123  ")
	}
}

func TestVehicleFleetIdentification(t *testing.T) {
	data := []byte{byte(VFIFire)}
	vfi, err := DecodeVehicleFleetIdentification(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if vfi.VFI != VFIFire {
		t.Errorf("VFI: got %d, want %d", vfi.VFI, VFIFire)
	}
	if vfi.VFI.String() != "Fire" {
		t.Errorf("String: got %s, want Fire", vfi.VFI.String())
	}

	encoded := vfi.Encode()
	if !bytes.Equal(encoded, data) {
		t.Errorf("Encode: got %x, want %x", encoded, data)
	}
}

func TestSystemTrackUpdateAges(t *testing.T) {
	trackAge := uint8(40) // 10 seconds
	psrAge := uint8(20)   // 5 seconds

	ages := &SystemTrackUpdateAges{
		TrackAge: &trackAge,
		PSRAge:   &psrAge,
	}

	encoded := ages.Encode()
	decoded, n, err := DecodeSystemTrackUpdateAges(encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != len(encoded) {
		t.Errorf("bytes consumed: got %d, want %d", n, len(encoded))
	}

	if decoded.TrackAge == nil || *decoded.TrackAge != trackAge {
		t.Error("TrackAge mismatch")
	}
	if decoded.PSRAge == nil || *decoded.PSRAge != psrAge {
		t.Error("PSRAge mismatch")
	}

	secs := decoded.TrackAgeSeconds()
	if secs == nil || *secs != 10.0 {
		t.Errorf("TrackAgeSeconds: got %v, want 10.0", secs)
	}
}

func TestComposedTrackNumber(t *testing.T) {
	ctn := &ComposedTrackNumber{
		MasterTrack: ComposedTrackEntry{
			SystemUnitID: 0x01,
			TrackNumber:  1234,
		},
		SlaveTracks: []ComposedTrackEntry{
			{SystemUnitID: 0x02, TrackNumber: 5678},
		},
	}

	encoded := ctn.Encode()
	if len(encoded) != 6 { // 3 bytes master + 3 bytes slave
		t.Errorf("encoded length: got %d, want 6", len(encoded))
	}

	decoded, n, err := DecodeComposedTrackNumber(encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 6 {
		t.Errorf("bytes consumed: got %d, want 6", n)
	}
	if decoded.MasterTrack.SystemUnitID != 0x01 {
		t.Errorf("MasterTrack.SystemUnitID: got %d, want 1", decoded.MasterTrack.SystemUnitID)
	}
	if decoded.MasterTrack.TrackNumber != 1234 {
		t.Errorf("MasterTrack.TrackNumber: got %d, want 1234", decoded.MasterTrack.TrackNumber)
	}
	if len(decoded.SlaveTracks) != 1 {
		t.Fatalf("SlaveTracks: got %d entries, want 1", len(decoded.SlaveTracks))
	}
	if decoded.SlaveTracks[0].TrackNumber != 5678 {
		t.Errorf("SlaveTracks[0].TrackNumber: got %d, want 5678", decoded.SlaveTracks[0].TrackNumber)
	}
}

// Roundtrip tests for full Track encode/decode

func TestTrackEncodeDecodeMinimal(t *testing.T) {
	// Create a minimal track with required fields
	track := &Track{
		DataSourceIdentifier: &DataSourceIdentifier{SAC: 0x12, SIC: 0x34},
		TrackNumber:          &TrackNumber{Number: 1234},
		TimeOfTrackInformation: &TimeOfTrackInformation{Time: 128}, // 1 second
		TrackStatus:          &TrackStatus{MON: true, SRC: SRCGNSS},
	}

	// Encode
	rec := track.Encode()

	// Decode
	decoded, err := Decode(rec)
	if err != nil {
		t.Fatalf("Decode error: %v", err)
	}

	// Verify
	if decoded.DataSourceIdentifier == nil {
		t.Fatal("DataSourceIdentifier is nil")
	}
	if decoded.DataSourceIdentifier.SAC != 0x12 || decoded.DataSourceIdentifier.SIC != 0x34 {
		t.Errorf("DataSourceIdentifier: got %+v", decoded.DataSourceIdentifier)
	}

	if decoded.TrackNumber == nil || decoded.TrackNumber.Number != 1234 {
		t.Errorf("TrackNumber: got %+v", decoded.TrackNumber)
	}

	if decoded.TimeOfTrackInformation == nil || decoded.TimeOfTrackInformation.Time != 128 {
		t.Errorf("TimeOfTrackInformation: got %+v", decoded.TimeOfTrackInformation)
	}

	if decoded.TrackStatus == nil || !decoded.TrackStatus.MON || decoded.TrackStatus.SRC != SRCGNSS {
		t.Errorf("TrackStatus: got %+v", decoded.TrackStatus)
	}
}

func TestTrackEncodeDecodeFull(t *testing.T) {
	// Create a track with many fields populated
	fl := MeasuredFlightLevel{}
	fl.SetFromFL(350) // FL350

	track := &Track{
		DataSourceIdentifier:   &DataSourceIdentifier{SAC: 0x01, SIC: 0x02},
		ServiceIdentification:  &ServiceIdentification{ServiceID: 5},
		TrackNumber:            &TrackNumber{Number: 9999},
		TimeOfTrackInformation: &TimeOfTrackInformation{Time: 43200 * 128}, // 12:00:00
		TrackStatus:            &TrackStatus{MON: false, SPI: true, MRH: true, SRC: SRC3DRadar, FPC: true},
		TrackMode3ACode:        &TrackMode3ACode{Code: 0x0FC0}, // 7700
		CalculatedPositionWGS84: &CalculatedPositionWGS84{},
		CalculatedVelocityCartesian: &CalculatedVelocityCartesian{},
		MeasuredFlightLevel:    &fl,
		ModeOfMovement:         &ModeOfMovement{Transversal: TransRightTurn, Vertical: VertClimb},
		TargetIdentification:   &TargetIdentification{STI: STICallsignDownlinked, Callsign: "TEST123 "},
		VehicleFleetIdentification: &VehicleFleetIdentification{VFI: VFIEmergency},
	}

	// Set position
	track.CalculatedPositionWGS84.SetFromDegrees(51.5074, -0.1278)
	track.CalculatedVelocityCartesian.SetFromMetersPerSecond(150.0, 50.0)

	// Encode
	rec := track.Encode()

	// Verify FSPEC has expected FRNs
	expectedFRNs := []int{1, 3, 4, 5, 7, 9, 10, 12, 13, 15, 17, 23}
	frns := rec.FRNs()
	if len(frns) != len(expectedFRNs) {
		t.Errorf("FRNs count: got %d, want %d", len(frns), len(expectedFRNs))
	}

	// Decode
	decoded, err := Decode(rec)
	if err != nil {
		t.Fatalf("Decode error: %v", err)
	}

	// Verify some key fields
	if decoded.DataSourceIdentifier.SAC != 0x01 || decoded.DataSourceIdentifier.SIC != 0x02 {
		t.Errorf("DataSourceIdentifier mismatch")
	}

	if decoded.ServiceIdentification == nil || decoded.ServiceIdentification.ServiceID != 5 {
		t.Errorf("ServiceIdentification mismatch")
	}

	if decoded.TrackMode3ACode == nil || decoded.TrackMode3ACode.OctalString() != "7700" {
		t.Errorf("TrackMode3ACode: got %s, want 7700", decoded.TrackMode3ACode.OctalString())
	}

	if decoded.TargetIdentification == nil || decoded.TargetIdentification.Callsign != "TEST123 " {
		t.Errorf("TargetIdentification: got %q", decoded.TargetIdentification.Callsign)
	}

	if decoded.ModeOfMovement == nil || decoded.ModeOfMovement.Transversal != TransRightTurn {
		t.Errorf("ModeOfMovement.Transversal mismatch")
	}

	if decoded.VehicleFleetIdentification == nil || decoded.VehicleFleetIdentification.VFI != VFIEmergency {
		t.Errorf("VehicleFleetIdentification mismatch")
	}

	// Verify position within tolerance
	latDiff := decoded.CalculatedPositionWGS84.LatitudeDegrees() - 51.5074
	if latDiff < -0.00001 || latDiff > 0.00001 {
		t.Errorf("Latitude mismatch: %f", decoded.CalculatedPositionWGS84.LatitudeDegrees())
	}

	// Verify velocity
	if decoded.CalculatedVelocityCartesian.VxMetersPerSecond() != 150.0 {
		t.Errorf("Vx mismatch: %f", decoded.CalculatedVelocityCartesian.VxMetersPerSecond())
	}

	// Verify flight level
	if decoded.MeasuredFlightLevel.FL() != 350.0 {
		t.Errorf("FL mismatch: got %f, want 350", decoded.MeasuredFlightLevel.FL())
	}
}

func TestTrackBlockRoundtrip(t *testing.T) {
	// Create tracks
	tracks := []*Track{
		{
			DataSourceIdentifier:   &DataSourceIdentifier{SAC: 1, SIC: 1},
			TrackNumber:            &TrackNumber{Number: 100},
			TimeOfTrackInformation: &TimeOfTrackInformation{Time: 1000},
			TrackStatus:            &TrackStatus{},
		},
		{
			DataSourceIdentifier:   &DataSourceIdentifier{SAC: 2, SIC: 2},
			TrackNumber:            &TrackNumber{Number: 200},
			TimeOfTrackInformation: &TimeOfTrackInformation{Time: 2000},
			TrackStatus:            &TrackStatus{MON: true},
		},
	}

	// Encode tracks to block bytes
	encoded, err := EncodeBlock(tracks)
	if err != nil {
		t.Fatalf("EncodeBlock error: %v", err)
	}

	// Decode bytes back to raw block
	rawBlk, _, err := block.Decode(encoded)
	if err != nil {
		t.Fatalf("block.Decode error: %v", err)
	}

	if rawBlk.Category != Category {
		t.Errorf("Category: got %d, want %d", rawBlk.Category, Category)
	}

	// Decode raw block to tracks
	decodedTracks, err := DecodeBlock(rawBlk)
	if err != nil {
		t.Fatalf("DecodeBlock error: %v", err)
	}

	if len(decodedTracks) != 2 {
		t.Fatalf("Decoded tracks: got %d, want 2", len(decodedTracks))
	}

	// Verify first track
	if decodedTracks[0].TrackNumber.Number != 100 {
		t.Errorf("Track 0 number: got %d, want 100", decodedTracks[0].TrackNumber.Number)
	}
	if decodedTracks[0].DataSourceIdentifier.SAC != 1 {
		t.Errorf("Track 0 SAC: got %d, want 1", decodedTracks[0].DataSourceIdentifier.SAC)
	}

	// Verify second track
	if decodedTracks[1].TrackNumber.Number != 200 {
		t.Errorf("Track 1 number: got %d, want 200", decodedTracks[1].TrackNumber.Number)
	}
	if !decodedTracks[1].TrackStatus.MON {
		t.Error("Track 1 MON should be true")
	}
}
