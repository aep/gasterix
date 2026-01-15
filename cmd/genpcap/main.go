// genpcap generates a pcap file with various ASTERIX test data
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/aep/gasterix/block"
	"github.com/aep/gasterix/cat62"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// testBlock holds category and records for encoding
type testBlock struct {
	Category uint8
	Records  []block.Record
}

func main() {
	filename := "test.pcap"
	if len(os.Args) > 1 {
		filename = os.Args[1]
	}

	f, err := os.Create(filename)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating file: %v\n", err)
		os.Exit(1)
	}
	defer f.Close()

	writer := pcapgo.NewWriter(f)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing pcap header: %v\n", err)
		os.Exit(1)
	}

	// Generate various test blocks
	blocks := generateTestBlocks()

	timestamp := time.Now()
	for i, tb := range blocks {
		payload, err := block.Encode(tb.Category, tb.Records)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error encoding block %d: %v\n", i, err)
			continue
		}

		packet := buildPacket(payload, uint16(10000+i))
		ci := gopacket.CaptureInfo{
			Timestamp:     timestamp,
			CaptureLength: len(packet),
			Length:        len(packet),
		}
		if err := writer.WritePacket(ci, packet); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing packet %d: %v\n", i, err)
		}
		timestamp = timestamp.Add(100 * time.Millisecond)
	}

	fmt.Printf("Generated %s with %d ASTERIX blocks\n", filename, len(blocks))
}

func generateTestBlocks() []testBlock {
	// Only generate properly-encoded CAT 62 data
	// Other categories would need their own encoders to produce valid data
	return generateCat62Blocks()
}

// generateCat62Blocks creates properly-encoded CAT 62 tracks with comprehensive field coverage
func generateCat62Blocks() []testBlock {
	var blocks []testBlock

	// Helper functions for pointer values
	uint8Ptr := func(v uint8) *uint8 { return &v }
	uint16Ptr := func(v uint16) *uint16 { return &v }
	int16Ptr := func(v int16) *int16 { return &v }

	// Track 1: Full commercial aircraft with all position/velocity fields
	track1 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 2},
		ServiceIdentification:  &cat62.ServiceIdentification{ServiceID: 10},
		TrackNumber:            &cat62.TrackNumber{Number: 1234},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43200 * 128}, // 12:00:00
		TrackStatus: &cat62.TrackStatus{
			MON: false, SPI: false, MRH: true, SRC: cat62.SRC3DRadar, CNF: false,
			SIM: false, TSE: false, TSB: false, FPC: true, AFF: false, STP: false, KOS: true,
		},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(51.5074, -0.1278) // London Heathrow
			return pos
		}(),
		CalculatedPositionCartesian: func() *cat62.CalculatedPositionCartesian {
			pos := &cat62.CalculatedPositionCartesian{}
			pos.SetFromMeters(100000, 50000)
			return pos
		}(),
		CalculatedVelocityCartesian: func() *cat62.CalculatedVelocityCartesian {
			vel := &cat62.CalculatedVelocityCartesian{}
			vel.SetFromMetersPerSecond(250, 50) // ~500 knots groundspeed
			return vel
		}(),
		CalculatedAccelerationCartesian: func() *cat62.CalculatedAccelerationCartesian {
			acc := &cat62.CalculatedAccelerationCartesian{}
			acc.SetFromMetersPerSecondSquared(0.5, -0.2)
			return acc
		}(),
		TrackMode3ACode:        &cat62.TrackMode3ACode{V: false, G: false, CH: false, Code: 0x1200}, // 2200 octal
		TargetIdentification:   &cat62.TargetIdentification{STI: cat62.STICallsignDownlinked, Callsign: "BAW123  "},
		ModeOfMovement:         &cat62.ModeOfMovement{Transversal: cat62.TransConstantCourse, Longitudinal: cat62.LongConstantSpeed, Vertical: cat62.VertLevel, ADF: false},
		MeasuredFlightLevel:    func() *cat62.MeasuredFlightLevel { fl := &cat62.MeasuredFlightLevel{}; fl.SetFromFL(350); return fl }(),
		CalculatedTrackGeometricAltitude: func() *cat62.CalculatedTrackGeometricAltitude {
			alt := &cat62.CalculatedTrackGeometricAltitude{}
			alt.SetFromFeet(35000)
			return alt
		}(),
		CalculatedTrackBarometricAltitude: &cat62.CalculatedTrackBarometricAltitude{QNH: true, Altitude: 1400}, // FL350
		CalculatedRateOfClimbDescent: func() *cat62.CalculatedRateOfClimbDescent {
			rc := &cat62.CalculatedRateOfClimbDescent{}
			rc.SetFromFeetPerMinute(0) // Level flight
			return rc
		}(),
		SystemTrackUpdateAges: &cat62.SystemTrackUpdateAges{
			TrackAge: uint8Ptr(4),  // 1 second
			PSRAge:   uint8Ptr(8),  // 2 seconds
			SSRAge:   uint8Ptr(4),  // 1 second
			MDSAge:   uint8Ptr(4),  // 1 second
			ESAge:    uint8Ptr(12), // 3 seconds
		},
		EstimatedAccuracies: &cat62.EstimatedAccuracies{
			APC: &struct{ X, Y uint16 }{X: 100, Y: 100}, // 50m accuracy
			AGA: uint8Ptr(16),                           // 100 ft
			ABA: uint8Ptr(4),                            // 1 FL
			ATV: &struct{ X, Y uint8 }{X: 4, Y: 4},      // 1 m/s
		},
	}

	// Track 2: Emergency squawk (7700)
	track2 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 2},
		TrackNumber:            &cat62.TrackNumber{Number: 5678},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43201 * 128}, // 12:00:01
		TrackStatus: &cat62.TrackStatus{
			MON: true, SPI: true, MRH: false, SRC: cat62.SRCTriangulation, CNF: false,
			SIM: false, TSE: false, TSB: false, FPC: false, AFF: false, STP: false, KOS: false,
			AMA: false, MD4: cat62.MD4NoInterrogation, ME: true, MI: false, MD5: cat62.MD5NoInterrogation,
			CST: false, PSR: false, SSR: false, MDS: false, ADS: false, SUC: false, AAC: false,
			SDS: 1, EMS: 1, PFT: false, FPLT: true,
		},
		TrackMode3ACode: &cat62.TrackMode3ACode{V: false, G: false, CH: true, Code: 0x0FC0}, // 7700 emergency
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(48.8566, 2.3522) // Paris
			return pos
		}(),
		TargetIdentification:    &cat62.TargetIdentification{STI: cat62.STICallsignDownlinked, Callsign: "AFR456  "},
		MeasuredFlightLevel:     func() *cat62.MeasuredFlightLevel { fl := &cat62.MeasuredFlightLevel{}; fl.SetFromFL(280); return fl }(),
		ModeOfMovement:          &cat62.ModeOfMovement{Transversal: cat62.TransLeftTurn, Longitudinal: cat62.LongDecreasingSpeed, Vertical: cat62.VertDescent, ADF: true},
		CalculatedRateOfClimbDescent: func() *cat62.CalculatedRateOfClimbDescent {
			rc := &cat62.CalculatedRateOfClimbDescent{}
			rc.SetFromFeetPerMinute(-2000) // Descending
			return rc
		}(),
	}

	// Track 3: Radio failure (7600)
	track3 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 2, SIC: 5},
		TrackNumber:            &cat62.TrackNumber{Number: 9012},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43202 * 128}, // 12:00:02
		TrackStatus:            &cat62.TrackStatus{MON: false, SPI: false, SRC: cat62.SRCMultilateration},
		TrackMode3ACode:        &cat62.TrackMode3ACode{V: false, G: false, CH: false, Code: 0x0F80}, // 7600 radio failure
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(52.3676, 4.9041) // Amsterdam
			return pos
		}(),
		TargetIdentification: &cat62.TargetIdentification{STI: cat62.STICallsignDownlinked, Callsign: "KLM789  "},
		TrackMode2Code:       &cat62.TrackMode2Code{Code: 0x0100}, // Mode 2 code
	}

	// Track 4: Hijack squawk (7500)
	track4 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 3, SIC: 10},
		TrackNumber:            &cat62.TrackNumber{Number: 3456},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43203 * 128}, // 12:00:03
		TrackStatus: &cat62.TrackStatus{
			MON: false, SPI: false, SRC: cat62.SRCGNSS,
			SIM: true, // Simulated track for testing
		},
		TrackMode3ACode: &cat62.TrackMode3ACode{V: false, G: false, CH: false, Code: 0x0F40}, // 7500 hijack
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(50.1109, 8.6821) // Frankfurt
			return pos
		}(),
		TargetIdentification: &cat62.TargetIdentification{STI: cat62.STICallsignDownlinked, Callsign: "DLH321  "},
	}

	// Track 5: Ground vehicle (surface target)
	track5 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 2},
		TrackNumber:            &cat62.TrackNumber{Number: 100},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43204 * 128}, // 12:00:04
		TrackStatus: &cat62.TrackStatus{
			MON: true, SPI: false, SRC: cat62.SRCNoSource, CNF: false,
			SIM: false, TSE: false, TSB: false, FPC: false, AFF: false, STP: false, KOS: false,
			AMA: false, MD4: cat62.MD4NoInterrogation, ME: false, MI: false, MD5: cat62.MD5NoInterrogation,
			CST: false, PSR: false, SSR: false, MDS: false, ADS: false, SUC: false, AAC: false,
			SDS: 0, EMS: 0, PFT: false, FPLT: false,
			DUPT: false, DUPF: false, DUPM: false, SFC: true, IDD: false, IEC: false, MLAT: false,
		},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(51.4700, -0.4543) // Heathrow runway
			return pos
		}(),
		CalculatedVelocityCartesian: func() *cat62.CalculatedVelocityCartesian {
			vel := &cat62.CalculatedVelocityCartesian{}
			vel.SetFromMetersPerSecond(15, 5) // ~30 knots
			return vel
		}(),
		VehicleFleetIdentification: &cat62.VehicleFleetIdentification{VFI: cat62.VFIFlyco}, // Follow-me vehicle
		TargetSizeOrientation: &cat62.TargetSizeOrientation{
			Length:      uint8Ptr(10), // 10 meters
			Orientation: uint8Ptr(45), // ~126 degrees
			Width:       uint8Ptr(3),  // 3 meters
		},
	}

	// Track 6: Fire truck
	track6 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 2},
		TrackNumber:            &cat62.TrackNumber{Number: 101},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43205 * 128},
		TrackStatus:            &cat62.TrackStatus{MON: true, SRC: cat62.SRCNoSource, SFC: true},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(51.4710, -0.4550)
			return pos
		}(),
		VehicleFleetIdentification: &cat62.VehicleFleetIdentification{VFI: cat62.VFIFire},
		TargetSizeOrientation:      &cat62.TargetSizeOrientation{Length: uint8Ptr(12), Width: uint8Ptr(3)},
	}

	// Track 7: Composed track number example
	track7 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 4, SIC: 20},
		TrackNumber:            &cat62.TrackNumber{Number: 7777},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43206 * 128},
		TrackStatus:            &cat62.TrackStatus{MON: false, SRC: cat62.SRC3DRadar},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(41.2971, 2.0785) // Barcelona
			return pos
		}(),
		TargetIdentification: &cat62.TargetIdentification{STI: cat62.STICallsignDownlinked, Callsign: "VLG1234 "},
		ComposedTrackNumber: &cat62.ComposedTrackNumber{
			MasterTrack: cat62.ComposedTrackEntry{SystemUnitID: 1, TrackNumber: 7777},
			// Note: Slave tracks omitted to work around Wireshark bug in I062/510 FX parsing
		},
	}

	// Track 8: Climbing aircraft
	track8 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 2},
		TrackNumber:            &cat62.TrackNumber{Number: 2222},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43207 * 128},
		TrackStatus:            &cat62.TrackStatus{MON: false, SRC: cat62.SRC3DRadar},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(40.4168, -3.7038) // Madrid
			return pos
		}(),
		TargetIdentification:   &cat62.TargetIdentification{STI: cat62.STICallsignDownlinked, Callsign: "IBE5678 "},
		MeasuredFlightLevel:    func() *cat62.MeasuredFlightLevel { fl := &cat62.MeasuredFlightLevel{}; fl.SetFromFL(150); return fl }(),
		ModeOfMovement:         &cat62.ModeOfMovement{Transversal: cat62.TransConstantCourse, Longitudinal: cat62.LongIncreasingSpeed, Vertical: cat62.VertClimb, ADF: false},
		CalculatedRateOfClimbDescent: func() *cat62.CalculatedRateOfClimbDescent {
			rc := &cat62.CalculatedRateOfClimbDescent{}
			rc.SetFromFeetPerMinute(3000) // Climbing at 3000 fpm
			return rc
		}(),
		TrackMode3ACode: &cat62.TrackMode3ACode{V: false, G: false, CH: false, Code: 0x0480}, // 2200
	}

	// Track 9: Right turn
	track9 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 2},
		TrackNumber:            &cat62.TrackNumber{Number: 3333},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43208 * 128},
		TrackStatus:            &cat62.TrackStatus{MON: false, SRC: cat62.SRC3DRadar},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(45.4642, 9.1900) // Milan
			return pos
		}(),
		TargetIdentification: &cat62.TargetIdentification{STI: cat62.STICallsignDownlinked, Callsign: "AZA9012 "},
		MeasuredFlightLevel:  func() *cat62.MeasuredFlightLevel { fl := &cat62.MeasuredFlightLevel{}; fl.SetFromFL(320); return fl }(),
		ModeOfMovement:       &cat62.ModeOfMovement{Transversal: cat62.TransRightTurn, Longitudinal: cat62.LongConstantSpeed, Vertical: cat62.VertLevel, ADF: false},
		CalculatedVelocityCartesian: func() *cat62.CalculatedVelocityCartesian {
			vel := &cat62.CalculatedVelocityCartesian{}
			vel.SetFromMetersPerSecond(200, 100)
			return vel
		}(),
		CalculatedAccelerationCartesian: func() *cat62.CalculatedAccelerationCartesian {
			acc := &cat62.CalculatedAccelerationCartesian{}
			acc.SetFromMetersPerSecondSquared(-1.0, 2.0) // Turning
			return acc
		}(),
	}

	// Track 10: Military track with Mode 4/5
	track10 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 5, SIC: 100},
		TrackNumber:            &cat62.TrackNumber{Number: 4444},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43209 * 128},
		TrackStatus: &cat62.TrackStatus{
			MON: false, SPI: false, SRC: cat62.SRC3DRadar, CNF: false,
			SIM: false, TSE: false, TSB: false, FPC: false, AFF: false, STP: false, KOS: true,
			AMA: false, MD4: cat62.MD4Friendly, ME: false, MI: true, MD5: cat62.MD5Friendly,
		},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(55.7558, 37.6173) // Moscow
			return pos
		}(),
		TargetIdentification: &cat62.TargetIdentification{STI: cat62.STICallsignNotDownlinked, Callsign: "MIL001  "},
		MeasuredFlightLevel:  func() *cat62.MeasuredFlightLevel { fl := &cat62.MeasuredFlightLevel{}; fl.SetFromFL(400); return fl }(),
		TrackMode3ACode:      &cat62.TrackMode3ACode{V: false, G: false, CH: false, Code: 0x0001}, // 0001
	}

	// Track 11: Coasting track
	track11 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 2},
		TrackNumber:            &cat62.TrackNumber{Number: 5555},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43210 * 128},
		TrackStatus: &cat62.TrackStatus{
			MON: false, SPI: false, SRC: cat62.SRC3DRadar, CNF: true, // Tentative
			SIM: false, TSE: false, TSB: false, FPC: false, AFF: false, STP: false, KOS: false,
			AMA: false, MD4: cat62.MD4NoInterrogation, ME: false, MI: false, MD5: cat62.MD5NoInterrogation,
			CST: true, PSR: true, SSR: true, MDS: false, ADS: false, SUC: false, AAC: false,
		},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(59.3293, 18.0686) // Stockholm
			return pos
		}(),
		SystemTrackUpdateAges: &cat62.SystemTrackUpdateAges{
			TrackAge: uint8Ptr(60), // 15 seconds (coasting)
			PSRAge:   uint8Ptr(80), // 20 seconds
			SSRAge:   uint8Ptr(80), // 20 seconds
		},
	}

	// Track 12: Extensive accuracy data
	track12 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 2},
		TrackNumber:            &cat62.TrackNumber{Number: 6666},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43211 * 128},
		TrackStatus:            &cat62.TrackStatus{MON: false, SRC: cat62.SRC3DRadar},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(47.3769, 8.5417) // Zurich
			return pos
		}(),
		TargetIdentification: &cat62.TargetIdentification{STI: cat62.STICallsignDownlinked, Callsign: "SWR1234 "},
		MeasuredFlightLevel:  func() *cat62.MeasuredFlightLevel { fl := &cat62.MeasuredFlightLevel{}; fl.SetFromFL(380); return fl }(),
		EstimatedAccuracies: &cat62.EstimatedAccuracies{
			APC: &struct{ X, Y uint16 }{X: 50, Y: 50},    // 25m position accuracy
			COV: int16Ptr(10),                            // Covariance
			APW: &struct{ Lat, Lon uint16 }{Lat: 5, Lon: 5},
			AGA: uint8Ptr(8),                             // 50 ft
			ABA: uint8Ptr(2),                             // 0.5 FL
			ATV: &struct{ X, Y uint8 }{X: 2, Y: 2},       // 0.5 m/s
			AA:  &struct{ X, Y uint8 }{X: 1, Y: 1},       // 0.25 m/s²
			ARC: uint8Ptr(4),                             // 25 fpm
		},
	}

	// Track 13: Minimum data (just mandatory fields)
	track13 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 1},
		TrackNumber:            &cat62.TrackNumber{Number: 1},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 128}, // 1 second after midnight
		TrackStatus:            &cat62.TrackStatus{},                     // All defaults
	}

	// Track 14: ADS-B source with various ages
	track14 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 10, SIC: 50},
		TrackNumber:            &cat62.TrackNumber{Number: 8888},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43212 * 128},
		TrackStatus: &cat62.TrackStatus{
			MON: false, SRC: cat62.SRCGNSS,
			ADS: true, // ADS-B update present
		},
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(35.6762, 139.6503) // Tokyo
			return pos
		}(),
		TargetIdentification: &cat62.TargetIdentification{STI: cat62.STICallsignDownlinked, Callsign: "JAL001  "},
		MeasuredFlightLevel:  func() *cat62.MeasuredFlightLevel { fl := &cat62.MeasuredFlightLevel{}; fl.SetFromFL(410); return fl }(),
		SystemTrackUpdateAges: &cat62.SystemTrackUpdateAges{
			TrackAge: uint8Ptr(4),
			ADSAge:   uint16Ptr(4),  // 1 second
			ESAge:    uint8Ptr(4),   // 1 second
			VDLAge:   uint8Ptr(255), // Max age
			UATAge:   uint8Ptr(100),
			LOPAge:   uint8Ptr(50),
			MLTAge:   uint8Ptr(20),
		},
	}

	// Track 15: Garbled Mode 3/A code
	track15 := &cat62.Track{
		DataSourceIdentifier:   &cat62.DataSourceIdentifier{SAC: 1, SIC: 2},
		TrackNumber:            &cat62.TrackNumber{Number: 9999},
		TimeOfTrackInformation: &cat62.TimeOfTrackInformation{Time: 43213 * 128},
		TrackStatus:            &cat62.TrackStatus{MON: false, SRC: cat62.SRC3DRadar, AAC: true},
		TrackMode3ACode:        &cat62.TrackMode3ACode{V: true, G: true, CH: false, Code: 0x0400}, // Garbled, not validated
		CalculatedPositionWGS84: func() *cat62.CalculatedPositionWGS84 {
			pos := &cat62.CalculatedPositionWGS84{}
			pos.SetFromDegrees(60.1699, 24.9384) // Helsinki
			return pos
		}(),
	}

	// Collect all tracks
	allTracks := []*cat62.Track{
		track1, track2, track3, track4, track5, track6, track7, track8,
		track9, track10, track11, track12, track13, track14, track15,
	}

	// Encode all tracks to records
	records := cat62.EncodeRecords(allTracks)
	blocks = append(blocks, testBlock{
		Category: cat62.Category,
		Records:  records,
	})

	return blocks
}


func buildPacket(payload []byte, srcPort uint16) []byte {
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       []byte{0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    []byte{192, 168, 1, 100},
		DstIP:    []byte{192, 168, 1, 200},
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(srcPort),
		DstPort: 8600, // Common ASTERIX port
	}
	udp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload))
	return buf.Bytes()
}
