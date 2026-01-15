package cat62

// VehicleFleetType represents the vehicle fleet/type identification.
type VehicleFleetType uint8

const (
	VFIUnknown            VehicleFleetType = 0  // Unknown type of vehicle
	VFIATCMaintenance     VehicleFleetType = 1  // ATC equipment maintenance
	VFIAirportMaintenance VehicleFleetType = 2  // Airport maintenance
	VFIFire               VehicleFleetType = 3  // Fire
	VFIBirdScarer         VehicleFleetType = 4  // Bird scarer
	VFISnowPlough         VehicleFleetType = 5  // Snow plough
	VFIRunwaySweeper      VehicleFleetType = 6  // Runway sweeper
	VFIEmergency          VehicleFleetType = 7  // Emergency
	VFIPolice             VehicleFleetType = 8  // Police
	VFIBus                VehicleFleetType = 9  // Bus
	VFITug                VehicleFleetType = 10 // Tug (push/tow)
	VFIGrassCutter        VehicleFleetType = 11 // Grass cutter
	VFIFuel               VehicleFleetType = 12 // Fuel
	VFIBaggage            VehicleFleetType = 13 // Baggage
	VFICatering           VehicleFleetType = 14 // Catering
	VFIAircraftMaintenance VehicleFleetType = 15 // Aircraft maintenance
	VFIFlyco              VehicleFleetType = 16 // Flyco (follow me)
)

// VehicleFleetIdentification represents I062/300 - Vehicle Fleet Identification.
// Vehicle fleet/type identification.
// Format: 1-octet fixed length
type VehicleFleetIdentification struct {
	VFI VehicleFleetType
}

// DecodeVehicleFleetIdentification decodes I062/300 from bytes.
func DecodeVehicleFleetIdentification(data []byte) (*VehicleFleetIdentification, error) {
	if len(data) < 1 {
		return nil, ErrDataTooShort
	}
	return &VehicleFleetIdentification{
		VFI: VehicleFleetType(data[0]),
	}, nil
}

// Encode encodes I062/300 to bytes.
func (v *VehicleFleetIdentification) Encode() []byte {
	return []byte{byte(v.VFI)}
}

// Len returns the encoded length.
func (v *VehicleFleetIdentification) Len() int {
	return 1
}

// String returns a human-readable description of the vehicle type.
func (v VehicleFleetType) String() string {
	names := map[VehicleFleetType]string{
		VFIUnknown:            "Unknown",
		VFIATCMaintenance:     "ATC Equipment Maintenance",
		VFIAirportMaintenance: "Airport Maintenance",
		VFIFire:               "Fire",
		VFIBirdScarer:         "Bird Scarer",
		VFISnowPlough:         "Snow Plough",
		VFIRunwaySweeper:      "Runway Sweeper",
		VFIEmergency:          "Emergency",
		VFIPolice:             "Police",
		VFIBus:                "Bus",
		VFITug:                "Tug (Push/Tow)",
		VFIGrassCutter:        "Grass Cutter",
		VFIFuel:               "Fuel",
		VFIBaggage:            "Baggage",
		VFICatering:           "Catering",
		VFIAircraftMaintenance: "Aircraft Maintenance",
		VFIFlyco:              "Flyco (Follow Me)",
	}
	if name, ok := names[v]; ok {
		return name
	}
	return "Unknown"
}
