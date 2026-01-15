package block

import "fmt"

// CategoryName returns the human-readable name for an ASTERIX category.
func CategoryName(cat uint8) string {
	names := map[uint8]string{
		0:   "Computer System Status",
		1:   "Monoradar Target Reports",
		2:   "Monoradar Service Messages",
		3:   "Reserved",
		4:   "Safety Net Messages",
		7:   "AIS Messages",
		8:   "Monoradar Derived Weather Information",
		9:   "Multiradar ARTAS Track Data",
		10:  "Monoradar Target Reports (Surface Movement)",
		17:  "Mode S Enhanced Surveillance",
		18:  "Mode S DAPS",
		19:  "Multilateration Target Reports",
		20:  "Multilateration Service Messages",
		21:  "ADS-B Target Reports",
		23:  "CNS/ATM Ground Station Service Messages",
		30:  "Sensor Service Messages",
		31:  "Sensor Status Messages",
		32:  "Miniflux",
		34:  "Monoradar Service Messages (Transmission)",
		48:  "Monoradar Target Reports (Transmission)",
		62:  "System Track Data (SDPS)",
		63:  "Sensor Status Messages",
		65:  "SDPS Service Status Messages",
		240: "Weather Data",
		241: "Surface Movement Data",
		242: "Network Monitor Messages",
		247: "Near-term Conflict Detection",
		252: "Flight Plan Data",
	}
	if name, ok := names[cat]; ok {
		return name
	}
	return fmt.Sprintf("Unknown Category %d", cat)
}
