// extract-test-data extracts ASTERIX payloads from pcap for use as test vectors
package main

import (
	"encoding/hex"
	"fmt"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <pcap-file>\n", os.Args[0])
		os.Exit(1)
	}

	handle, err := pcap.OpenOffline(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	// Collect unique blocks by category
	blocksByCategory := make(map[uint8][][]byte)
	seen := make(map[string]bool)

	for packet := range packetSource.Packets() {
		udpLayer := packet.Layer(layers.LayerTypeUDP)
		if udpLayer == nil {
			continue
		}
		udp, _ := udpLayer.(*layers.UDP)
		payload := udp.Payload
		if len(payload) < 3 {
			continue
		}

		// Parse blocks from payload
		offset := 0
		for offset < len(payload) {
			if offset+3 > len(payload) {
				break
			}
			cat := payload[offset]
			length := int(payload[offset+1])<<8 | int(payload[offset+2])
			if length < 3 || offset+length > len(payload) {
				break
			}

			blockData := payload[offset : offset+length]
			hexStr := hex.EncodeToString(blockData)

			// Only keep unique blocks, limit to 5 per category
			if !seen[hexStr] && len(blocksByCategory[cat]) < 5 {
				seen[hexStr] = true
				blocksByCategory[cat] = append(blocksByCategory[cat], blockData)
			}

			offset += length
		}
	}

	// Output as Go test data
	fmt.Println("// Test vectors extracted from sample.pcap")
	fmt.Println("// Format: category -> list of raw block bytes")
	fmt.Println("var testVectorsFromPcap = map[uint8][][]byte{")

	for cat, blocks := range blocksByCategory {
		fmt.Printf("\t%d: { // %s\n", cat, categoryName(cat))
		for i, block := range blocks {
			fmt.Printf("\t\t// Block %d: LEN=%d\n", i+1, len(block))
			// Print in chunks of 16 bytes for readability
			fmt.Printf("\t\t{")
			for j, b := range block {
				if j > 0 && j%16 == 0 {
					fmt.Printf("\n\t\t\t")
				}
				fmt.Printf("0x%02x, ", b)
			}
			fmt.Printf("},\n")
		}
		fmt.Printf("\t},\n")
	}
	fmt.Println("}")
}

func categoryName(cat uint8) string {
	names := map[uint8]string{
		1: "Monoradar Target Reports", 2: "Monoradar Service Messages",
		3: "Reserved", 4: "Safety Net Messages",
		34: "Monoradar Service Messages (Transmission)",
		48: "Monoradar Target Reports (Transmission)",
		62: "System Track Data", 63: "Sensor Status Messages",
		65: "SDPS Service Status Messages",
	}
	if name, ok := names[cat]; ok {
		return name
	}
	return fmt.Sprintf("Category %d", cat)
}
