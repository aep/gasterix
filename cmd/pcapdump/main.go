// pcapdump reads a pcap file and decodes ASTERIX data blocks
package main

import (
	"fmt"
	"os"

	"github.com/aep/gasterix"
	"github.com/aep/gasterix/block"
	"github.com/aep/gasterix/cat62"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <pcap-file>\n", os.Args[0])
		os.Exit(1)
	}

	filename := os.Args[1]

	handle, err := pcap.OpenOffline(filename)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening pcap: %v\n", err)
		os.Exit(1)
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	packetNum := 0
	totalBlocks := 0
	categoryCount := make(map[uint8]int)

	for packet := range packetSource.Packets() {
		packetNum++

		// Extract UDP layer
		udpLayer := packet.Layer(layers.LayerTypeUDP)
		if udpLayer == nil {
			continue
		}
		udp, _ := udpLayer.(*layers.UDP)

		payload := udp.Payload
		if len(payload) == 0 {
			continue
		}

		// Decode ASTERIX blocks from the UDP payload
		rawBlocks, err := block.DecodeAll(payload)
		if err != nil {
			fmt.Printf("Packet #%d: Error decoding ASTERIX: %v\n", packetNum, err)
			continue
		}

		for _, rawBlk := range rawBlocks {
			totalBlocks++
			categoryCount[rawBlk.Category]++

			fmt.Printf("Packet #%d, Block: CAT %03d (%s)\n",
				packetNum, rawBlk.Category, block.CategoryName(rawBlk.Category))
			fmt.Printf("  Data length: %d bytes\n", len(rawBlk.Data))

			// Decode category-specific records
			switch rawBlk.Category {
			case cat62.Category:
				tracks, err := cat62.DecodeBlock(rawBlk)
				if err != nil {
					fmt.Printf("  Error decoding CAT 62: %v\n", err)
				} else {
					fmt.Printf("  Records: %d tracks\n", len(tracks))
					for i, track := range tracks {
						fmt.Printf("  Track #%d:\n", i+1)
						if track.DataSourceIdentifier != nil {
							fmt.Printf("    SAC/SIC: %d/%d\n", track.DataSourceIdentifier.SAC, track.DataSourceIdentifier.SIC)
						}
						if track.TrackNumber != nil {
							fmt.Printf("    Track Number: %d\n", track.TrackNumber.Number)
						}
						if track.TimeOfTrackInformation != nil {
							fmt.Printf("    Time: %.3f s\n", track.TimeOfTrackInformation.Seconds())
						}
						if track.CalculatedPositionWGS84 != nil {
							fmt.Printf("    Position: %.6f, %.6f\n",
								track.CalculatedPositionWGS84.LatitudeDegrees(),
								track.CalculatedPositionWGS84.LongitudeDegrees())
						}
						if track.TargetIdentification != nil {
							fmt.Printf("    Callsign: %s\n", track.TargetIdentification.Callsign)
						}
						if track.TrackMode3ACode != nil {
							fmt.Printf("    Squawk: %s\n", track.TrackMode3ACode.OctalString())
						}
					}
				}
			default:
				// For other categories, just show raw data info
				fmt.Printf("  (Category-specific decoding not implemented)\n")
			}
			fmt.Println()
		}
	}

	fmt.Printf("\n=== Summary ===\n")
	fmt.Printf("Total packets: %d\n", packetNum)
	fmt.Printf("Total ASTERIX blocks: %d\n", totalBlocks)
	fmt.Printf("Categories found:\n")
	for cat, count := range categoryCount {
		fmt.Printf("  CAT %03d: %d blocks - %s\n", cat, count, block.CategoryName(cat))
	}

	// Also demonstrate using top-level gasterix package
	_ = gasterix.Decode // Reference to show it compiles
}
