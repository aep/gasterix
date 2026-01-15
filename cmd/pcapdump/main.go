// pcapdump reads a pcap file and decodes ASTERIX data blocks
package main

import (
	"fmt"
	"os"

	"github.com/aep/gasterix/block"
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
		blocks, err := block.DecodeAll(payload)
		if err != nil {
			fmt.Printf("Packet #%d: Error decoding ASTERIX: %v\n", packetNum, err)
			continue
		}

		for _, blk := range blocks {
			totalBlocks++
			categoryCount[blk.Category]++

			fmt.Printf("Packet #%d, Block: CAT %03d (%s)\n",
				packetNum, blk.Category, block.CategoryName(blk.Category))
			fmt.Printf("  Length: %d bytes\n", blk.Length())
			fmt.Printf("  Records: %d\n", len(blk.Records))

			for i, rec := range blk.Records {
				fmt.Printf("  Record #%d: FSPEC=%x, FRNs=%v\n",
					i+1, rec.FSPEC, rec.FRNs())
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
}
