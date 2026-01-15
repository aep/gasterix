// genpcap generates a pcap file with various ASTERIX test data
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/aep/gasterix/block"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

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
	for i, block := range blocks {
		payload, err := block.Encode()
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

func generateTestBlocks() []*block.DataBlock {
	var blocks []*block.DataBlock

	// Category 48 - Monoradar Target Reports
	blocks = append(blocks, &block.DataBlock{
		Category: 48,
		Records: []block.Record{
			{FSPEC: []byte{0xFF, 0xFF, 0x02}, Data: makeData(50)},
		},
	})
	blocks = append(blocks, &block.DataBlock{
		Category: 48,
		Records: []block.Record{
			{FSPEC: []byte{0x80}, Data: makeData(10)},
			{FSPEC: []byte{0xC0}, Data: makeData(15)},
		},
	})

	// Category 34 - Monoradar Service Messages
	blocks = append(blocks, &block.DataBlock{
		Category: 34,
		Records: []block.Record{
			{FSPEC: []byte{0xF4}, Data: makeData(12)},
		},
	})

	// Category 62 - System Track Data
	blocks = append(blocks, &block.DataBlock{
		Category: 62,
		Records: []block.Record{
			{FSPEC: []byte{0x97, 0x5D, 0x20}, Data: makeData(35)},
		},
	})
	blocks = append(blocks, &block.DataBlock{
		Category: 62,
		Records: []block.Record{
			{FSPEC: []byte{0xFF, 0xFF, 0xFF, 0x80}, Data: makeData(100)},
		},
	})

	// Category 65 - SDPS Service Status
	blocks = append(blocks, &block.DataBlock{
		Category: 65,
		Records: []block.Record{
			{FSPEC: []byte{0xF4}, Data: makeData(8)},
		},
	})

	// Category 63 - Sensor Status
	blocks = append(blocks, &block.DataBlock{
		Category: 63,
		Records: []block.Record{
			{FSPEC: []byte{0xB8}, Data: makeData(8)},
		},
	})

	// Category 21 - ADS-B
	blocks = append(blocks, &block.DataBlock{
		Category: 21,
		Records: []block.Record{
			{FSPEC: []byte{0xFF, 0xFF, 0x80}, Data: makeData(60)},
		},
	})

	// Category 4 - Safety Net
	blocks = append(blocks, &block.DataBlock{
		Category: 4,
		Records: []block.Record{
			{FSPEC: []byte{0xF2}, Data: makeData(10)},
		},
	})

	// Category 0 - Computer System Status
	blocks = append(blocks, &block.DataBlock{
		Category: 0,
		Records: []block.Record{
			{FSPEC: []byte{0xF0}, Data: makeData(25)},
		},
	})

	// Edge cases
	// Minimal block - header only
	blocks = append(blocks, &block.DataBlock{
		Category: 1,
		Records:  []block.Record{},
	})

	// Single FSPEC byte with no data
	blocks = append(blocks, &block.DataBlock{
		Category: 2,
		Records: []block.Record{
			{FSPEC: []byte{0x00}, Data: []byte{}},
		},
	})

	// Maximum FSPEC extension (5 bytes)
	blocks = append(blocks, &block.DataBlock{
		Category: 3,
		Records: []block.Record{
			{FSPEC: []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x80}, Data: makeData(200)},
		},
	})

	// Multiple records with different FSPEC lengths
	blocks = append(blocks, &block.DataBlock{
		Category: 48,
		Records: []block.Record{
			{FSPEC: []byte{0x80}, Data: makeData(5)},
			{FSPEC: []byte{0xFF, 0x80}, Data: makeData(20)},
			{FSPEC: []byte{0x01, 0x01, 0x80}, Data: makeData(10)},
		},
	})

	// Large data block
	blocks = append(blocks, &block.DataBlock{
		Category: 48,
		Records: []block.Record{
			{FSPEC: []byte{0xFF, 0x80}, Data: makeData(1000)},
		},
	})

	// All FRNs set in first byte
	blocks = append(blocks, &block.DataBlock{
		Category: 34,
		Records: []block.Record{
			{FSPEC: []byte{0xFE}, Data: makeData(30)},
		},
	})

	// Category 255 (max)
	blocks = append(blocks, &block.DataBlock{
		Category: 255,
		Records: []block.Record{
			{FSPEC: []byte{0x80}, Data: makeData(10)},
		},
	})

	return blocks
}

func makeData(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i * 17 % 256) // Pseudo-random pattern
	}
	return data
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
