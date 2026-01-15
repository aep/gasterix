.PHONY: build test fuzz clean genpcap

FUZZ_TESTS := FuzzDecode FuzzDecodeAll FuzzFSPEC FuzzSetFRN FuzzEncode \
              FuzzEncodeMultipleRecords FuzzRecordEncode FuzzEncodeEdgeCases FuzzClone

build:
	go build ./...

test:
	go test -v -count=1 ./...

fuzz:
	@for t in $(FUZZ_TESTS); do \
		echo "=== Fuzzing $$t ==="; \
		go test -fuzz="$$t$$" -fuzztime=10s ./block/ || exit 1; \
	done

clean:
	go clean ./...

genpcap:
	go run ./cmd/genpcap/main.go test.pcap
