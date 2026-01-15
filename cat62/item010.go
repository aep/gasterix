package cat62

import "encoding/binary"

// DataSourceIdentifier represents I062/010 - Data Source Identifier.
// Identification of the system sending the data.
// Format: 2-octet fixed length
type DataSourceIdentifier struct {
	SAC uint8 // System Area Code
	SIC uint8 // System Identification Code
}

// DecodeDataSourceIdentifier decodes I062/010 from bytes.
func DecodeDataSourceIdentifier(data []byte) (*DataSourceIdentifier, error) {
	if len(data) < 2 {
		return nil, ErrDataTooShort
	}
	return &DataSourceIdentifier{
		SAC: data[0],
		SIC: data[1],
	}, nil
}

// Encode encodes I062/010 to bytes.
func (d *DataSourceIdentifier) Encode() []byte {
	return []byte{d.SAC, d.SIC}
}

// Len returns the encoded length.
func (d *DataSourceIdentifier) Len() int {
	return 2
}

// ServiceIdentification represents I062/015 - Service Identification.
// Identification of the service provided to one or more users.
// Format: 1-octet fixed length
type ServiceIdentification struct {
	ServiceID uint8
}

// DecodeServiceIdentification decodes I062/015 from bytes.
func DecodeServiceIdentification(data []byte) (*ServiceIdentification, error) {
	if len(data) < 1 {
		return nil, ErrDataTooShort
	}
	return &ServiceIdentification{
		ServiceID: data[0],
	}, nil
}

// Encode encodes I062/015 to bytes.
func (s *ServiceIdentification) Encode() []byte {
	return []byte{s.ServiceID}
}

// Len returns the encoded length.
func (s *ServiceIdentification) Len() int {
	return 1
}

// TrackNumber represents I062/040 - Track Number.
// Identification of a track.
// Format: 2-octet fixed length
type TrackNumber struct {
	Number uint16
}

// DecodeTrackNumber decodes I062/040 from bytes.
func DecodeTrackNumber(data []byte) (*TrackNumber, error) {
	if len(data) < 2 {
		return nil, ErrDataTooShort
	}
	return &TrackNumber{
		Number: binary.BigEndian.Uint16(data[:2]),
	}, nil
}

// Encode encodes I062/040 to bytes.
func (t *TrackNumber) Encode() []byte {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, t.Number)
	return buf
}

// Len returns the encoded length.
func (t *TrackNumber) Len() int {
	return 2
}
