package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	maxBinaryFieldLen = 512
	maxBinaryViaHops  = 32
)

// BinaryMeshFrame represents a compact routable Mesh packet encoded with the
// 0xAE 0x01 wire magic without JSON or Base64 overhead.
type BinaryMeshFrame struct {
	Flags    byte
	TTL      uint8
	Src      string
	Dst      string
	KeyID    string
	PacketID string
	Via      []string
	Payload  []byte
}

// IsBinaryFrame reports whether frame begins with the compact binary Mesh magic (0xAE 0x01).
func IsBinaryFrame(frame []byte) bool {
	return len(frame) >= 2 && frame[0] == BinaryMagic0 && frame[1] == BinaryMagic1
}

func appendBinaryString(dst []byte, s string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func readBinaryString(src []byte, off int) (string, int, error) {
	if off >= len(src) {
		return "", off, errors.New("unexpected end of binary frame")
	}
	n, consumed := binary.Uvarint(src[off:])
	if consumed <= 0 {
		return "", off, errors.New("invalid binary string length varint")
	}
	off += consumed
	if n > maxBinaryFieldLen {
		return "", off, fmt.Errorf("binary string length %d exceeds max %d", n, maxBinaryFieldLen)
	}
	if int(n) > len(src)-off {
		return "", off, errors.New("truncated binary string field")
	}
	s := string(src[off : off+int(n)])
	return s, off + int(n), nil
}

func uvarintLen(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}

// MeshBinaryHeaderLen returns the exact encoded byte length of f excluding Payload.
func MeshBinaryHeaderLen(f BinaryMeshFrame) int {
	n := 4 // magic(2) + flags(1) + ttl(1)
	n += uvarintLen(uint64(len(f.Src))) + len(f.Src)
	n += uvarintLen(uint64(len(f.Dst))) + len(f.Dst)
	n += uvarintLen(uint64(len(f.KeyID))) + len(f.KeyID)
	n += uvarintLen(uint64(len(f.PacketID))) + len(f.PacketID)
	n += uvarintLen(uint64(len(f.Via)))
	for _, v := range f.Via {
		n += uvarintLen(uint64(len(v))) + len(v)
	}
	return n
}

// AppendMeshBinaryHeader appends the binary header [0xAE][0x01][flags][ttl][src][dst][keyID][pktID][vias]
// onto dst, leaving the caller free to append rawAEADBytes directly afterward.
func AppendMeshBinaryHeader(dst []byte, f BinaryMeshFrame) ([]byte, error) {
	if len(f.Src) > maxBinaryFieldLen || len(f.Dst) > maxBinaryFieldLen ||
		len(f.KeyID) > maxBinaryFieldLen || len(f.PacketID) > maxBinaryFieldLen {
		return nil, errors.New("binary frame header field exceeds max length")
	}
	if len(f.Via) > maxBinaryViaHops {
		return nil, fmt.Errorf("binary frame via count %d exceeds max %d", len(f.Via), maxBinaryViaHops)
	}
	for _, v := range f.Via {
		if len(v) > maxBinaryFieldLen {
			return nil, errors.New("binary frame via field exceeds max length")
		}
	}
	dst = append(dst, BinaryMagic0, BinaryMagic1, f.Flags, f.TTL)
	dst = appendBinaryString(dst, f.Src)
	dst = appendBinaryString(dst, f.Dst)
	dst = appendBinaryString(dst, f.KeyID)
	dst = appendBinaryString(dst, f.PacketID)
	dst = binary.AppendUvarint(dst, uint64(len(f.Via)))
	for _, v := range f.Via {
		dst = appendBinaryString(dst, v)
	}
	return dst, nil
}

// EncodeMeshBinaryFrame encodes a complete BinaryMeshFrame into a single wire slice.
func EncodeMeshBinaryFrame(f BinaryMeshFrame) ([]byte, error) {
	hdrLen := MeshBinaryHeaderLen(f)
	out := make([]byte, 0, hdrLen+len(f.Payload))
	var err error
	out, err = AppendMeshBinaryHeader(out, f)
	if err != nil {
		return nil, err
	}
	out = append(out, f.Payload...)
	return out, nil
}

// DecodeMeshBinaryFrame decodes a compact binary Mesh frame.
// The returned Payload aliases frame[off:] without copying.
func DecodeMeshBinaryFrame(frame []byte) (BinaryMeshFrame, error) {
	var f BinaryMeshFrame
	if len(frame) < 4 || frame[0] != BinaryMagic0 || frame[1] != BinaryMagic1 {
		return f, errors.New("invalid binary mesh frame magic")
	}
	f.Flags = frame[2]
	f.TTL = frame[3]
	off := 4

	var err error
	if f.Src, off, err = readBinaryString(frame, off); err != nil {
		return f, err
	}
	if f.Dst, off, err = readBinaryString(frame, off); err != nil {
		return f, err
	}
	if f.KeyID, off, err = readBinaryString(frame, off); err != nil {
		return f, err
	}
	if f.PacketID, off, err = readBinaryString(frame, off); err != nil {
		return f, err
	}
	if off >= len(frame) {
		return f, errors.New("missing via count in binary frame")
	}
	viaCount, consumed := binary.Uvarint(frame[off:])
	if consumed <= 0 {
		return f, errors.New("invalid binary via count")
	}
	off += consumed
	if viaCount > maxBinaryViaHops {
		return f, fmt.Errorf("binary via count %d exceeds max %d", viaCount, maxBinaryViaHops)
	}
	if viaCount > 0 {
		f.Via = make([]string, 0, int(viaCount))
		for i := uint64(0); i < viaCount; i++ {
			var v string
			v, off, err = readBinaryString(frame, off)
			if err != nil {
				return f, err
			}
			f.Via = append(f.Via, v)
		}
	}
	f.Payload = frame[off:]
	return f, nil
}

// AppendBinaryTCPData encodes a compact data-plane TCP chunk: [subType 1B][streamID][seq 8B][rawBytes].
func AppendBinaryTCPData(dst []byte, streamID string, seq uint64, raw []byte) []byte {
	dst = append(dst, BinarySubTCPData)
	dst = appendBinaryString(dst, streamID)
	dst = binary.BigEndian.AppendUint64(dst, seq)
	return append(dst, raw...)
}

// AppendBinaryTCPAck encodes a compact data-plane TCP cumulative ACK: [subType 1B][streamID][ackSeq 8B].
func AppendBinaryTCPAck(dst []byte, streamID string, ackSeq uint64) []byte {
	dst = append(dst, BinarySubTCPAck)
	dst = appendBinaryString(dst, streamID)
	return binary.BigEndian.AppendUint64(dst, ackSeq)
}

// AppendBinaryTCPClose encodes a compact data-plane TCP close marker: [subType 1B][streamID][finalSeq 8B][errBytes].
func AppendBinaryTCPClose(dst []byte, streamID string, finalSeq uint64, errMsg string) []byte {
	dst = append(dst, BinarySubTCPClose)
	dst = appendBinaryString(dst, streamID)
	dst = binary.BigEndian.AppendUint64(dst, finalSeq)
	return append(dst, errMsg...)
}

// AppendBinaryMeshIP encodes a compact data-plane IPv4 overlay packet: [subType 1B][rawIPv4Bytes].
func AppendBinaryMeshIP(dst []byte, rawIPv4 []byte) []byte {
	dst = append(dst, BinarySubMeshIP)
	return append(dst, rawIPv4...)
}

// DecodeBinaryDataPayload decodes a compact inner data-plane payload.
// The returned payload slice aliases plain without copying.
func DecodeBinaryDataPayload(plain []byte) (subType byte, streamID string, seq uint64, payload []byte, err error) {
	if len(plain) < 1 {
		return 0, "", 0, nil, errors.New("empty binary data payload")
	}
	subType = plain[0]
	switch subType {
	case BinarySubTCPData, BinarySubTCPAck, BinarySubTCPClose:
		var off int
		streamID, off, err = readBinaryString(plain, 1)
		if err != nil {
			return 0, "", 0, nil, err
		}
		if off+8 > len(plain) {
			return 0, "", 0, nil, errors.New("truncated binary tcp sequence")
		}
		seq = binary.BigEndian.Uint64(plain[off : off+8])
		off += 8
		if subType == BinarySubTCPAck && off != len(plain) {
			return 0, "", 0, nil, errors.New("unexpected trailing bytes in binary tcp ack")
		}
		return subType, streamID, seq, plain[off:], nil
	case BinarySubMeshIP:
		return subType, "", 0, plain[1:], nil
	default:
		return 0, "", 0, nil, fmt.Errorf("unknown binary data subtype: %#x", subType)
	}
}
