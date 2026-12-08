package desktop

import (
	"encoding/binary"
	"errors"
	"fmt"

	"aethermesh/internal/protocol"
)

const (
	desktopBinaryMaxPayload = 16 << 20 // 16 MiB safety cap per video frame
)

var (
	desktopStreamMagic           = [4]byte{'A', 'E', 'D', 'V'}
	errHardwareStreamUnsupported = errors.New("hardware video stream unsupported on this platform")
)

// VideoFrame represents one encoded desktop frame carried over the zero-JSON binary stream.
type VideoFrame struct {
	Codec       byte
	Keyframe    bool
	Width       uint16
	Height      uint16
	Seq         uint32
	TimestampUS int64
	Payload     []byte
}

// HardwareStreamConfig configures a continuous push-driven hardware video encoder.
type HardwareStreamConfig struct {
	FPS         int
	MaxWidth    int
	Quality     int
	BitrateKbps int
	ShowCursor  bool
}

// HardwareVideoStream abstracts a continuous push-driven capture+encode pipeline (e.g., SCStream + VideoToolbox).
type HardwareVideoStream interface {
	Update(cfg HardwareStreamConfig) error
	RequestKeyframe()
	Close()
}

// EncodeBinaryFrame packs one VideoFrame into the compact 26-byte AEDV header + raw payload.
func EncodeBinaryFrame(f VideoFrame) []byte {
	out := make([]byte, protocol.DesktopStreamHeaderSize+len(f.Payload))
	copy(out[0:4], desktopStreamMagic[:])
	out[4] = f.Codec
	if f.Keyframe {
		out[5] = protocol.DesktopFlagKeyframe
	}
	binary.BigEndian.PutUint16(out[6:8], f.Width)
	binary.BigEndian.PutUint16(out[8:10], f.Height)
	binary.BigEndian.PutUint32(out[10:14], f.Seq)
	binary.BigEndian.PutUint64(out[14:22], uint64(f.TimestampUS))
	binary.BigEndian.PutUint32(out[22:26], uint32(len(f.Payload)))
	copy(out[26:], f.Payload)
	return out
}

// DecodeBinaryFrameHeader validates and unpacks a 26-byte AEDV frame header.
func DecodeBinaryFrameHeader(hdr []byte) (codec byte, keyframe bool, width, height uint16, seq uint32, tsUS int64, payloadLen uint32, err error) {
	if len(hdr) < protocol.DesktopStreamHeaderSize {
		return 0, false, 0, 0, 0, 0, 0, errors.New("short AEDV header")
	}
	if hdr[0] != desktopStreamMagic[0] || hdr[1] != desktopStreamMagic[1] || hdr[2] != desktopStreamMagic[2] || hdr[3] != desktopStreamMagic[3] {
		return 0, false, 0, 0, 0, 0, 0, fmt.Errorf("invalid AEDV magic: %q", string(hdr[0:4]))
	}
	codec = hdr[4]
	if codec != protocol.DesktopCodecH264 && codec != protocol.DesktopCodecJPEG {
		return 0, false, 0, 0, 0, 0, 0, fmt.Errorf("unsupported AEDV codec: %d", codec)
	}
	keyframe = (hdr[5] & protocol.DesktopFlagKeyframe) != 0
	width = binary.BigEndian.Uint16(hdr[6:8])
	height = binary.BigEndian.Uint16(hdr[8:10])
	seq = binary.BigEndian.Uint32(hdr[10:14])
	tsUS = int64(binary.BigEndian.Uint64(hdr[14:22]))
	payloadLen = binary.BigEndian.Uint32(hdr[22:26])
	if payloadLen == 0 || payloadLen > desktopBinaryMaxPayload {
		return 0, false, 0, 0, 0, 0, 0, fmt.Errorf("invalid AEDV payload length: %d", payloadLen)
	}
	return codec, keyframe, width, height, seq, tsUS, payloadLen, nil
}

// computeTargetBitrateKbps selects an optimal H.264 target bitrate for gaming motion.
func computeTargetBitrateKbps(maxWidth, fps, quality, explicitKbps int) int {
	if explicitKbps > 0 {
		if explicitKbps < 1000 {
			return 1000
		}
		if explicitKbps > 40000 {
			return 40000
		}
		return explicitKbps
	}
	// Base Mbps scaled by pixel count & framerate:
	// 1280p@60 -> ~6-10 Mbps, 1920p@60 -> ~10-16 Mbps, 2560p@60 -> ~16-24 Mbps.
	base := 6000
	switch {
	case maxWidth >= 2200:
		base = 16000
	case maxWidth >= 1600:
		base = 11000
	case maxWidth >= 1200:
		base = 7000
	default:
		base = 4500
	}
	if fps > 60 {
		base = base * 13 / 10
	} else if fps < 30 {
		base = base * 7 / 10
	}
	// Quality knob (20..95) adjusts bitrate around 72 baseline.
	if quality > 0 {
		base = base * (50 + quality) / 122
	}
	if base < 2000 {
		base = 2000
	}
	if base > 35000 {
		base = 35000
	}
	return base
}
