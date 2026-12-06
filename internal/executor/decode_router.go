//go:build router

package executor

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// decodeOutput on OpenWrt/Linux routers assumes UTF-8 without embedding the ~1MB GB18030 table.
func decodeOutput(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(raw) {
		return string(raw)
	}
	return strings.ToValidUTF8(string(raw), "\uFFFD")
}
