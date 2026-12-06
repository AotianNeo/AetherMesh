//go:build !router

package executor

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

// decodeOutput ensures command output is valid UTF-8. On Windows, cmd.exe and
// legacy console tools frequently emit GB18030/GBK; if raw bytes are not valid
// UTF-8, convert them from GB18030 cleanly.
func decodeOutput(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(raw) {
		return string(raw)
	}
	decoded, _, err := transform.Bytes(simplifiedchinese.GB18030.NewDecoder(), raw)
	if err != nil {
		return strings.ToValidUTF8(string(raw), "\uFFFD")
	}
	return string(decoded)
}
