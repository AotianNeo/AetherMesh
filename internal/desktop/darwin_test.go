//go:build darwin && !router && !ios

package desktop

import (
	"testing"
	"unicode/utf16"
)

func TestDarwinKeyMapAndTextChunking(t *testing.T) {
	vk, needsShift, ok := darwinResolveKey("c", "KeyC")
	if !ok || vk != 0x08 || needsShift {
		t.Fatalf("unexpected KeyC resolution: vk=%#x shift=%v ok=%v", vk, needsShift, ok)
	}
	vk, needsShift, ok = darwinResolveKey("?", "")
	if !ok || vk != 0x2C || !needsShift {
		t.Fatalf("unexpected '?' resolution: vk=%#x shift=%v ok=%v", vk, needsShift, ok)
	}
	vk, _, ok = darwinResolveKey("", "Space")
	if !ok || vk != 0x31 {
		t.Fatalf("unexpected Space resolution: vk=%#x ok=%v", vk, ok)
	}

	// Verify UTF-16 chunking keeps surrogate pairs intact and preserves newlines/tabs.
	sample := "你好世界🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐\n\tOK"
	pieces := splitDarwinText(sample)
	var roundTrip []rune
	for _, p := range pieces {
		if p.isSpecial {
			switch p.specialVK {
			case 0x24:
				roundTrip = append(roundTrip, '\n')
			case 0x30:
				roundTrip = append(roundTrip, '\t')
			}
			continue
		}
		if len(p.u16) > 16 {
			t.Fatalf("UTF-16 chunk exceeded 16 units: %d", len(p.u16))
		}
		// Must never end with an unpaired high surrogate.
		last := p.u16[len(p.u16)-1]
		if last >= 0xD800 && last <= 0xDBFF {
			t.Fatalf("chunk split inside surrogate pair: %v", p.u16)
		}
		roundTrip = append(roundTrip, utf16.Decode(p.u16)...)
	}
	if string(roundTrip) != sample {
		t.Fatalf("round-trip text mismatch: got %q want %q", string(roundTrip), sample)
	}

	if got := darwinScrollLines(120); got != -4 {
		t.Fatalf("darwinScrollLines(120) = %d, want -4", got)
	}
	if got := darwinScrollLines(-10); got != 1 {
		t.Fatalf("darwinScrollLines(-10) = %d, want 1", got)
	}
}
