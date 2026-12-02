//go:build windows && !router && amd64

package desktop

import (
	"testing"
	"unsafe"
)

func TestWindowsInputStructSizeAndKeyMap(t *testing.T) {
	if sz := unsafe.Sizeof(winInput{}); sz != 40 {
		t.Fatalf("winInput sizeof = %d, want 40", sz)
	}
	if sz := unsafe.Sizeof(winKeyInput{}); sz != 40 {
		t.Fatalf("winKeyInput sizeof = %d, want 40", sz)
	}
	if vk, ok := jsKeyToVK("", "KeyC"); !ok || vk != 'C' {
		t.Fatalf("KeyC vk=%#x ok=%v", vk, ok)
	}
	if vk, ok := jsKeyToVK("F11", ""); !ok || vk != 0x7A {
		t.Fatalf("F11 vk=%#x ok=%v", vk, ok)
	}
}
