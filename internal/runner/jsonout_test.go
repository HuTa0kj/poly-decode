package runner

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDisplayShort(t *testing.T) {
	if got := display([]byte("Hello")); got != "Hello" {
		t.Errorf("display = %q, want unchanged", got)
	}
	// Exactly at the limit there is no marker either.
	exact := strings.Repeat("a", maxDisplay)
	if got := display([]byte(exact)); got != exact {
		t.Errorf("display at limit = %d chars, want unchanged", len(got))
	}
}

func TestDisplayTruncates(t *testing.T) {
	long := strings.Repeat("a", maxDisplay+1000)
	got := display([]byte(long))
	if !strings.HasPrefix(got, strings.Repeat("a", maxDisplay)) {
		t.Error("display does not keep the first maxDisplay bytes")
	}
	want := "… [truncated, showing 1024 of 2024 bytes, full content via --json]"
	if !strings.HasSuffix(got, want) {
		t.Errorf("display suffix = %q, want %q", got[len(got)-60:], want)
	}
}

func TestDisplayRuneBoundary(t *testing.T) {
	// A cut inside a multi-byte rune must not produce invalid UTF-8.
	// 341 runes of 你 are 1023 bytes, so the cut lands inside rune 342.
	long := strings.Repeat("你", 600)
	got := display([]byte(long))
	if !utf8.ValidString(got) {
		t.Fatal("display produced invalid UTF-8 at the cut")
	}
	if !strings.HasPrefix(got, strings.Repeat("你", 341)) {
		t.Errorf("display cut %q does not end on a rune boundary", got[:40])
	}
}
