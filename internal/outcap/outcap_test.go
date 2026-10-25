package outcap

import (
	"strings"
	"testing"
)

func TestBuffer_KeepsEverythingBelowTheLimit(t *testing.T) {
	b := &Buffer{Limit: 10}
	n, err := b.Write([]byte("hello"))
	if n != 5 || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if b.Truncated() || b.String() != "hello" {
		t.Fatalf("got %q truncated=%v", b.String(), b.Truncated())
	}
}

func TestBuffer_TruncatesAtTheLimitAndSaysSo(t *testing.T) {
	b := &Buffer{Limit: 8}
	for _, chunk := range []string{"abcde", "fghij", "klmno"} {
		n, err := b.Write([]byte(chunk))
		if n != len(chunk) || err != nil {
			t.Fatalf("Write(%q) = %d, %v — a short write would kill the child process", chunk, n, err)
		}
	}
	if !b.Truncated() {
		t.Fatal("expected truncation")
	}
	s := b.String()
	if !strings.HasPrefix(s, "abcdefgh\n[output truncated") {
		t.Fatalf("got %q", s)
	}
	if strings.Contains(s, "ijkl") {
		t.Fatalf("data beyond the limit leaked: %q", s)
	}
}

func TestBuffer_ExactlyAtTheLimitIsNotTruncated(t *testing.T) {
	b := &Buffer{Limit: 4}
	_, _ = b.Write([]byte("abcd"))
	if b.Truncated() || b.String() != "abcd" {
		t.Fatalf("got %q truncated=%v", b.String(), b.Truncated())
	}
	_, _ = b.Write([]byte("e"))
	if !b.Truncated() {
		t.Fatal("one more byte must truncate")
	}
}
