package patchv2

import (
	"bytes"
	"strings"
	"sync"
	"unicode/utf8"
)

// tailBuffer keeps the LAST max bytes written to it (apt's useful lines are at the end) and
// counts the "Setting up" lines, which is the progress of an install.
type tailBuffer struct {
	mu      sync.Mutex
	max     int
	buf     []byte
	total   int64
	partial []byte
	setups  int
}

func newTail(max int) *tailBuffer { return &tailBuffer{max: max} }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total += int64(len(p))
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2*t.max {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.max:]...)
	}
	// Count lines without keeping more than one unfinished line.
	data := append(t.partial, p...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		if bytes.HasPrefix(data[:i], []byte("Setting up ")) {
			t.setups++
		}
		data = data[i+1:]
	}
	if len(data) > 4096 {
		data = data[len(data)-4096:]
	}
	t.partial = append([]byte(nil), data...)
	return len(p), nil
}

// Setups is the number of "Setting up <package>" lines seen so far.
func (t *tailBuffer) Setups() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.setups
}

// Excerpt returns the retained tail made safe for a JSON message: valid UTF-8, no control
// characters other than newline and tab (apt progress uses carriage returns and escapes),
// and the flag that older output was dropped.
func (t *tailBuffer) Excerpt() (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.buf
	truncated := t.total > int64(len(b))
	if len(b) > t.max {
		b = b[len(b)-t.max:]
		truncated = true
	}
	return sanitize(string(b)), truncated
}

func sanitize(s string) string {
	s = strings.ToValidUTF8(s, "?")
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			sb.WriteRune(r)
		case r == '\r':
			sb.WriteByte('\n')
		case r < 0x20 || r == 0x7f || r == utf8.RuneError:
			sb.WriteByte(' ')
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}
