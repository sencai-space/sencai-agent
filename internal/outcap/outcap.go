// Package outcap bounds how much of a subprocess's output the agent keeps.
//
// Everything a subprocess prints on behalf of the platform (an `exec`
// command, a runbook action) travels back to agent-gateway as ONE WebSocket
// frame, and the gateway refuses frames above its read limit by dropping the
// connection. Unbounded capture meant a chatty command (`find /`, `journalctl`
// without -n, a runaway loop) could not only exhaust the agent's memory but
// also take the agent off the gateway and lose the result it was reporting.
package outcap

import "fmt"

// Buffer is an io.Writer that keeps the first Limit bytes written to it and
// silently discards the rest (reporting success, so the writing process is
// never blocked or killed by a short write).
type Buffer struct {
	Limit     int
	buf       []byte
	truncated bool
}

// Write implements io.Writer.
func (b *Buffer) Write(p []byte) (int, error) {
	room := b.Limit - len(b.buf)
	if room <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	if len(p) > room {
		b.buf = append(b.buf, p[:room]...)
		b.truncated = true
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

// Truncated reports whether output was discarded.
func (b *Buffer) Truncated() bool { return b.truncated }

// String returns the kept output, followed by a marker line when output was
// discarded, so a reader of the result can tell it is incomplete.
func (b *Buffer) String() string {
	if !b.truncated {
		return string(b.buf)
	}
	return string(b.buf) + fmt.Sprintf("\n[output truncated: only the first %d bytes were kept]", b.Limit)
}
