//go:build linux

package shell

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestPTYRoundTripAndSize(t *testing.T) {
	p, err := OpenPTY()
	if err != nil {
		t.Skipf("no pty here: %v", err)
	}
	defer p.Close()
	if !strings.HasPrefix(p.Path, "/dev/pts/") {
		t.Fatalf("path %q", p.Path)
	}
	if err := p.SetSize(120, 40); err != nil {
		t.Fatal(err)
	}
	// slave -> master
	if _, err := p.Slave.WriteString("hello\n"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = p.Master.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := p.Master.Read(buf)
	if err != nil || !bytes.Contains(buf[:n], []byte("hello")) {
		t.Fatalf("%q %v", buf[:n], err)
	}
	// the master sees the hang-up (EIO) when the slave is closed, which is how a shell exit is noticed
	_ = p.Slave.Close()
	_ = p.Master.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		_, err = p.Master.Read(buf)
		if err != nil {
			break
		}
	}
	if !IsHangup(err) {
		t.Fatalf("expected a hang-up, got %v", err)
	}
}

func TestPTYCloseUnblocksARead(t *testing.T) {
	p, err := OpenPTY()
	if err != nil {
		t.Skipf("no pty here: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := p.Master.Read(make([]byte, 8)); done <- err }()
	time.Sleep(100 * time.Millisecond)
	p.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read returned without an error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock the read")
	}
	p.Close() // twice is fine
}
