//go:build !linux

package shell

import (
	"errors"
	"os"
)

// ErrUnsupported is returned by everything that needs a pty off Linux.
var ErrUnsupported = errors.New("shell: the interactive shell is only available on Linux")

// PTY is a stub off Linux.
type PTY struct {
	Master *os.File
	Slave  *os.File
	Path   string
}

func OpenPTY() (*PTY, error)                   { return nil, ErrUnsupported }
func (p *PTY) SetSize(cols, rows uint16) error { return ErrUnsupported }
func (p *PTY) Own(uid, gid uint32) error       { return ErrUnsupported }
func (p *PTY) Close()                          {}
func IsHangup(err error) bool                  { return err != nil }

func isPTYHangupEIO(error) bool { return false }
