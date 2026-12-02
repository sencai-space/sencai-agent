//go:build linux

package shell

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// PTY is one pseudo terminal: the master the agent reads and writes, and the slave the shell gets.
type PTY struct {
	Master *os.File // non-blocking; Close unblocks a pending Read or Write
	Slave  *os.File // held by the agent until the shell has opened it (see Spawner), then closed
	Path   string   // /dev/pts/N
}

// OpenPTY allocates a pty pair with golang.org/x/sys/unix (no cgo, no library): open /dev/ptmx,
// unlock the slave (TIOCSPTLCK), read its number (TIOCGPTN) and open /dev/pts/N. The slave is not a
// controlling terminal of the agent (O_NOCTTY).
func OpenPTY() (*PTY, error) {
	mfd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	fail := func(err error) (*PTY, error) { unix.Close(mfd); return nil, err }
	if err := unix.IoctlSetPointerInt(mfd, unix.TIOCSPTLCK, 0); err != nil {
		return fail(fmt.Errorf("unlock pty: %w", err))
	}
	n, err := unix.IoctlGetInt(mfd, unix.TIOCGPTN)
	if err != nil {
		return fail(fmt.Errorf("pty number: %w", err))
	}
	path := "/dev/pts/" + strconv.Itoa(n)
	sfd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(fmt.Errorf("open %s: %w", path, err))
	}
	return &PTY{Master: os.NewFile(uintptr(mfd), "/dev/ptmx"), Slave: os.NewFile(uintptr(sfd), path), Path: path}, nil
}

// SetSize sets the window size of the terminal.
func (p *PTY) SetSize(cols, rows uint16) error {
	rc, err := p.Master.SyscallConn()
	if err != nil {
		return err
	}
	var ierr error
	if err := rc.Control(func(fd uintptr) {
		ierr = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
	}); err != nil {
		return err
	}
	return ierr
}

// Own gives the slave to the account the shell runs as (owner uid, group gid, mode 0620), the way
// login(1) does. The agent runs as root; anything else cannot do it and the shell then fails to open
// the terminal, which is reported as spawn_failed.
func (p *PTY) Own(uid, gid uint32) error {
	rc, err := p.Slave.SyscallConn()
	if err != nil {
		return err
	}
	var ierr error
	if err := rc.Control(func(fd uintptr) {
		if e := unix.Fchown(int(fd), int(uid), int(gid)); e != nil {
			ierr = e
			return
		}
		ierr = unix.Fchmod(int(fd), 0o620)
	}); err != nil {
		return err
	}
	return ierr
}

// Close closes both ends. It is safe to call twice.
func (p *PTY) Close() {
	if p.Slave != nil {
		_ = p.Slave.Close()
	}
	if p.Master != nil {
		_ = p.Master.Close()
	}
}

// IsHangup reports whether a read error from the master means that no process holds the slave any
// more (EIO on Linux) or that the master was closed.
func IsHangup(err error) bool {
	return errors.Is(err, unix.EIO) || errors.Is(err, os.ErrClosed) || errors.Is(err, unix.EBADF)
}

// isPTYHangupEIO is a master read that failed because no process holds the slave at the moment (not a closed master).
func isPTYHangupEIO(err error) bool { return errors.Is(err, unix.EIO) }
