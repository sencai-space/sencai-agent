//go:build !linux

package patchjournal

import "os"

// Dir is a stub: patch apply v2 is Linux only.
type Dir struct{ path string }

// NewDir returns a stub.
func NewDir(path string, _ uint32, _ func(string, ...any)) *Dir { return &Dir{path: path} }

func (d *Dir) Path() string                         { return d.path }
func (d *Dir) Ensure() error                        { return ErrUnsupported }
func (d *Dir) WriteJournal(*Journal) error          { return ErrUnsupported }
func (d *Dir) ReadJournal(string) (*Journal, error) { return nil, ErrUnsupported }
func (d *Dir) WriteSpec(*Spec) error                { return ErrUnsupported }
func (d *Dir) ReadSpec(string) (*Spec, error)       { return nil, ErrUnsupported }
func (d *Dir) WriteAck(string, Ack) error           { return ErrUnsupported }
func (d *Dir) ReadAck(string) (Ack, error)          { return Ack{}, ErrUnsupported }
func (d *Dir) List() ([]string, error)              { return nil, ErrUnsupported }
func (d *Dir) RemoveSpec(string) error              { return ErrUnsupported }
func (d *Dir) Remove(string) error                  { return ErrUnsupported }

func (d *Dir) OpenLock() (*os.File, error) { return nil, ErrUnsupported }

// LockName is the lock file inside the patch directory.
const LockName = "patch.lock"

func (d *Dir) TryLock() (func(), error) { return nil, ErrUnsupported }
