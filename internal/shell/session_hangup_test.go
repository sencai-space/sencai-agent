//go:build linux

package shell_test

import (
	"context"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/shell"
)

// reopenSpawner stands in for login(1): the unit lives, the slave is not held for a moment (login calls vhangup() and opens the
// terminal again), then it is opened again and the shell writes something.
type reopenSpawner struct {
	after  time.Duration // 0 = never reopen
	output string
	mu     sync.Mutex
	done   chan struct{}
	once   sync.Once
	slave  *os.File
}

func (s *reopenSpawner) Start(_ context.Context, req shell.SpawnRequest) (shell.Proc, error) {
	s.done = make(chan struct{})
	if s.after > 0 {
		go func() {
			time.Sleep(s.after)
			f, err := os.OpenFile(req.PTY.Path, os.O_RDWR|syscall.O_NOCTTY, 0)
			if err != nil {
				return
			}
			s.mu.Lock()
			s.slave = f
			s.mu.Unlock()
			_, _ = f.WriteString(s.output)
		}()
	}
	return s, nil
}

func (s *reopenSpawner) Done() <-chan struct{} { return s.done }
func (s *reopenSpawner) Exit() string          { return "" }
func (s *reopenSpawner) Stop() {
	s.mu.Lock()
	if s.slave != nil {
		_ = s.slave.Close()
	}
	s.mu.Unlock()
	s.once.Do(func() { close(s.done) })
}

// login(1) hangs up the terminal and opens it again before the shell starts. The master reads EIO in between; that must not be
// taken for the end of the shell, or a session ends the moment it begins (seen on Debian 13 with the real login).
func TestAHangupWhileTheUnitLivesAtTheStartIsNotTheEnd(t *testing.T) {
	sp := &reopenSpawner{after: 300 * time.Millisecond, output: "BACK-AGAIN\r\n"}
	e := newEnv(t, func(c *shell.Config) {
		c.Spawner = sp
		c.Timers.Hangup = 3 * time.Second
	})
	r := e.started()
	r.ReadUntil("BACK-AGAIN", 5*time.Second)
	if e.m.Active() != 1 {
		t.Fatalf("the session ended during the hang-up\n%s", e.logs.String())
	}
}

// A hang-up that stays (the unit lives but nobody ever holds the terminal again) ends the session once the start-up grace is over:
// the grace is not a way to keep a dead terminal for ever.
func TestAHangupThatStaysEndsTheSessionAfterTheGrace(t *testing.T) {
	sp := &reopenSpawner{}
	e := newEnv(t, func(c *shell.Config) {
		c.Spawner = sp
		c.Timers.Hangup = 400 * time.Millisecond
	})
	r := e.started()
	time.Sleep(150 * time.Millisecond)
	if e.m.Active() != 1 {
		t.Fatalf("the session ended inside the grace\n%s", e.logs.String())
	}
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeNormal {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
}
