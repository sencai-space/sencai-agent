//go:build !linux

package shell

import (
	"context"
	"time"
)

// Spawner and the types below exist off Linux only so the package compiles; nothing starts.
type Spawner interface {
	Start(ctx context.Context, req SpawnRequest) (Proc, error)
}

type SpawnRequest struct {
	SID        string
	User       UserInfo
	PTY        *PTY
	MaxSeconds int64
}

const RuntimeMaxSlack = 60

type Proc interface {
	Done() <-chan struct{}
	Exit() string
	Stop()
}

type HostSpawner struct{ Poll time.Duration }

func (s *HostSpawner) Start(ctx context.Context, req SpawnRequest) (Proc, error) {
	return nil, ErrUnsupported
}
