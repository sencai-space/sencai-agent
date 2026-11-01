package k8s

import (
	"context"
	"log"
)

// collectIngresses is a STUB created by VM-301 so the registry compiles. It reports the section as disabled and reads
// nothing. VM-302 replaces it with the real collector and deletes THIS file in the same commit (if both exist the
// package does not compile, which is the signal; on a rebase conflict take the real file).
type collectIngresses struct{}

func (collectIngresses) Name() string { return secIngresses }

func (collectIngresses) Collect(_ context.Context, _ kubeReader, _ nsFilter, _ *cycleFacts, _ *log.Logger) sectionResult {
	return disabledResult()
}
