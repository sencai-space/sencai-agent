// Sencai Agent — lightweight host agent.
//
// Wraps the lifecycle: enroll → heartbeat → capability/revoke
// over WebSocket-over-TLS (mTLS client certificate) against agent-gateway.
package main

import (
	"fmt"
	"os"

	"github.com/sencai/sencai-agent/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
