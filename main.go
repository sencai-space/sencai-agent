// Sencai Agent — lightweight host agent.
//
// Zapouzdřuje životní cyklus: enroll → heartbeat → capability/revoke
// přes WebSocket-over-TLS (mTLS klientský certifikát) proti agent-gateway.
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
