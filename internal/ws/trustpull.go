package ws

import (
	"context"
	"log"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/trustpull"
	"github.com/sencai/sencai-agent/internal/update"
)

// startTrustPull starts the hourly pull of the fleet trust update from the release mirror (or the configured
// address). The frame goes through the same verifier as one from the gateway; this only adds a second way for it to
// arrive, so that a gateway that withholds a key rotation or revocation does not stop it.
func (c *Client) startTrustPull(ctx context.Context) {
	if c.fleet == nil {
		return
	}
	configured := ""
	if c.cfg != nil {
		configured = c.cfg.TrustUpdateURL
	}
	u, reason := trustpull.URLFor(configured, update.DownloadBaseURL)
	if u == "" {
		log.Printf("trustpull: not started: %s", reason)
		return
	}
	p := &trustpull.Puller{
		URL:     u,
		Process: c.fleet.Process,
		OnAccepted: func(fleetsig.Result) {
			c.kickStatus()
		},
	}
	log.Printf("trustpull: pulling the fleet trust update from %s every %s", u, trustpull.DefaultInterval)
	go p.Run(ctx)
}
