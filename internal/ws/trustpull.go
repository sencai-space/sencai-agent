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
	if u, reason := trustpull.URLFor(configured, update.DownloadBaseURL); u == "" {
		log.Printf("trustpull: not started: %s", reason)
	} else {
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

	// VULN-61: the gateway CA set, from the same mirror and through the same verifier.
	caConfigured := ""
	if c.cfg != nil {
		caConfigured = c.cfg.GatewayCAURL
	}
	cu, creason := trustpull.URLForPath(caConfigured, update.DownloadBaseURL, trustpull.DefaultGatewayCAPath)
	if cu == "" {
		log.Printf("trustpull: the gateway CA pull is not started: %s", creason)
		return
	}
	cp := &trustpull.Puller{
		Kind:    fleetsig.KindGatewayCA,
		URL:     cu,
		Process: c.fleet.Process,
		OnAccepted: func(res fleetsig.Result) {
			if res.GatewayCA != nil {
				c.applyGatewayCA(res.GatewayCA)
			}
			c.kickStatus()
		},
	}
	log.Printf("trustpull: pulling the gateway CA set from %s every %s", cu, trustpull.DefaultInterval)
	go cp.Run(ctx)
}
