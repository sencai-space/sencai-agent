// Package pushgateway odesílá snímky hostitelských metrik do Prometheus Pushgateway.
//
// Integrace je volitelná — aktivuje se pouze tehdy, když je SENCAI_PUSHGATEWAY_URL
// nastavena. Chyby odesílání jsou logovány, ale nikdy nezastaví heartbeat smyčku.
package pushgateway

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/push"

	"github.com/sencai/sencai-agent/internal/metrics"
)

// URL vrací URL Pushgateway z proměnné prostředí SENCAI_PUSHGATEWAY_URL.
// Prázdný řetězec znamená, že integrace je vypnuta.
func URL() string {
	return os.Getenv("SENCAI_PUSHGATEWAY_URL")
}

// Client odesílá snímky hostitelských metrik do Prometheus Pushgateway.
type Client struct {
	pusher *push.Pusher
	cpu    prometheus.Gauge
	mem    prometheus.Gauge
	disk   prometheus.Gauge
}

// New vytvoří klienta Pushgateway.
// gatewayURL je základní URL Pushgateway (např. "http://pushgateway:9091").
// agentID je UUID agenta — použito jako Prometheus label `instance`.
func New(gatewayURL, agentID string) *Client {
	reg := prometheus.NewRegistry()

	cpu := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "sencai_agent_cpu_percent",
		Help: "CPU utilisation percent (aggregate across all cores, non-blocking)",
	})
	mem := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "sencai_agent_memory_used_bytes",
		Help: "RAM used in bytes",
	})
	disk := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "sencai_agent_disk_used_bytes",
		Help: "Disk space used on root mount in bytes",
	})

	reg.MustRegister(cpu, mem, disk)

	pusher := push.New(gatewayURL, "sencai-agent").
		Gatherer(reg).
		Grouping("instance", agentID).
		Client(&http.Client{Timeout: 5 * time.Second})

	return &Client{
		pusher: pusher,
		cpu:    cpu,
		mem:    mem,
		disk:   disk,
	}
}

// Push odešle snímek metrik do Pushgateway.
// Chyby jsou logovány jako varování; metoda nikdy nevrací chybu,
// aby nemohla zablokovat heartbeat smyčku.
func (c *Client) Push(s metrics.Sample) {
	c.cpu.Set(s.CPUPercent)
	c.mem.Set(float64(s.MemoryUsedBytes))
	c.disk.Set(float64(s.DiskUsedBytes))

	if err := c.pusher.Push(); err != nil {
		log.Printf("pushgateway: push failed: %v", err)
	}
}
