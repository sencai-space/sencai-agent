// Package pushgateway sends host metric snapshots to the Prometheus Pushgateway.
//
// The integration is optional — it activates only when SENCAI_PUSHGATEWAY_URL
// is set. Send errors are logged but never stop the heartbeat loop.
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

// URL returns the Pushgateway URL from the SENCAI_PUSHGATEWAY_URL environment
// variable. An empty string means the integration is disabled.
func URL() string {
	return os.Getenv("SENCAI_PUSHGATEWAY_URL")
}

// Client sends host metric snapshots to the Prometheus Pushgateway.
type Client struct {
	pusher *push.Pusher
	cpu    prometheus.Gauge
	mem    prometheus.Gauge
	disk   prometheus.Gauge
}

// New creates a Pushgateway client.
// gatewayURL is the Pushgateway's base URL (e.g. "http://pushgateway:9091").
// agentID is the agent's UUID — used as the Prometheus label `instance`.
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

// Push sends a metrics snapshot to the Pushgateway.
// Errors are logged as warnings; the method never returns an error,
// so it can never block the heartbeat loop.
func (c *Client) Push(s metrics.Sample) {
	c.cpu.Set(s.CPUPercent)
	c.mem.Set(float64(s.MemoryUsedBytes))
	c.disk.Set(float64(s.DiskUsedBytes))

	if err := c.pusher.Push(); err != nil {
		log.Printf("pushgateway: push failed: %v", err)
	}
}
