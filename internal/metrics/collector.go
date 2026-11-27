// Package metrics collects basic host telemetry for the heartbeat.
//
// Accessing system metrics usually requires running as root
// (see CLAUDE.md). Collection is resilient to partial failures — if one
// sub-query fails, the corresponding field stays zero and collection continues.
package metrics

import (
	"errors"
	"log"
	"math"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/mem"
)

// Sample is a single snapshot of host telemetry.
type Sample struct {
	CPUPercent      float64
	MemoryUsedBytes uint64
	// MemoryTotalBytes and DiskTotalBytes are the capacities (VULN-32). 0 = not measured: the heartbeat then omits them.
	MemoryTotalBytes uint64
	DiskUsedBytes    uint64
	DiskTotalBytes   uint64
	UptimeSeconds    uint64
}

// Collect gathers a snapshot of metrics.
//
// It returns an error only if all sub-queries fail; otherwise it returns
// partial data (missing fields = 0) and logs the errors of individual queries.
//
// Note: the first call to cpu.Percent after the process starts may return 0, because
// it has no previous sample to compare against — this is expected.
func Collect() (Sample, error) {
	var s Sample
	ok := false

	// CPU: aggregate across cores (perCPU=false), interval 0 = non-blocking,
	// computes utilisation since the last call.
	if pcts, err := cpu.Percent(0, false); err != nil {
		log.Printf("metrics: cpu.Percent failed: %v", err)
	} else if len(pcts) > 0 {
		s.CPUPercent = math.Round(pcts[0]*10) / 10
		ok = true
	}

	if vm, err := mem.VirtualMemory(); err != nil {
		log.Printf("metrics: mem.VirtualMemory failed: %v", err)
	} else if vm != nil {
		s.MemoryUsedBytes = vm.Used
		s.MemoryTotalBytes = vm.Total
		ok = true
	}

	if du, err := disk.Usage("/"); err != nil {
		log.Printf("metrics: disk.Usage failed: %v", err)
	} else if du != nil {
		s.DiskUsedBytes = du.Used
		s.DiskTotalBytes = du.Total
		ok = true
	}

	if up, err := host.Uptime(); err != nil {
		log.Printf("metrics: host.Uptime failed: %v", err)
	} else {
		s.UptimeSeconds = up
		ok = true
	}

	if !ok {
		return s, errors.New("metrics: all collectors failed")
	}
	return s, nil
}
