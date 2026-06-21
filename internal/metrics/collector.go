// Package metrics sbírá základní telemetrii hostitele pro heartbeat.
//
// Pro přístup k systémovým metrikám obvykle vyžaduje běh jako root
// (viz CLAUDE.md). Sběr je odolný vůči částečným chybám — selže-li jeden
// dílčí dotaz, příslušné pole zůstane nulové a sběr pokračuje.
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

// Sample je jeden snímek telemetrie hostitele.
type Sample struct {
	CPUPercent      float64
	MemoryUsedBytes uint64
	DiskUsedBytes   uint64
	UptimeSeconds   uint64
}

// Collect sebere snímek metrik.
//
// Vrací chybu jen tehdy, selžou-li všechny dílčí dotazy; jinak vrací
// částečná data (chybějící pole = 0) a chyby jednotlivých dotazů loguje.
//
// Pozn.: první volání cpu.Percent po startu procesu může vrátit 0, protože
// nemá s čím porovnat předchozí vzorek — to je očekávané.
func Collect() (Sample, error) {
	var s Sample
	ok := false

	// CPU: agregát napříč jádry (perCPU=false), interval 0 = neblokující,
	// počítá vytížení od posledního volání.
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
		ok = true
	}

	if du, err := disk.Usage("/"); err != nil {
		log.Printf("metrics: disk.Usage failed: %v", err)
	} else if du != nil {
		s.DiskUsedBytes = du.Used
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
