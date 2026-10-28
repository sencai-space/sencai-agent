package k8s

import (
	"context"
	"encoding/json"
	"log"
	"sync"

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Usage is the cluster-wide resource utilisation measured in one Collect
// cycle: the sum over every node of what the metrics API says is in use, and
// the sum of what those nodes can allocate to pods. The backend turns the pair
// into a percentage (capacity forecasting); sending both rather than a
// percentage lets it also keep the absolute memory figure.
//
// All four fields are set together or not at all: a ratio of a measured usage
// over an unmeasured capacity (or the reverse) would be a fabricated number.
type Usage struct {
	CPUUsageMillicores       int64
	CPUAllocatableMillicores int64
	MemUsageBytes            int64
	MemAllocatableBytes      int64
}

// nodeMetricsPath is the metrics.k8s.io (metrics-server) node list. It is read
// with a raw GET so the agent does not take a dependency on k8s.io/metrics for
// one call.
const nodeMetricsPath = "/apis/metrics.k8s.io/v1beta1/nodes"

type nodeMetricsList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Usage struct {
			CPU    string `json:"cpu"`
			Memory string `json:"memory"`
		} `json:"usage"`
	} `json:"items"`
}

// usageLog reports a failure to measure usage only when its state changes
// (first failure, a different reason, recovery). The collector runs every
// heartbeat, and a cluster without metrics-server would otherwise log the same
// line every 30 seconds forever.
type usageLog struct {
	mu   sync.Mutex
	last string
}

func (u *usageLog) note(logger *log.Logger, msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.last == msg {
		return
	}
	prev := u.last
	u.last = msg
	switch {
	case msg == "" && prev != "":
		logger.Printf("k8s: node usage measurement recovered")
	case msg != "":
		logger.Printf("k8s: %s", msg)
	}
}

var usageState usageLog

// collectUsage returns nil, never a zero value, whenever any part of the
// measurement is unavailable: no metrics-server, no RBAC, a node without a
// usage sample, or a clientset with no REST transport (the fake one in tests).
func collectUsage(ctx context.Context, cs kubernetes.Interface, logger *log.Logger) *Usage {
	rc := cs.Discovery().RESTClient()
	if rc == nil {
		return nil
	}

	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		usageState.note(logger, "node usage skipped, listing nodes failed: "+err.Error())
		return nil
	}
	if len(nodes.Items) == 0 {
		return nil
	}
	alloc := map[string]struct{ cpu, mem int64 }{}
	var u Usage
	for _, n := range nodes.Items {
		cpu := n.Status.Allocatable.Cpu().MilliValue()
		mem := n.Status.Allocatable.Memory().Value()
		if cpu <= 0 || mem <= 0 {
			usageState.note(logger, "node usage skipped, node "+n.Name+" reports no allocatable capacity")
			return nil
		}
		alloc[n.Name] = struct{ cpu, mem int64 }{cpu, mem}
		u.CPUAllocatableMillicores += cpu
		u.MemAllocatableBytes += mem
	}

	raw, err := rc.Get().AbsPath(nodeMetricsPath).DoRaw(ctx)
	if err != nil {
		usageState.note(logger, "node usage skipped, metrics.k8s.io is unavailable (metrics-server missing or ClusterRole lacks nodes list on metrics.k8s.io): "+err.Error())
		return nil
	}
	var list nodeMetricsList
	if err := json.Unmarshal(raw, &list); err != nil {
		usageState.note(logger, "node usage skipped, metrics.k8s.io answer is not parseable")
		return nil
	}
	seen := 0
	for _, it := range list.Items {
		if _, ok := alloc[it.Metadata.Name]; !ok {
			continue
		}
		cpu, cerr := resource.ParseQuantity(it.Usage.CPU)
		mem, merr := resource.ParseQuantity(it.Usage.Memory)
		if cerr != nil || merr != nil {
			usageState.note(logger, "node usage skipped, unparseable quantity for node "+it.Metadata.Name)
			return nil
		}
		u.CPUUsageMillicores += cpu.MilliValue()
		u.MemUsageBytes += mem.Value()
		seen++
	}
	// A node with no sample (just joined, metrics-server lagging) would make
	// usage look lower than it is while capacity still counts it.
	if seen != len(nodes.Items) {
		usageState.note(logger, "node usage skipped, metrics.k8s.io has samples for fewer nodes than the cluster has")
		return nil
	}
	usageState.note(logger, "")
	return &u
}
