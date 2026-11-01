package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// invSyntheticFiller pads a pod to the 5-6 KB a real pod object has once its managed fields and last-applied
// configuration are counted; it is canary text, so it must never come out.
var invSyntheticFiller = "CANARY-FILLER-" + strings.Repeat("0123456789abcdef", 190)

// invSyntheticPod renders pod i of the scale cluster: 5-6 KB of the kind of JSON a real API server returns
// (env, annotations, volumes, probes, managed fields), 4 pods per Deployment, 100 namespaces.
func invSyntheticPod(i int) string {
	w := i / 4
	ns := "ns-" + strconv.Itoa(w%100)
	hasSidecar := w%5 != 0
	digest := func(seed int) string { return fmt.Sprintf("sha256:%064x", seed) }
	containers := fmt.Sprintf(`{"name":"app","image":"reg.example.test/team/app-%d:1.0","env":[{"name":"DB_PASSWORD","value":"CANARY-SCALE-%d"},{"name":"A","valueFrom":{"secretKeyRef":{"name":"s-%d","key":"k"}}}],`+
		`"envFrom":[{"secretRef":{"name":"e-%d"}}],"args":["--token=CANARY-ARG-%d","--v=2"],"command":["/app"],"ports":[{"containerPort":8080}],`+
		`"volumeMounts":[{"name":"creds","mountPath":"/etc/creds"}],"livenessProbe":{"httpGet":{"path":"/h","port":8080,"httpHeaders":[{"name":"X","value":"CANARY-PROBE-%d"}]}},`+
		`"resources":{"requests":{"cpu":"100m","memory":"64Mi"},"limits":{"cpu":"1","memory":"256Mi"}},"securityContext":{"runAsNonRoot":true,"readOnlyRootFilesystem":true}}`, w, i, w, w, i, i)
	statuses := fmt.Sprintf(`{"name":"app","imageID":"reg.example.test/team/app-%d@%s","ready":true}`, w, digest(w))
	if hasSidecar {
		containers += fmt.Sprintf(`,{"name":"sidecar","image":"reg.example.test/sidecar:1.%d","env":[{"name":"T","value":"CANARY-SIDE-%d"}],"args":["--x"]}`, w%10, i)
		statuses += fmt.Sprintf(`,{"name":"sidecar","imageID":"reg.example.test/sidecar@%s","ready":true}`, digest(1000000+w%10))
	}
	return fmt.Sprintf(`{"metadata":{"name":"app-%d-7d9f8b6c5-p%d","namespace":"%s","uid":"CANARY-UID-%d","labels":{"app":"a%d","pod-template-hash":"7d9f8b6c5"},`+
		`"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"spec\":{\"containers\":[{\"env\":[{\"value\":\"CANARY-LAST-%d\"}]}]}}","note":"CANARY-ANN-%d","filler":"%s"},`+
		`"ownerReferences":[{"kind":"ReplicaSet","name":"app-%d-7d9f8b6c5","controller":true}],`+
		`"managedFields":[{"manager":"kubectl","operation":"Update","fieldsV1":{"f:spec":{"f:containers":{"k:{\"name\":\"app\"}":{".":{},"f:image":{}}}}}}]},`+
		`"spec":{"serviceAccountName":"app","nodeName":"node-%d","containers":[%s],"volumes":[{"name":"creds","secret":{"secretName":"CANARY-VOL-%d"}}],"imagePullSecrets":[{"name":"CANARY-PULL-%d"}]},`+
		`"status":{"phase":"Running","podIP":"10.1.%d.%d","containerStatuses":[%s],"conditions":[{"type":"Ready","status":"True"}]}}`,
		w, i%4, ns, i, w, i, i, invSyntheticFiller, w, w%10, containers, i, i, w%250, i%250, statuses)
}

func TestScale10kPods(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test skipped with -short")
	}
	const totalPods = 10000
	var requests int32
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"gitVersion":"v1.30.4+k3s1"}`))
		case r.URL.Path == "/api/v1/namespaces/kube-system":
			_, _ = w.Write([]byte(`{"metadata":{"uid":"11111111-2222-3333-4444-555555555555"}}`))
		case r.URL.Path == "/api/v1/nodes":
			var items []string
			for n := 0; n < 10; n++ {
				items = append(items, fmt.Sprintf(`{"metadata":{"name":"node-%d"},"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64","kubeletVersion":"v1.30.4"}}}`, n))
			}
			_, _ = fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(items, ","))
		case r.URL.Path == "/api/v1/namespaces":
			var items []string
			for n := 0; n < 100; n++ {
				items = append(items, fmt.Sprintf(`{"metadata":{"name":"ns-%d"}}`, n))
			}
			_, _ = fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(items, ","))
		case r.URL.Path == "/api/v1/pods":
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			start, _ := strconv.Atoi(r.URL.Query().Get("continue"))
			if limit <= 0 {
				limit = totalPods
			}
			end := start + limit
			cont := ""
			if end < totalPods {
				cont = strconv.Itoa(end)
			} else {
				end = totalPods
			}
			var sb strings.Builder
			sb.WriteString(`{"metadata":{"continue":"` + cont + `"},"items":[`)
			for i := start; i < end; i++ {
				if i > start {
					sb.WriteByte(',')
				}
				sb.WriteString(invSyntheticPod(i))
			}
			sb.WriteString(`]}`)
			_, _ = w.Write([]byte(sb.String()))
		default:
			w.WriteHeader(404)
		}
	}))
	defer kube.Close()

	be := newInvBackend(t, nil)
	cs := invClientset(t, kube.URL)
	kr, _ := newRESTKubeReader(cs)
	r, _, _ := invRunner(t, be.URL, kr, func(c *InventoryConfig) { c.Sections = []string{secNodes, secNamespaces, secWorkloads} })
	r.kubeVersion = func(ctx context.Context) string { return ServerVersion(ctx, cs, invQuiet()) }

	// Peak heap, sampled while the cycle runs. The garbage of earlier tests is collected first.
	runtime.GC()
	var peak uint64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak {
				peak = m.HeapAlloc
			}
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	start := time.Now()
	out := r.runCycle(context.Background())
	took := time.Since(start)
	close(stop)
	<-sampled

	if out.Result != "sent" || out.Err != "" {
		t.Fatalf("%+v", out)
	}
	t.Logf("10 000 pods: %s, peak heap %d MiB, %d chunks, %d bytes, %d records, %d kube requests", took.Round(time.Millisecond), peak>>20, out.Chunks, out.Bytes, out.Records, atomic.LoadInt32(&requests))
	if took > 20*time.Second {
		t.Errorf("took %s, want < 20s", took)
	}
	if peak > 120<<20 {
		t.Errorf("peak heap %d MiB, want < 120 MiB", peak>>20)
	}
	if out.Chunks > 6 {
		t.Errorf("%d chunks, want <= 6", out.Chunks)
	}
	chunks, workloads, containers := 0, 0, 0
	for _, q := range be.requests() {
		if q.Phase != "chunk" {
			continue
		}
		chunks++
		if len(q.Body) > chunkBudgetBytes {
			t.Errorf("chunk %d is %d bytes, over %d", chunks, len(q.Body), chunkBudgetBytes)
		}
		var c wireChunk
		if err := json.Unmarshal(q.Body, &c); err != nil {
			t.Fatal(err)
		}
		workloads += len(c.Workloads)
		for _, w := range c.Workloads {
			containers += len(w.Containers)
		}
	}
	if workloads != 2500 {
		t.Errorf("workloads = %d, want 2500 Deployments", workloads)
	}
	if containers < 3500 || containers > 5000 {
		t.Errorf("containers = %d, want about 4 000", containers)
	}
	var begin wireBegin
	_ = json.Unmarshal(be.requests()[0].Body, &begin)
	if begin.Sections.Workloads.Status != invOK || begin.Sections.Workloads.Records != 2500 || begin.Sections.Workloads.Containers == nil || *begin.Sections.Workloads.Containers != containers {
		t.Errorf("begin: %+v", begin.Sections.Workloads)
	}
	// 4 pods per workload, summed over the merged containers.
	for _, q := range be.requests() {
		if strings.Contains(string(q.Body), "CANARY") {
			t.Fatal("canary in the output")
		}
	}
}
