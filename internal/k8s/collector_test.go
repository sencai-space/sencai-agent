package k8s

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

func discardLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

func newNode(name string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func newPod(ns, name string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
}

func newNamespace(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func TestCollect_CountsNodesPodsNamespaces(t *testing.T) {
	objs := []runtime.Object{
		newNode("node-1"), newNode("node-2"), newNode("node-3"),
		newPod("default", "pod-a"), newPod("default", "pod-b"),
		newPod("sencai-system", "pod-c"),
		newNamespace("default"), newNamespace("sencai-system"), newNamespace("kube-system"),
	}
	cs := fake.NewSimpleClientset(objs...)

	m := Collect(context.Background(), cs, discardLogger())

	if m.NodeCount == nil || *m.NodeCount != 3 {
		t.Errorf("NodeCount = %v, want 3", intPtrString(m.NodeCount))
	}
	if m.PodCount == nil || *m.PodCount != 3 {
		t.Errorf("PodCount = %v, want 3 (across all namespaces)", intPtrString(m.PodCount))
	}
	if m.NamespaceCount == nil || *m.NamespaceCount != 3 {
		t.Errorf("NamespaceCount = %v, want 3", intPtrString(m.NamespaceCount))
	}
}

func TestCollect_EmptyClusterCountsZeroNotNil(t *testing.T) {
	cs := fake.NewSimpleClientset()
	m := Collect(context.Background(), cs, discardLogger())

	// Zero IS a real, successfully-measured count — must never come back
	// nil (nil means "the read failed", see Metrics doc comment).
	if m.NodeCount == nil || *m.NodeCount != 0 {
		t.Errorf("NodeCount = %v, want 0 (measured, not omitted)", intPtrString(m.NodeCount))
	}
	if m.PodCount == nil || *m.PodCount != 0 {
		t.Errorf("PodCount = %v, want 0", intPtrString(m.PodCount))
	}
	if m.NamespaceCount == nil || *m.NamespaceCount != 0 {
		t.Errorf("NamespaceCount = %v, want 0", intPtrString(m.NamespaceCount))
	}
}

// TestCollect_PartialFailureNeverZeroesOtherFields is the central
// contract this collector exists to uphold (CLAUDE.md point 5): a failure
// listing ONE resource type must never take down the whole heartbeat, and
// the failed field must come back nil — never a fabricated 0 that would
// read as "measured zero" to anything downstream.
func TestCollect_PartialFailureNeverZeroesOtherFields(t *testing.T) {
	objs := []runtime.Object{
		newNode("node-1"), newNode("node-2"),
		newNamespace("default"),
	}
	cs := fake.NewSimpleClientset(objs...)
	cs.PrependReactor("list", "pods", func(action clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New("boom: pods list broke"))
	})

	m := Collect(context.Background(), cs, discardLogger())

	if m.PodCount != nil {
		t.Errorf("PodCount = %v, want nil (list failed, must never fabricate a count)", intPtrString(m.PodCount))
	}
	if m.NodeCount == nil || *m.NodeCount != 2 {
		t.Errorf("NodeCount = %v, want 2 — a pod-list failure must not affect node counting", intPtrString(m.NodeCount))
	}
	if m.NamespaceCount == nil || *m.NamespaceCount != 1 {
		t.Errorf("NamespaceCount = %v, want 1 — a pod-list failure must not affect namespace counting", intPtrString(m.NamespaceCount))
	}
}

func TestCollect_AllListsFailingLeavesEveryCountNil(t *testing.T) {
	cs := fake.NewSimpleClientset()
	failEverything := func(action clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewServiceUnavailable("apiserver down")
	}
	cs.PrependReactor("list", "nodes", failEverything)
	cs.PrependReactor("list", "pods", failEverything)
	cs.PrependReactor("list", "namespaces", failEverything)

	m := Collect(context.Background(), cs, discardLogger())

	if m.NodeCount != nil || m.PodCount != nil || m.NamespaceCount != nil {
		t.Errorf("expected all counts nil on total failure, got node=%v pod=%v ns=%v",
			intPtrString(m.NodeCount), intPtrString(m.PodCount), intPtrString(m.NamespaceCount))
	}
}

func TestServerVersion_Success(t *testing.T) {
	cs := fake.NewSimpleClientset()
	fd, ok := cs.Discovery().(*fakediscovery.FakeDiscovery)
	if !ok {
		t.Fatalf("fake clientset Discovery() is not *fakediscovery.FakeDiscovery: %T", cs.Discovery())
	}
	fd.FakedServerVersion = &version.Info{GitVersion: "v1.29.2"}

	got := ServerVersion(context.Background(), cs, discardLogger())
	if got != "v1.29.2" {
		t.Errorf("ServerVersion() = %q, want v1.29.2", got)
	}
}

func TestServerVersion_FailureReturnsEmptyNotError(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("get", "version", func(action clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver unreachable")
	})

	got := ServerVersion(context.Background(), cs, discardLogger())
	if got != "" {
		t.Errorf("ServerVersion() = %q, want empty string on failure", got)
	}
}

func intPtrString(p *int32) string {
	if p == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%d", *p)
}
