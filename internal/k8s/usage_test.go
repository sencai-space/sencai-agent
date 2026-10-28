package k8s

import (
	"context"
	"io"
	"log"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// The fake clientset has no REST transport, which is also what a cluster
// without a reachable metrics API looks like to the collector: the answer must
// be "not measured" (nil), never a zero Usage.
func TestCollectUsageNilWithoutTransport(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{Allocatable: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("4"),
			corev1.ResourceMemory: resource.MustParse("8Gi"),
		}},
	})
	if u := collectUsage(context.Background(), cs, log.New(io.Discard, "", 0)); u != nil {
		t.Fatalf("expected nil usage without a metrics transport, got %+v", u)
	}
	m := Collect(context.Background(), cs, log.New(io.Discard, "", 0))
	if m.Usage != nil {
		t.Fatalf("Collect must leave Usage nil when it cannot be measured")
	}
}
