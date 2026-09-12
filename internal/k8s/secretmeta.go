package k8s

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
)

// SecretMetadataReader reads a Secret's ObjectMeta WITHOUT its data.
//
// This is what the k8s_secret.* handlers use to decide whether a Secret is
// theirs to touch. The distinction matters because the RBAC "get" verb
// cannot be narrowed by label: the agent is allowed to read every Secret
// in an opted-in namespace, including ones Sencai has nothing to do with.
// Reading only metadata first means a foreign Secret's data field is never
// requested — the full object is fetched only after labels and annotations
// have proven it is a Sencai-managed Secret written by this agent.
//
// What that does NOT buy: a metadata GET still transfers and decodes every
// annotation, and kubectl's client-side apply stores a complete copy of
// the object it applied — data or stringData included, in plaintext — in
// the kubectl.kubernetes.io/last-applied-configuration annotation. For a
// Secret created with `kubectl apply`, which is the common case, its values
// therefore do pass through this process on the metadata read, briefly,
// in client-go's buffers and in the decoded object.
//
// Implementations must therefore return only the fields the handlers use
// (minimalSecretMeta): the name, namespace, UID, resourceVersion and
// deletionTimestamp, the two ownership labels and the three ownership
// annotations. Everything else — last-applied, managedFields, every other
// label and annotation — is dropped at the boundary, so nothing downstream
// (a log line, a result message, future code) can propagate it. That limits
// propagation; it does not make the read itself value-free, and neither
// the response buffer nor the decoded object can be zeroed.
//
// Production uses the client-go metadata client, which asks the API server
// for PartialObjectMetadata, so the data field is never sent over the wire.
// Tests use an adapter over the fake clientset that returns the same
// minimal shape (see secretinject_test.go).
type SecretMetadataReader interface {
	GetSecretMetadata(ctx context.Context, namespace, name string) (*metav1.ObjectMeta, error)
}

// secretsResource is core/v1 secrets.
var secretsResource = corev1.SchemeGroupVersion.WithResource("secrets")

// NewSecretMetadataReader builds the production reader from the in-cluster
// rest config.
func NewSecretMetadataReader(cfg *rest.Config) (SecretMetadataReader, error) {
	client, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("build Kubernetes metadata client: %w", err)
	}
	return metadataSecretReader{client: client}, nil
}

type metadataSecretReader struct {
	client metadata.Interface
}

func (r metadataSecretReader) GetSecretMetadata(ctx context.Context, namespace, name string) (*metav1.ObjectMeta, error) {
	obj, err := r.client.Resource(secretsResource).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return minimalSecretMeta(&obj.ObjectMeta), nil
}

// ownershipLabelKeys and ownershipAnnotationKeys are the only labels and
// annotations the ownership decision reads.
var (
	ownershipLabelKeys      = []string{labelManagedBy, labelComponent}
	ownershipAnnotationKeys = []string{annotationAgentID, annotationWriter, annotationInjectionKeys}
)

// minimalSecretMeta copies from in exactly what the k8s_secret.* handlers
// use and nothing else. Maps are copied, never shared with in.
func minimalSecretMeta(in *metav1.ObjectMeta) *metav1.ObjectMeta {
	out := &metav1.ObjectMeta{
		Name:            in.Name,
		Namespace:       in.Namespace,
		UID:             in.UID,
		ResourceVersion: in.ResourceVersion,
	}
	if in.DeletionTimestamp != nil {
		ts := *in.DeletionTimestamp
		out.DeletionTimestamp = &ts
	}
	for _, k := range ownershipLabelKeys {
		if v, ok := in.Labels[k]; ok {
			if out.Labels == nil {
				out.Labels = map[string]string{}
			}
			out.Labels[k] = v
		}
	}
	for _, k := range ownershipAnnotationKeys {
		if v, ok := in.Annotations[k]; ok {
			if out.Annotations == nil {
				out.Annotations = map[string]string{}
			}
			out.Annotations[k] = v
		}
	}
	return out
}
