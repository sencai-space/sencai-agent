package k8s

// The only way inventory code touches the Kubernetes API (cluster-inventory contract §4.3, decision D-06).
//
// Reads go through Discovery().RESTClient() with an explicit JSON Accept header (the path usage.go already uses for the
// metrics API); the typed clientset is not used for inventory. Lists are paged by this file's own pager with `limit`
// and `continue` and NO resourceVersion: resourceVersion=0 ignores `limit` and would hand back the whole pod list as
// one response. A page is read through io.LimitReader and never exceeds maxPageBytes.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"reflect"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
)

// Tunables, package vars so tests can shorten them like the register backoff.
var (
	// inventoryPageTimeout bounds one page request (headers and body).
	inventoryPageTimeout = 30 * time.Second
	// maxPageBytes is the largest response page the pager accepts (32 MiB).
	maxPageBytes int64 = 32 << 20
	// maxListRestarts is how often a section is restarted from the beginning after a 410 Gone (expired continue token).
	maxListRestarts = 2
	// maxListPages is a guard against a server that never stops handing out continue tokens.
	maxListPages = 5000
)

// kubeErrorClass classifies a failed list; it decides the section status and the reason that is reported.
type kubeErrorClass string

const (
	kubeForbidden     kubeErrorClass = "forbidden"
	kubeNotFound      kubeErrorClass = "not_found"
	kubeGone          kubeErrorClass = "gone" // one expired continue token; listAll restarts, then reports kubeGoneExhausted
	kubeGoneExhausted kubeErrorClass = "gone_exhausted"
	kubePageTooLarge  kubeErrorClass = "page_too_large"
	kubeTimeout       kubeErrorClass = "timeout"
	kubeOther         kubeErrorClass = "other"
)

// kubeError is the pager's error. Its text never carries object content: a class, an HTTP status, nothing else.
type kubeError struct {
	Class  kubeErrorClass
	Status int
	Err    error
}

func (e *kubeError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("kubernetes api: %s (HTTP %d)", e.Class, e.Status)
	}
	return fmt.Sprintf("kubernetes api: %s", e.Class)
}

func (e *kubeError) Unwrap() error { return e.Err }

// asKubeError is errors.As for *kubeError.
func asKubeError(err error, target **kubeError) bool { return errors.As(err, target) }

// classOf returns the class of err (kubeOther for anything that is not a *kubeError).
func classOf(err error) kubeErrorClass {
	var ke *kubeError
	if errors.As(err, &ke) {
		return ke.Class
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return kubeTimeout
	}
	return kubeOther
}

// kubeReader is the only way inventory code touches the Kubernetes API.
type kubeReader interface {
	// ListPages GETs path (+query) with limit/continue paging and calls fn with each page's JSON body (<= 32 MiB).
	// pageSize <= 0 sends no `limit` (used for the single GET of namespace kube-system). A 410 Gone is returned as
	// *kubeError{Class: kubeGone}; collectors go through listAll, which restarts the section and turns a third
	// 410 into kubeGoneExhausted. Other classes: forbidden, not_found, page_too_large, timeout, other.
	ListPages(ctx context.Context, path string, query url.Values, pageSize int, fn func(page []byte) error) error
}

// listAll runs ListPages with the 410 restart rule of §4.3: on a Gone answer the section is started again from the
// beginning at most maxListRestarts times (reset is called first so the collector can discard what it accumulated),
// then the error is kubeGoneExhausted. A collector must use this, not ListPages directly, for any multi-page list.
func listAll(ctx context.Context, kr kubeReader, path string, query url.Values, pageSize int, reset func(), fn func(page []byte) error) error {
	for restarts := 0; ; restarts++ {
		err := kr.ListPages(ctx, path, query, pageSize, fn)
		if err == nil || classOf(err) != kubeGone {
			return err
		}
		if restarts >= maxListRestarts {
			return &kubeError{Class: kubeGoneExhausted, Status: 410, Err: err}
		}
		if reset != nil {
			reset()
		}
	}
}

// restKubeReader implements kubeReader over a rest.Interface (client-go's discovery REST client).
type restKubeReader struct{ rc rest.Interface }

// discoverer is what newRESTKubeReader needs of the clientset the agent already has (kubernetes.Interface satisfies it;
// inventory code does not import the typed clientset, see TestInventoryFilesDoNotImportCoreV1).
type discoverer interface {
	Discovery() discovery.DiscoveryInterface
}

// newRESTKubeReader builds the production reader from the clientset the agent already has. It fails when the clientset
// has no REST transport (client-go's fake one), so a unit test never silently talks to nothing.
func newRESTKubeReader(cs discoverer) (kubeReader, error) {
	if cs == nil || cs.Discovery() == nil {
		return nil, errors.New("inventory: no Kubernetes client")
	}
	rc := cs.Discovery().RESTClient()
	if rc == nil || (reflect.ValueOf(rc).Kind() == reflect.Ptr && reflect.ValueOf(rc).IsNil()) {
		return nil, errors.New("inventory: the Kubernetes client has no REST transport")
	}
	return &restKubeReader{rc: rc}, nil
}

// ListPages implements kubeReader.
func (r *restKubeReader) ListPages(ctx context.Context, path string, query url.Values, pageSize int, fn func(page []byte) error) error {
	cont := ""
	for pages := 0; ; pages++ {
		if pages >= maxListPages {
			return &kubeError{Class: kubeOther, Err: errors.New("too many pages")}
		}
		page, err := r.getPage(ctx, path, query, pageSize, cont)
		if err != nil {
			return err
		}
		if err := fn(page); err != nil {
			return err
		}
		if pageSize <= 0 {
			return nil // a single object, not a list
		}
		var meta listMeta
		if err := decodeJSON(page, &meta); err != nil {
			return &kubeError{Class: kubeOther, Err: errors.New("unparseable list response")}
		}
		if meta.Metadata.Continue == "" {
			return nil
		}
		cont = meta.Metadata.Continue
	}
}

// getPage fetches one page and classifies a failure. The per-page timeout is applied here (not with Request.Timeout,
// whose deadline would end before the body is read).
func (r *restKubeReader) getPage(ctx context.Context, path string, query url.Values, pageSize int, cont string) ([]byte, error) {
	pctx, cancel := context.WithTimeout(ctx, inventoryPageTimeout)
	defer cancel()

	req := r.rc.Get().AbsPath(path).SetHeader("Accept", "application/json")
	for k, vs := range query {
		for _, v := range vs {
			req = req.Param(k, v)
		}
	}
	if pageSize > 0 {
		req = req.Param("limit", fmt.Sprint(pageSize))
	}
	if cont != "" {
		req = req.Param("continue", cont)
	}
	body, err := req.Stream(pctx)
	if err != nil {
		return nil, classifyStreamError(pctx, ctx, err)
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxPageBytes+1))
	if err != nil {
		return nil, classifyStreamError(pctx, ctx, err)
	}
	if int64(len(data)) > maxPageBytes {
		return nil, &kubeError{Class: kubePageTooLarge}
	}
	return data, nil
}

// classifyStreamError maps an error of Request.Stream/body read to a class. Nothing of the error text is kept except
// the status code: a Status message from the API server may quote an object.
func classifyStreamError(pctx, ctx context.Context, err error) error {
	var st apierrors.APIStatus
	if errors.As(err, &st) {
		code := int(st.Status().Code)
		switch code {
		case 401, 403:
			return &kubeError{Class: kubeForbidden, Status: code}
		case 404:
			return &kubeError{Class: kubeNotFound, Status: code}
		case 410:
			return &kubeError{Class: kubeGone, Status: code}
		}
		return &kubeError{Class: kubeOther, Status: code}
	}
	var nerr net.Error
	switch {
	case ctx.Err() != nil:
		// The whole cycle was cancelled or timed out.
		return &kubeError{Class: kubeTimeout}
	case pctx.Err() != nil, errors.Is(err, context.DeadlineExceeded), errors.As(err, &nerr) && nerr.Timeout():
		return &kubeError{Class: kubeTimeout}
	}
	return &kubeError{Class: kubeOther}
}
