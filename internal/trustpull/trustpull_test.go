package trustpull

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

func frame(kind string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"kind":%q,"epoch":2}`, kind)))
	return fmt.Sprintf(`{"type":"signed_command","v":1,"kid":"%s","payload":%q,"sig":"x"}`, strings.Repeat("a", 64), payload)
}

func newPuller(t *testing.T, h http.HandlerFunc, accept bool) (*Puller, *int32, *int32, func()) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	var processed, accepted int32
	cl := srv.Client()
	cl.CheckRedirect = checkRedirect
	p := &Puller{
		URL:    srv.URL,
		Client: cl,
		Process: func(raw []byte) fleetsig.Result {
			atomic.AddInt32(&processed, 1)
			return fleetsig.Result{Accepted: accept, Applied: accept}
		},
		OnAccepted: func(fleetsig.Result) { atomic.AddInt32(&accepted, 1) },
		Logf:       func(string, ...any) {},
	}
	return p, &processed, &accepted, srv.Close
}

func TestAcceptedTrustUpdateIsAppliedOnce(t *testing.T) {
	p, processed, accepted, done := newPuller(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, frame("trust_update")) }, true)
	defer done()
	p.Once(context.Background())
	p.Once(context.Background()) // the very same file again: not handed to the verifier again
	if *processed != 1 || *accepted != 1 {
		t.Fatalf("processed=%d accepted=%d, want 1 and 1", *processed, *accepted)
	}
}

func TestACommandFrameIsNeverProcessed(t *testing.T) {
	for _, kind := range []string{"exec", "update", "revoke", "caps", ""} {
		p, processed, _, done := newPuller(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, frame(kind)) }, true)
		p.Once(context.Background())
		done()
		if *processed != 0 {
			t.Fatalf("kind %q reached the verifier", kind)
		}
	}
}

func TestGarbageAndOversizeNeverReachTheVerifier(t *testing.T) {
	for name, body := range map[string]string{
		"not json":   "<html>",
		"no payload": `{"type":"signed_command"}`,
		"huge":       strings.Repeat("a", MaxBody+10),
	} {
		p, processed, _, done := newPuller(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }, true)
		p.Once(context.Background())
		done()
		if *processed != 0 {
			t.Fatalf("%s reached the verifier", name)
		}
	}
}

func TestNotPublishedAndErrorsAreHarmless(t *testing.T) {
	for _, code := range []int{404, 403, 500} {
		p, processed, _, done := newPuller(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }, true)
		p.Once(context.Background())
		done()
		if *processed != 0 {
			t.Fatalf("HTTP %d reached the verifier", code)
		}
	}
}

func TestARejectedFileIsNotRetriedUntilItChanges(t *testing.T) {
	var body atomic.Value
	body.Store(frame("trust_update"))
	p, processed, accepted, done := newPuller(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body.Load().(string)) }, false)
	defer done()
	p.Once(context.Background())
	p.Once(context.Background())
	if *processed != 1 || *accepted != 0 {
		t.Fatalf("processed=%d accepted=%d, want 1 and 0", *processed, *accepted)
	}
	body.Store(strings.Replace(frame("trust_update"), `"sig":"x"`, `"sig":"y"`, 1))
	p.Once(context.Background())
	if *processed != 2 {
		t.Fatalf("a changed file must be looked at again, processed=%d", *processed)
	}
}

func TestRedirectToPlainHTTPIsRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, frame("trust_update")) }))
	defer plain.Close()
	p, processed, _, done := newPuller(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) }, true)
	defer done()
	p.Once(context.Background())
	if *processed != 0 {
		t.Fatal("a redirect to http:// was followed")
	}
}

func TestURLFor(t *testing.T) {
	cases := []struct{ cfg, base, want, reasonHas string }{
		{"", "https://m.example/", "https://m.example/trust/trust-update.json", ""},
		{"https://x.example/t.json", "https://m.example", "https://x.example/t.json", ""},
		{"OFF", "https://m.example", "", "switched off"},
		{"http://x.example/t.json", "https://m.example", "", "https"},
		{"https://u:p@x.example/t.json", "https://m.example", "", "https"},
		{"", "http://m.example", "", "https"},
	}
	for _, c := range cases {
		got, reason := URLFor(c.cfg, c.base)
		if got != c.want || (c.reasonHas != "" && !strings.Contains(reason, c.reasonHas)) {
			t.Errorf("URLFor(%q,%q)=%q,%q want %q (%q)", c.cfg, c.base, got, reason, c.want, c.reasonHas)
		}
	}
}

func TestAGatewayCAFileIsAcceptedOnlyByAPullerOfThatKind(t *testing.T) {
	serve := func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, frame("gateway_ca")) }
	// the default puller (trust_update) refuses it
	p, processed, _, done := newPuller(t, serve, true)
	p.Once(context.Background())
	done()
	if *processed != 0 {
		t.Fatal("a gateway_ca file reached the verifier of the trust_update puller")
	}
	// the gateway CA puller takes it, once
	p, processed, accepted, done := newPuller(t, serve, true)
	defer done()
	p.Kind = fleetsig.KindGatewayCA
	p.Once(context.Background())
	p.Once(context.Background())
	if *processed != 1 || *accepted != 1 {
		t.Fatalf("processed=%d accepted=%d, want 1 and 1", *processed, *accepted)
	}
}

func TestTheGatewayCAPullerNeverProcessesOtherKinds(t *testing.T) {
	for _, kind := range []string{"trust_update", "exec", "update", ""} {
		p, processed, _, done := newPuller(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, frame(kind)) }, true)
		p.Kind = fleetsig.KindGatewayCA
		p.Once(context.Background())
		done()
		if *processed != 0 {
			t.Fatalf("kind %q reached the verifier of the gateway CA puller", kind)
		}
	}
}

func TestURLForPathUsesTheGatewayCAPath(t *testing.T) {
	if got, _ := URLForPath("", "https://m.example/", DefaultGatewayCAPath); got != "https://m.example/trust/gateway-ca.json" {
		t.Fatalf("got %q", got)
	}
	if got, reason := URLForPath("off", "https://m.example", DefaultGatewayCAPath); got != "" || !strings.Contains(reason, "switched off") {
		t.Fatalf("got %q, %q", got, reason)
	}
}
