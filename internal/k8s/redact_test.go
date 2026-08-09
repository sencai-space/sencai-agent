package k8s

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestRedactURL(t *testing.T) {
	const pw = "hunter2"

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "no userinfo is returned byte-for-byte",
			raw:  "https://app.sencai.space",
			want: "https://app.sencai.space",
		},
		{
			name: "well-formed userinfo keeps the username, masks the password",
			raw:  "https://svc:" + pw + "@app.sencai.space/api/v1",
			want: "https://svc:xxxxx@app.sencai.space/api/v1",
		},
		{
			// url.Parse yields Scheme="svc", Opaque="hunter2@host" and a nil
			// User here — the shape that walked through the previous
			// "err != nil || u.User == nil" check untouched.
			name: "opaque URL (no scheme) still loses its userinfo",
			raw:  "svc:" + pw + "@backend.internal/api/v1",
			want: "[redacted]@backend.internal/api/v1",
		},
		{
			name: "unparseable URL still loses its userinfo",
			raw:  "http://svc:" + pw + "@backend.internal:notaport/api/v1",
			want: "http://[redacted]@backend.internal:notaport/api/v1",
		},
		{
			// The LAST '@' in the authority wins, so a password containing
			// '@' is removed in full rather than half-printed.
			name: "password containing @ is fully removed",
			raw:  "http://svc:p@ss" + pw + "@backend.internal:notaport/x",
			want: "http://[redacted]@backend.internal:notaport/x",
		},
		{
			// '@' after the authority is not userinfo, so redacting from it
			// would cost the operator the hostname for no benefit.
			name: "an @ in the path does not swallow the host",
			raw:  "http://backend.internal:notaport/mail/a@b",
			want: "http://backend.internal:notaport/mail/a@b",
		},
		{
			name: "malformed but credential-free input is left readable",
			raw:  "htp:/backend.internal",
			want: "htp:/backend.internal",
		},
		{
			name: "empty",
			raw:  "",
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := redactURL(tc.raw)
			if got != tc.want {
				t.Errorf("redactURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			if strings.Contains(got, pw) {
				t.Errorf("redactURL(%q) leaks the password: %q", tc.raw, got)
			}
		})
	}
}

// TestRedactURLError covers the wrapper for the errors net/http hands back,
// whose own URL field is raw when the URL never parsed.
func TestRedactURLError(t *testing.T) {
	const pw = "hunter2"
	raw := "http://svc:" + pw + "@backend.internal:notaport/api/v1"

	_, parseErr := url.Parse(raw)
	if parseErr == nil {
		t.Fatalf("url.Parse(%q) = nil error — this test's premise no longer holds", raw)
	}
	if !strings.Contains(parseErr.Error(), pw) {
		t.Fatalf("url.Parse's error no longer carries the raw URL, so this wrapper is asserting nothing: %v", parseErr)
	}

	got := redactURLError(parseErr).Error()
	if strings.Contains(got, pw) {
		t.Errorf("redactURLError() leaks the password: %v", got)
	}
	if !strings.Contains(got, redactedUserinfo) {
		t.Errorf("redactURLError() = %q, want the userinfo replaced by %s", got, redactedUserinfo)
	}
	// The nested cause is what an operator needs; it must survive.
	if !strings.Contains(got, "invalid port") {
		t.Errorf("redactURLError() = %q, want url.Parse's own reason preserved", got)
	}

	t.Run("non-url error is returned unchanged", func(t *testing.T) {
		plain := fmt.Errorf("something else entirely")
		if got := redactURLError(plain); got != plain {
			t.Errorf("redactURLError(%v) = %v, want the same error back", plain, got)
		}
	})
}
