package netproxy_test

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/sencai/sencai-agent/internal/netproxy"
)

// TestHelperProxyDecision is not a test of its own: it is the child process of
// TestProductionDefaultReadsTheRealEnvironment. net/http reads the proxy
// environment once per process, so the only way to prove that the default function
// really follows HTTPS_PROXY / NO_PROXY is a fresh process per environment.
func TestHelperProxyDecision(t *testing.T) {
	if os.Getenv("NETPROXY_HELPER") != "1" {
		t.Skip("helper process of TestProductionDefaultReadsTheRealEnvironment")
	}
	req, err := http.NewRequest(http.MethodGet, os.Getenv("NETPROXY_URL"), nil)
	if err != nil {
		fmt.Println("bad-url:", err)
		return
	}
	u, err := netproxy.ForRequest(req)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println("proxy:", netproxy.Describe(u))
}

func TestProductionDefaultReadsTheRealEnvironment(t *testing.T) {
	cases := []struct {
		name string
		env  []string
		url  string
		want string // prefix of the helper's answer
	}{
		{"HTTPS_PROXY is used for an https request", []string{"HTTPS_PROXY=http://proxy.corp:3128"}, "https://fleet.sencai.space:4400/ws", "proxy: http://proxy.corp:3128"},
		{"lower case https_proxy is used", []string{"https_proxy=http://proxy.corp:3128"}, "https://fleet.sencai.space:4400/ws", "proxy: http://proxy.corp:3128"},
		{"a proxy without a scheme means http://", []string{"HTTPS_PROXY=proxy.corp:3128"}, "https://fleet.sencai.space:4400/ws", "proxy: http://proxy.corp:3128"},
		{"NO_PROXY with the exact host", []string{"HTTPS_PROXY=http://proxy.corp:3128", "NO_PROXY=fleet.sencai.space"}, "https://fleet.sencai.space:4400/ws", "proxy: none"},
		{"NO_PROXY with a domain suffix", []string{"HTTPS_PROXY=http://proxy.corp:3128", "NO_PROXY=.sencai.space"}, "https://fleet.sencai.space:4400/ws", "proxy: none"},
		{"NO_PROXY for another host does not exempt this one", []string{"HTTPS_PROXY=http://proxy.corp:3128", "NO_PROXY=.example.org,10.0.0.0/8"}, "https://fleet.sencai.space:4400/ws", "proxy: http://proxy.corp:3128"},
		{"HTTP_PROXY alone is not used for https", []string{"HTTP_PROXY=http://proxy.corp:3128"}, "https://fleet.sencai.space:4400/ws", "proxy: none"},
		{"loopback is never proxied", []string{"HTTPS_PROXY=http://proxy.corp:3128"}, "https://127.0.0.1:4400/ws", "proxy: none"},
		{"no proxy configured", nil, "https://fleet.sencai.space:4400/ws", "proxy: none"},
		{"credentials are not part of the description", []string{"HTTPS_PROXY=http://alice:hunter2pw@proxy.corp:3128"}, "https://fleet.sencai.space:4400/ws", "proxy: http://proxy.corp:3128"},
		{"a socks5 proxy is refused with a reason", []string{"HTTPS_PROXY=socks5://proxy.corp:1080"}, "https://fleet.sencai.space:4400/ws", "error: proxy socks5://proxy.corp:1080: only http:// proxies"},
		{"an https proxy is refused with a reason", []string{"HTTPS_PROXY=https://proxy.corp:3129"}, "https://fleet.sencai.space:4400/ws", "error: proxy https://proxy.corp:3129: only http:// proxies"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProxyDecision$")
			// An explicit, minimal environment: nothing the developer's or CI's shell
			// exports can reach the child.
			cmd.Env = append([]string{"NETPROXY_HELPER=1", "NETPROXY_URL=" + tc.url}, tc.env...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("helper process failed: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), tc.want) {
				t.Errorf("helper said:\n%s\nwant a line starting %q", out, tc.want)
			}
			if strings.Contains(string(out), "hunter2pw") || strings.Contains(string(out), "alice") {
				t.Errorf("credentials leaked into the output:\n%s", out)
			}
		})
	}
}

func TestForRequestPropagatesAFailureWithoutCredentials(t *testing.T) {
	old := netproxy.FromEnvironment
	defer func() { netproxy.FromEnvironment = old }()
	t.Setenv("HTTPS_PROXY", "http://carol:t0pSecretPw@proxy.corp:3128")
	netproxy.FromEnvironment = func(*http.Request) (*url.URL, error) {
		return nil, fmt.Errorf("invalid proxy address %q", "carol:t0pSecretPw@proxy.corp:3128")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://fleet.sencai.space/ws", nil)
	_, err := netproxy.ForRequest(req)
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "t0pSecretPw") {
		t.Errorf("the password is in the error: %v", err)
	}
}

func TestDescribe(t *testing.T) {
	if got := netproxy.Describe(nil); got != "none" {
		t.Errorf("Describe(nil) = %q", got)
	}
	u, _ := url.Parse("http://bob:s3cret@proxy.corp:3128/path?x=1")
	if got := netproxy.Describe(u); got != "http://proxy.corp:3128" {
		t.Errorf("Describe = %q, want scheme and host only", got)
	}
}

func TestScrubRemovesCredentialsOfEveryConfiguredProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://dave:pa%40ss-word@proxy.corp:3128")
	t.Setenv("http_proxy", "erin:another9secret@other.corp:8080")
	text := `Post "https://gw/enroll": proxyconnect tcp: dial tcp proxy.corp:3128: ` +
		`auth dave:pa%40ss-word and also dave:pa@ss-word then erin:another9secret and bare another9secret`
	got := netproxy.Scrub(text)
	for _, leaked := range []string{"pa%40ss-word", "pa@ss-word", "another9secret"} {
		if strings.Contains(got, leaked) {
			t.Errorf("%q survived Scrub: %s", leaked, got)
		}
	}
	if !strings.Contains(got, "proxy.corp:3128") {
		t.Errorf("Scrub must leave the host (useful for diagnosis), got %s", got)
	}
}

func TestScrubWithoutCredentialsIsANoOp(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.corp:3128")
	t.Setenv("https_proxy", "")
	in := "dial tcp proxy.corp:3128: connect: connection refused"
	if got := netproxy.Scrub(in); got != in {
		t.Errorf("Scrub changed %q to %q", in, got)
	}
}
