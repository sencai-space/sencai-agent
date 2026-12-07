package gatecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testRunner(t *testing.T) (*Runner, string) {
	t.Helper()
	dir := t.TempDir()
	r := New()
	r.ScriptDir = dir
	r.PolicyPath = filepath.Join(t.TempDir(), "gate-policy.yaml")
	r.OwnerOK = func(os.FileInfo) bool { return true }
	r.HasCap = func(string) bool { return true }
	r.LocalAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("10.1.2.3")} }
	return r, dir
}

func writeScript(t *testing.T, dir, name, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func one(r *Runner, c Check) Result {
	return r.Run(context.Background(), "post", "cid1", 30*time.Second, []Check{c})[0]
}

func TestScriptRunsWithAClearedEnvironmentAndTheGateVariables(t *testing.T) {
	r, dir := testRunner(t)
	t.Setenv("SENCAI_SECRET_TEST", "leak-me")
	p := writeScript(t, dir, "env.sh", "#!/bin/sh\nenv | sort\n", 0o755)
	res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 10})
	if res.Status != StatusOK {
		t.Fatalf("%+v", res)
	}
	if strings.Contains(res.Detail, "leak-me") || strings.Contains(res.Detail, "SENCAI_SECRET_TEST") {
		t.Fatalf("the agent's environment leaked into the script: %q", res.Detail)
	}
	for _, want := range []string{"SENCAI_GATE_PHASE=post", "SENCAI_GATE_CID=cid1", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"} {
		if !strings.Contains(res.Detail, want) {
			t.Fatalf("missing %s in %q", want, res.Detail)
		}
	}
}

func TestScriptExitCodeAndOutput(t *testing.T) {
	r, dir := testRunner(t)
	p := writeScript(t, dir, "bad.sh", "#!/bin/sh\necho no good\nexit 7\n", 0o755)
	res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 10})
	if res.Status != StatusFailed || res.Detail != "no good" || res.ExitCode == nil || *res.ExitCode != 7 {
		t.Fatalf("%+v", res)
	}
}

func TestScriptPathRules(t *testing.T) {
	r, dir := testRunner(t)
	outside := writeScript(t, t.TempDir(), "o.sh", "#!/bin/sh\nexit 0\n", 0o755)
	inside := writeScript(t, dir, "in.sh", "#!/bin/sh\nexit 0\n", 0o755)
	if err := os.Symlink(outside, filepath.Join(dir, "link.sh")); err != nil {
		t.Fatal(err)
	}
	writeScript(t, dir, "gw.sh", "#!/bin/sh\nexit 0\n", 0o775)
	writeScript(t, dir, "noexec.sh", "#!/bin/sh\nexit 0\n", 0o644)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, target, detail string }{
		{"outside the directory", outside, "script_path_not_allowed"},
		{"dot dot", dir + "/../" + filepath.Base(dir) + "/in.sh", "script_path_not_allowed"},
		{"symlink that leaves the directory", filepath.Join(dir, "link.sh"), "script_path_not_allowed"},
		{"group writable", filepath.Join(dir, "gw.sh"), "script_writable_by_others"},
		{"not executable", filepath.Join(dir, "noexec.sh"), "script_not_executable"},
		{"a directory", filepath.Join(dir, "sub"), "script_not_regular_file"},
		{"missing", filepath.Join(dir, "none.sh"), "script_missing"},
		{"the directory prefix without a slash", dir + "x/in.sh", "script_path_not_allowed"},
	}
	for _, c := range cases {
		res := one(r, Check{ID: "c1", Type: TypeScript, Target: c.target, TimeoutS: 5})
		if res.Status != StatusError || res.Detail != c.detail {
			t.Errorf("%s: %+v", c.name, res)
		}
	}
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: inside, TimeoutS: 5}); res.Status != StatusOK {
		t.Fatalf("a valid script runs: %+v", res)
	}
}

func TestScriptMustBeOwnedByRootAndSoMustItsDirectory(t *testing.T) {
	r, dir := testRunner(t)
	p := writeScript(t, dir, "in.sh", "#!/bin/sh\nexit 0\n", 0o755)
	r.OwnerOK = func(os.FileInfo) bool { return false }
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Status != StatusError || res.Detail != "script_dir_not_root_only" {
		t.Fatalf("%+v", res)
	}
	// directory ok, file not
	r.OwnerOK = func(fi os.FileInfo) bool { return fi.IsDir() }
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Status != StatusError || res.Detail != "script_not_owned_by_root" {
		t.Fatalf("%+v", res)
	}
}

func TestScriptTimeoutIsReported(t *testing.T) {
	r, dir := testRunner(t)
	p := writeScript(t, dir, "slow.sh", "#!/bin/sh\nsleep 5\n", 0o755)
	res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 1})
	if res.Status != StatusTimeout {
		t.Fatalf("%+v", res)
	}
}

func TestDetailIsCutToTwoKiBAndControlCharactersAreRemoved(t *testing.T) {
	r, dir := testRunner(t)
	p := writeScript(t, dir, "loud.sh", "#!/bin/sh\nprintf '\\033[31m'\nhead -c 5000 /dev/zero | tr '\\0' 'a'\n", 0o755)
	res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 10})
	if len(res.Detail) > MaxDetail || strings.ContainsRune(res.Detail, 0x1b) {
		t.Fatalf("detail not cleaned: len=%d", len(res.Detail))
	}
}

func TestProbeIsCheckedAgainstTheAgentAllowList(t *testing.T) {
	r, _ := testRunner(t)
	res := one(r, Check{ID: "c1", Type: TypeProbe, Target: "sh", Args: []string{"-c", "id"}, TimeoutS: 5})
	if res.Status != StatusError || res.Detail != "probe_not_allowed" {
		t.Fatalf("%+v", res)
	}
	res = one(r, Check{ID: "c1", Type: TypeProbe, Target: "systemctl", Args: []string{"restart", "sshd"}, TimeoutS: 5})
	if res.Status != StatusError || res.Detail != "probe_not_allowed" {
		t.Fatalf("a binary on the list with a forbidden subcommand: %+v", res)
	}
	res = one(r, Check{ID: "c1", Type: TypeProbe, Target: "cat", Args: []string{"/etc/shadow"}, TimeoutS: 5})
	if res.Status != StatusError {
		t.Fatalf("%+v", res)
	}
}

func TestServiceAndContainerNamesAreValidated(t *testing.T) {
	r, _ := testRunner(t)
	for _, bad := range []string{"", "-h", "a b", "x;id", "../x", strings.Repeat("a", 200)} {
		if res := one(r, Check{ID: "c1", Type: TypeServiceActive, Target: bad, TimeoutS: 5}); res.Status != StatusError || res.Detail != "unit_name_not_allowed" {
			t.Errorf("unit %q: %+v", bad, res)
		}
	}
	for _, bad := range []string{"", "a b", "x$y", "/etc"} {
		if res := one(r, Check{ID: "c1", Type: TypeDockerPS, Target: bad, TimeoutS: 5}); res.Status != StatusError || res.Detail != "container_name_not_allowed" {
			t.Errorf("container %q: %+v", bad, res)
		}
	}
}

func TestHTTPAgentTargetRestrictions(t *testing.T) {
	r, _ := testRunner(t)
	cases := []struct{ target, detail string }{
		{"http://localhost:8080/", "host_must_be_an_ip_address"},
		{"http://example.com/", "host_must_be_an_ip_address"},
		{"http://[fe80::1%25eth0]/", "host_must_be_an_ip_address"},
		{"http://8.8.8.8/", "address_not_allowed"},
		{"http://10.9.9.9/", "address_not_allowed"},
		{"ftp://127.0.0.1/", "url_not_allowed"},
		{"http://user:pw@127.0.0.1/", "url_not_allowed"},
	}
	for _, c := range cases {
		if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: c.target, TimeoutS: 5}); res.Status != StatusError || res.Detail != c.detail {
			t.Errorf("%s: %+v", c.target, res)
		}
	}
}

func TestHTTPAgentReturnsOnlyStatusAndMatchNeverTheBody(t *testing.T) {
	r, _ := testRunner(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if len(req.Header.Get("Authorization")) > 0 || req.Header.Get("Cookie") != "" {
			t.Errorf("a gate request carries no credentials")
		}
		_, _ = w.Write([]byte("UP secret-token-in-body"))
	}))
	defer srv.Close()
	allowPorts(t, r, srv.URL)
	res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: srv.URL + "/health", Expect: "200", Contains: "UP", TimeoutS: 5})
	if res.Status != StatusOK || res.Detail != "status 200, match true" {
		t.Fatalf("%+v", res)
	}
	res = one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: srv.URL, Expect: "200", Contains: "DOWN", TimeoutS: 5})
	if res.Status != StatusFailed || res.Detail != "status 200, match false" || strings.Contains(res.Detail, "secret") {
		t.Fatalf("%+v", res)
	}
	res = one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: srv.URL, Expect: "204", TimeoutS: 5})
	if res.Status != StatusFailed || res.Detail != "status 200, match true" {
		t.Fatalf("%+v", res)
	}
}

func TestHTTPAgentDoesNotFollowRedirects(t *testing.T) {
	r, _ := testRunner(t)
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, target.URL, http.StatusFound)
	}))
	defer srv.Close()
	allowPorts(t, r, srv.URL)
	res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: srv.URL, Expect: "302", TimeoutS: 5})
	if res.Status != StatusOK || hit {
		t.Fatalf("the redirect is the answer, it is never followed: %+v hit=%v", res, hit)
	}
}

func TestHTTPAgentPolicyFileWidensTheTargetsOnlyWhenRootOwnedAndNotWritable(t *testing.T) {
	r, _ := testRunner(t)
	target := "http://10.20.30.40/"
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 1}); res.Detail != "address_not_allowed" {
		t.Fatalf("%+v", res)
	}
	if err := os.WriteFile(r.PolicyPath, []byte("http_allow_cidrs:\n  - 10.20.30.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Client = func(bool, time.Duration) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}}, nil
		})}
	}
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 1}); res.Status != StatusOK {
		t.Fatalf("an allowed CIDR: %+v", res)
	}
	if err := os.Chmod(r.PolicyPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 1}); res.Detail != "address_not_allowed" {
		t.Fatalf("a world-writable policy widens nothing: %+v", res)
	}
	if err := os.Chmod(r.PolicyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	r.OwnerOK = func(fi os.FileInfo) bool { return fi.IsDir() }
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 1}); res.Detail != "address_not_allowed" {
		t.Fatalf("a policy that is not root-owned widens nothing: %+v", res)
	}
}

// allowPorts writes a root-owned gate policy that allows the given ports of http_agent URLs.
func allowPorts(t *testing.T, r *Runner, rawURLs ...string) {
	t.Helper()
	body := "http_allow_ports:\n"
	for _, raw := range rawURLs {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		body += "  - " + u.Port() + "\n"
	}
	if err := os.WriteFile(r.PolicyPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLimiterAllowsSixtyPerHourPerType(t *testing.T) {
	r, dir := testRunner(t)
	p := writeScript(t, dir, "ok.sh", "#!/bin/sh\nexit 0\n", 0o755)
	now := time.Now()
	r.Now = func() time.Time { return now }
	for i := 0; i < RatePerHour; i++ {
		if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Status != StatusOK {
			t.Fatalf("call %d: %+v", i, res)
		}
	}
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Status != StatusError || res.Detail != "rate_limited" {
		t.Fatalf("%+v", res)
	}
	// another type has its own allowance, and the hour passes
	if res := one(r, Check{ID: "c1", Type: TypeServiceActive, Target: "-x", TimeoutS: 5}); res.Detail == "rate_limited" {
		t.Fatalf("limiter is per check type")
	}
	now = now.Add(61 * time.Minute)
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Status != StatusOK {
		t.Fatalf("%+v", res)
	}
}

func TestTotalBudgetStopsTheLaterChecksButTheEarlierOnesStay(t *testing.T) {
	r, dir := testRunner(t)
	slow := writeScript(t, dir, "slow.sh", "#!/bin/sh\nsleep 5\n", 0o755)
	fast := writeScript(t, dir, "fast.sh", "#!/bin/sh\nexit 0\n", 0o755)
	rs := r.Run(context.Background(), "post", "cid", 1*time.Second, []Check{
		{ID: "c1", Type: TypeScript, Target: slow, TimeoutS: 10},
		{ID: "c2", Type: TypeScript, Target: fast, TimeoutS: 10},
	})
	if len(rs) != 2 || rs[0].Status != StatusTimeout || rs[1].Status != StatusTimeout || !strings.Contains(rs[1].Detail, "total time") {
		t.Fatalf("%+v", rs)
	}
}

func TestAFailedCheckDoesNotStopTheNextOne(t *testing.T) {
	r, dir := testRunner(t)
	bad := writeScript(t, dir, "bad.sh", "#!/bin/sh\nexit 1\n", 0o755)
	good := writeScript(t, dir, "good.sh", "#!/bin/sh\nexit 0\n", 0o755)
	rs := r.Run(context.Background(), "pre", "cid", 30*time.Second, []Check{
		{ID: "a", Type: TypeScript, Target: bad, TimeoutS: 5},
		{ID: "b", Type: TypeScript, Target: good, TimeoutS: 5},
	})
	if rs[0].Status != StatusFailed || rs[1].Status != StatusOK || Passed(rs) {
		t.Fatalf("%+v", rs)
	}
}

func TestProbeNeedsTheLocalProbeCapability(t *testing.T) {
	r, _ := testRunner(t)
	r.HasCap = func(c string) bool { return c != "probe" }
	res := one(r, Check{ID: "c1", Type: TypeProbe, Target: "systemctl", Args: []string{"is-active", "ssh"}, TimeoutS: 5})
	if res.Status != StatusError || res.Detail != "probe_capability_missing" {
		t.Fatalf("%+v", res)
	}
}

func TestRefusedChecksDoNotUseUpTheAllowance(t *testing.T) {
	r, _ := testRunner(t)
	for i := 0; i < RatePerHour+5; i++ {
		if res := one(r, Check{ID: "c1", Type: TypeScript, Target: "/etc/passwd", TimeoutS: 5}); res.Detail != "script_path_not_allowed" {
			t.Fatalf("call %d: %+v", i, res)
		}
	}
}

func TestTimeoutKillsTheWholeProcessGroup(t *testing.T) {
	r, dir := testRunner(t)
	marker := filepath.Join(t.TempDir(), "child-survived")
	p := writeScript(t, dir, "fork.sh", "#!/bin/sh\n(sleep 2; touch "+marker+") &\nsleep 30\n", 0o755)
	res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 1})
	if res.Status != StatusTimeout {
		t.Fatalf("%+v", res)
	}
	time.Sleep(3 * time.Second)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a child of the script outlived the timeout")
	}
}

// ---- VM-A07b -----------------------------------------------------------------------------------------------------

// S3: http_agent is a root-side GET with a 1-bit answer. Ports other than a small standard set need the host's own
// policy (http_allow_ports), so a gate cannot be used to scan the loopback.
func TestHTTPAgentRefusesPortsOutsideTheStandardSetUnlessThePolicyAllowsThem(t *testing.T) {
	r, _ := testRunner(t)
	r.Client = func(bool, time.Duration) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}}, nil
		})}
	}
	for _, target := range []string{"http://127.0.0.1/", "https://127.0.0.1/", "http://127.0.0.1:80/", "http://127.0.0.1:8080/h", "https://127.0.0.1:8443/", "http://127.0.0.1:3000/", "http://127.0.0.1:8000/", "http://[::1]:443/"} {
		if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 2}); res.Status != StatusOK {
			t.Errorf("standard port %s: %+v", target, res)
		}
	}
	for _, target := range []string{"http://127.0.0.1:22/", "http://127.0.0.1:3306/", "http://127.0.0.1:6379/", "http://127.0.0.1:9200/", "http://127.0.0.1:2375/", "http://127.0.0.1:65535/"} {
		if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 2}); res.Status != StatusError || res.Detail != "port_not_allowed" {
			t.Errorf("%s: %+v", target, res)
		}
	}
	if err := os.WriteFile(r.PolicyPath, []byte("http_allow_ports: [9200]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: "http://127.0.0.1:9200/", TimeoutS: 2}); res.Status != StatusOK {
		t.Fatalf("a port of the host policy: %+v", res)
	}
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: "http://127.0.0.1:6379/", TimeoutS: 2}); res.Detail != "port_not_allowed" {
		t.Fatalf("only the listed port: %+v", res)
	}
	// a policy that is writable by others widens nothing
	if err := os.Chmod(r.PolicyPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: "http://127.0.0.1:9200/", TimeoutS: 2}); res.Detail != "port_not_allowed" {
		t.Fatalf("%+v", res)
	}
}

// S3: the cloud metadata addresses are never a target, not even when the host policy lists their range or the address is
// assigned to an interface.
func TestHTTPAgentNeverReachesTheMetadataAddress(t *testing.T) {
	r, _ := testRunner(t)
	if err := os.WriteFile(r.PolicyPath, []byte("http_allow_cidrs:\n  - 169.254.0.0/16\n  - fd00:ec2::/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.LocalAddrs = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("169.254.170.2")}
	}
	if err := os.WriteFile(r.PolicyPath, []byte("http_allow_cidrs:\n  - 169.254.0.0/16\n  - fd00:ec2::/32\n  - 100.64.0.0/10\n  - 168.63.129.0/24\n  - 192.0.0.0/24\n  - 64:ff9b::/96\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.LocalAddrs = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("168.63.129.16"), netip.MustParseAddr("192.0.0.192"), netip.MustParseAddr("64:ff9b::a9fe:a9fe")}
	}
	for _, target := range []string{"http://169.254.169.254/latest/meta-data/", "http://[fd00:ec2::254]/latest", "http://169.254.170.2/v2/credentials", "http://[::ffff:169.254.169.254]/",
		"http://100.100.100.200/latest/meta-data/", "http://168.63.129.16/machine?comp=goalstate", "http://192.0.0.192/latest/", "http://169.254.1.1/", "http://[64:ff9b::a9fe:a9fe]/",
		"http://[64:ff9b::a64:64c8]/", "http://[64:ff9b:1::a9fe:a9fe]/", "http://[fe80::1]/"} {
		if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 2}); res.Status != StatusError || res.Detail != "address_not_allowed" {
			t.Errorf("%s: %+v", target, res)
		}
	}
}

func TestRefusedHTTPAgentChecksDoNotUseUpTheAllowance(t *testing.T) {
	r, _ := testRunner(t)
	for i := 0; i < RatePerHour+5; i++ {
		if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: "http://127.0.0.1:22/", TimeoutS: 2}); res.Detail != "port_not_allowed" {
			t.Fatalf("call %d: %+v", i, res)
		}
	}
	for i := 0; i < RatePerHour+5; i++ {
		if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: "http://8.8.8.8/", TimeoutS: 2}); res.Detail != "address_not_allowed" {
			t.Fatalf("call %d: %+v", i, res)
		}
	}
}

// S5: every directory between / and the script must be root-owned and not writable by others (a sticky directory like
// /tmp is the usual exception), not just the script directory itself.
func TestEveryDirectoryOnTheWayToAScriptIsChecked(t *testing.T) {
	r, dir := testRunner(t)
	sub := filepath.Join(dir, "team")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	p := writeScript(t, sub, "ok.sh", "#!/bin/sh\nexit 0\n", 0o755)
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Status != StatusOK {
		t.Fatalf("a script in a root-only subdirectory runs: %+v", res)
	}
	if err := os.Chmod(sub, 0o775); err != nil {
		t.Fatal(err)
	}
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Status != StatusError || res.Detail != "script_dir_not_root_only" {
		t.Fatalf("a group-writable subdirectory: %+v", res)
	}
	if err := os.Chmod(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// a subdirectory that is not owned by root
	r.OwnerOK = func(fi os.FileInfo) bool { return fi.Name() != "team" }
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Detail != "script_dir_not_root_only" {
		t.Fatalf("a subdirectory of another owner: %+v", res)
	}
	// ... and so is a writable parent of the script directory
	r.OwnerOK = func(os.FileInfo) bool { return true }
	parent := filepath.Dir(dir)
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(parent, 0o700) }()
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Detail != "script_dir_not_root_only" {
		t.Fatalf("a world-writable parent of the script directory: %+v", res)
	}
}

func TestAHardLinkedScriptIsRefused(t *testing.T) {
	r, dir := testRunner(t)
	p := writeScript(t, dir, "a.sh", "#!/bin/sh\nexit 0\n", 0o755)
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Status != StatusOK {
		t.Fatalf("%+v", res)
	}
	if err := os.Link(p, filepath.Join(t.TempDir(), "elsewhere.sh")); err != nil {
		t.Skip("hard links not possible here: ", err)
	}
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5}); res.Status != StatusError || res.Detail != "script_hard_linked" {
		t.Fatalf("another name for the same file can be edited by whoever owns the other directory: %+v", res)
	}
}

// S5: what was checked is what runs. The script is opened once (O_NOFOLLOW) and executed through that descriptor: a
// file swapped into the path between the check and the exec is not executed.
func TestTheCheckedFileIsTheOneThatRuns(t *testing.T) {
	r, dir := testRunner(t)
	p := writeScript(t, dir, "real.sh", "#!/bin/sh\necho original\n", 0o755)
	f, resolved, err := r.openScript(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	evil := writeScript(t, dir, "evil.sh", "#!/bin/sh\necho swapped\n", 0o755)
	if err := os.Rename(evil, p); err != nil {
		t.Fatal(err)
	}
	res := run(context.Background(), f, resolved, nil, []string{"PATH=" + safePath})
	if strings.TrimSpace(res.Out) != "original" || res.Exit != 0 {
		t.Fatalf("a swapped file ran: %+v", res)
	}
}

func TestAScriptThatIsASymlinkAtOpenTimeIsNotFollowed(t *testing.T) {
	r, dir := testRunner(t)
	target := writeScript(t, dir, "t.sh", "#!/bin/sh\nexit 0\n", 0o755)
	// O_NOFOLLOW: even a symlink that stays inside the directory is resolved BEFORE the open, never by it
	link := filepath.Join(dir, "l.sh")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f, resolved, err := r.openScript(link)
	if err != nil {
		t.Fatalf("a symlink inside the directory resolves to the real file: %v", err)
	}
	defer f.Close()
	if resolved != target {
		t.Fatalf("resolved %q, want %q", resolved, target)
	}
}

// W4: the host policy that widens a gate's reach is held to the rules of a script: a writable directory above it, or a
// symlink in its place, makes it count for nothing.
func TestThePolicyFileNeedsARootOnlyDirectoryChainAndNoSymlink(t *testing.T) {
	r, _ := testRunner(t)
	target := "http://10.20.30.40/"
	dir := filepath.Dir(r.PolicyPath)
	if err := os.WriteFile(r.PolicyPath, []byte("http_allow_cidrs:\n  - 10.20.30.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Client = func(bool, time.Duration) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}}, nil
		})}
	}
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 1}); res.Status != StatusOK {
		t.Fatalf("setup: %+v", res)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 1}); res.Detail != "address_not_allowed" {
		t.Fatalf("a policy in a directory anybody may write to widens nothing: %+v", res)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real.yaml")
	if err := os.Rename(r.PolicyPath, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, r.PolicyPath); err != nil {
		t.Fatal(err)
	}
	if res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: target, TimeoutS: 1}); res.Detail != "address_not_allowed" {
		t.Fatalf("a policy that is a symlink widens nothing: %+v", res)
	}
}

// W-mutants: O_NOFOLLOW and the SameFile re-check are what close the window between "resolved" and "opened".
func TestAScriptSwappedForASymlinkAtOpenTimeIsRefused(t *testing.T) {
	r, dir := testRunner(t)
	p := writeScript(t, dir, "s.sh", "#!/bin/sh\nexit 0\n", 0o755)
	outside := writeScript(t, t.TempDir(), "evil.sh", "#!/bin/sh\necho pwned\n", 0o755)
	r.beforeOpen = func(path string) {
		_ = os.Remove(path)
		if err := os.Symlink(outside, path); err != nil {
			t.Fatal(err)
		}
	}
	f, _, err := r.openScript(p)
	if err == nil {
		f.Close()
		t.Fatal("O_NOFOLLOW must refuse a symlink put in place after the path was resolved")
	}
	if err.Error() != "script_missing" {
		t.Fatalf("%v", err)
	}
}

func TestAScriptSwappedAfterItWasOpenedIsRefused(t *testing.T) {
	r, dir := testRunner(t)
	p := writeScript(t, dir, "s.sh", "#!/bin/sh\nexit 0\n", 0o755)
	other := writeScript(t, dir, "o.sh", "#!/bin/sh\necho other\n", 0o755)
	r.afterOpen = func(path string) {
		if err := os.Rename(other, path); err != nil {
			t.Fatal(err)
		}
	}
	f, _, err := r.openScript(p)
	if err == nil {
		f.Close()
		t.Fatal("the descriptor is no longer the file the path names: it must be refused")
	}
	if err.Error() != "script_changed" {
		t.Fatalf("%v", err)
	}
}

// SEC-89 N4: a bare command name is resolved in the fixed directories, never through the PATH of the agent's own process.
func TestABareCommandNameIgnoresThePathOfTheAgent(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "systemctl")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho HIJACKED\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	res := run(context.Background(), nil, "systemctl", []string{"is-active", "--", "ssh"}, safeEnv)
	if strings.Contains(res.Out, "HIJACKED") {
		t.Fatalf("a file found through the agent's PATH was executed: %q", res.Out)
	}
	if res := run(context.Background(), nil, "no-such-command-sec89", nil, safeEnv); res.StartErr == nil || res.Exit != -1 {
		t.Fatalf("an unknown command must fail to start, got %+v", res)
	}
}

// VULN-77: a check that does not pass says why, from facts the agent knows (exit code, signal, time limit, refusal),
// never from what the check printed.
func TestReasonOfAFailedCheckNeverCarriesWhatTheCheckPrinted(t *testing.T) {
	r, dir := testRunner(t)
	const canary = "CANARY-SECRET-OUTPUT"
	cases := []struct {
		name, body, wantStatus, wantReason string
		timeoutS                           int
		wantExit                           *int
	}{
		{"exit_nonzero", "#!/bin/sh\necho " + canary + "\nexit 3\n", StatusFailed, ReasonExitNonzero, 10, intp(3)},
		// what happened on the reference environment: k3s lives in /usr/local/bin, which the gate PATH does not hold
		{"command_not_found", "#!/bin/sh\necho " + canary + "\nk3s-not-on-the-gate-path kubectl get nodes\n", StatusFailed, ReasonCommandNotFound, 10, intp(127)},
		{"not_executable", "#!/bin/sh\necho " + canary + "\nexit 126\n", StatusFailed, ReasonCommandNotExec, 10, intp(126)},
		{"killed_by_signal", "#!/bin/sh\necho " + canary + "\nkill -9 $$\n", StatusFailed, ReasonKilledBySignal, 10, nil},
		{"timeout", "#!/bin/sh\necho " + canary + "\nsleep 5\n", StatusTimeout, ReasonTimeout, 1, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeScript(t, dir, tc.name+".sh", tc.body, 0o755)
			res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: tc.timeoutS})
			if res.Status != tc.wantStatus || res.Reason != tc.wantReason {
				t.Fatalf("want %s/%s, got %+v", tc.wantStatus, tc.wantReason, res)
			}
			if tc.wantExit != nil && (res.ExitCode == nil || *res.ExitCode != *tc.wantExit) {
				t.Fatalf("exit code: %+v", res)
			}
			if !rePlainReason.MatchString(res.Reason) || strings.Contains(res.Reason, canary) {
				t.Fatalf("the reason is not a plain code: %q", res.Reason)
			}
		})
	}
}

func TestReasonOfARefusedScriptIsTheRefusalCode(t *testing.T) {
	r, dir := testRunner(t)
	for name, want := range map[string]string{"missing.sh": "script_missing", "plain.sh": "script_not_executable"} {
		p := filepath.Join(dir, name)
		if name == "plain.sh" {
			p = writeScript(t, dir, name, "#!/bin/sh\nexit 0\n", 0o644)
		}
		res := one(r, Check{ID: "c1", Type: TypeScript, Target: p, TimeoutS: 5})
		if res.Status != StatusError || res.Reason != want {
			t.Fatalf("%s: want error/%s, got %+v", name, want, res)
		}
	}
	res := one(r, Check{ID: "c2", Type: TypeScript, Target: "/etc/passwd", TimeoutS: 5})
	if res.Reason != "script_path_not_allowed" {
		t.Fatalf("%+v", res)
	}
}

func TestReasonIsEmptyForAPassedCheckAndSetForTheOtherTypes(t *testing.T) {
	r, dir := testRunner(t)
	ok := writeScript(t, dir, "ok.sh", "#!/bin/sh\nexit 0\n", 0o755)
	if res := one(r, Check{ID: "c1", Type: TypeScript, Target: ok, TimeoutS: 5}); res.Status != StatusOK || res.Reason != "" {
		t.Fatalf("%+v", res)
	}
	// a program that is not in the fixed directories
	if res := run(context.Background(), nil, "no-such-command-vuln77", nil, safeEnv); startReason(res.StartErr) != ReasonCommandNotFound {
		t.Fatalf("%+v", res)
	}
	if res := one(r, Check{ID: "c2", Type: TypeServiceActive, Target: "bad name!"}); res.Reason != "unit_name_not_allowed" {
		t.Fatalf("%+v", res)
	}
	if res := one(r, Check{ID: "c3", Type: "nonsense"}); res.Status != StatusError || res.Reason != ReasonUnknownType {
		t.Fatalf("%+v", res)
	}
}

func TestHTTPAgentReasons(t *testing.T) {
	r, _ := testRunner(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	allowPorts(t, r, srv.URL)
	res := one(r, Check{ID: "c1", Type: TypeHTTPAgent, Target: srv.URL, Expect: "200", TimeoutS: 5})
	if res.Status != StatusFailed || res.Reason != ReasonHTTPMismatch {
		t.Fatalf("%+v", res)
	}
	if res := one(r, Check{ID: "c2", Type: TypeHTTPAgent, Target: "http://example.invalid/"}); res.Reason != "host_must_be_an_ip_address" {
		t.Fatalf("%+v", res)
	}
}
