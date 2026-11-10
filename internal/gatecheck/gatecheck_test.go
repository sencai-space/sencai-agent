package gatecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
