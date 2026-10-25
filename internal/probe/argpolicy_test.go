package probe

import (
	"strings"
	"testing"
)

func probeOK(binary string, args ...string) error {
	return ValidateDefinition(ProbeDefinition{ID: "t", Binary: binary, Args: args})
}

// Everything a probe author legitimately needs keeps working.
func TestArgPolicy_LegitimateProbesAreAccepted(t *testing.T) {
	cases := [][]string{
		{"docker", "version"},
		{"docker", "info"},
		{"docker", "ps"},
		{"docker", "ps", "-a", "--no-trunc"},
		{"docker", "ps", "-aq"},
		{"docker", "ps", "--format", "{{.Names}}: {{.Status}}"},
		{"docker", "ps", "--format={{.Names}}", "--filter", "name=keycloak"},
		{"docker", "ps", "-n", "5"},
		{"docker", "inspect", "keycloak"},
		{"docker", "inspect", "--format", "{{.Config.Image}}", "keycloak"},
		{"docker", "inspect", "registry.example.com:5000/team/app:1.2@sha256:abcd"},
		{"docker", "images", "--digests"},
		{"docker", "images", "-q"},
		{"kubectl", "version", "--client"},
		{"kubectl", "get", "pods"},
		{"kubectl", "get", "pods", "-n", "kube-system", "-o", "wide"},
		{"kubectl", "get", "pods,services", "-A", "--no-headers"},
		{"kubectl", "get", "deployment/web", "-n", "prod", "-o", "jsonpath={.status.readyReplicas}"},
		{"kubectl", "get", "nodes", "-l", "node-role.kubernetes.io/worker=", "-o", "name"},
		{"kubectl", "describe", "node", "worker-1"},
		{"systemctl", "is-active", "sshd"},
		{"systemctl", "is-enabled", "docker.service"},
		{"systemctl", "status", "nginx", "--no-pager", "-l"},
		{"systemctl", "show", "nginx", "-p", "ActiveState,SubState", "--value"},
		{"systemctl", "status", "getty@tty1.service"},
		{"journalctl", "-u", "sshd", "-n", "50", "--no-pager"},
		{"journalctl", "--unit=nginx", "--since", "1 hour ago", "-p", "err"},
		{"journalctl", "-k", "-n", "20", "--no-pager"},
		{"dpkg-query", "-W", "-f", "${Package} ${Version}\\n", "openssl"},
		{"dpkg-query", "-l", "nginx*"},
		{"dpkg-query", "--version"},
		{"rpm", "-q", "openssl"},
		{"rpm", "-qa"},
		{"rpm", "-qi", "bash"},
		{"rpm", "-q", "--queryformat", "%{NAME}-%{VERSION}\\n", "kernel"},
		{"rpm", "-qf", "/etc/os-release"},
		{"rpm", "--version"},
	}
	for _, c := range cases {
		if err := probeOK(c[0], c[1:]...); err != nil {
			t.Errorf("%v rejected: %v", c, err)
		}
	}
}

// Each of these used to be accepted (the binary alone was the whole check) and
// is root execution, a file read, or a state change on the host.
func TestArgPolicy_DangerousInvocationsAreRefused(t *testing.T) {
	cases := [][]string{
		// docker: run/exec/cp/..., redirect to another daemon, mounts
		{"docker", "run", "-v", "/:/host", "--privileged", "alpine", "chroot", "/host", "sh"},
		{"docker", "run", "alpine"},
		{"docker", "exec", "keycloak", "sh"},
		{"docker", "cp", "keycloak:/etc/passwd", "/tmp/x"},
		{"docker", "rm", "-f", "keycloak"},
		{"docker", "build", "."},
		{"docker", "-H", "tcp://attacker:2375", "ps"},
		{"docker", "--host", "tcp://attacker:2375", "ps"},
		{"docker", "ps", "-H", "tcp://attacker:2375"},
		{"docker", "ps", "--host=tcp://attacker:2375"},
		{"docker", "ps", "--config", "/tmp/evil"},
		{"docker", "ps", "--context", "evil"},
		{"docker", "ps", "-v", "/:/host"},
		{"docker", "ps", "--volume", "/:/host"},
		{"docker", "ps", "--mount", "type=bind,src=/,dst=/h"},
		{"docker", "ps", "--privileged"},
		{"docker", "ps", "--"},
		{"docker"},
		{"docker", ""},
		{"docker", "ps", "keycloak; id"},
		{"docker", "ps", "$(id)"},
		{"docker", "ps", "`id`"},
		{"docker", "ps", "-aH", "x"},
		// kubectl
		{"kubectl", "exec", "pod", "--", "sh"},
		{"kubectl", "apply", "-f", "x.yaml"},
		{"kubectl", "delete", "pod", "x"},
		{"kubectl", "cp", "pod:/etc/passwd", "/tmp/x"},
		{"kubectl", "port-forward", "pod", "8080"},
		{"kubectl", "get", "pods", "--kubeconfig", "/tmp/evil"},
		{"kubectl", "get", "pods", "--server", "https://attacker"},
		{"kubectl", "get", "pods", "-s", "https://attacker"},
		{"kubectl", "get", "pods", "--token", "x"},
		{"kubectl", "get", "pods", "--as", "system:admin"},
		{"kubectl", "get", "pods", "--raw", "/api"},
		{"kubectl", "get", "pods", "-w"},
		{"kubectl", "get", "pods", "-o", "go-template-file=/etc/shadow"},
		{"kubectl", "get", "pods", "-o", "jsonpath-file=/etc/shadow"},
		{"kubectl", "get", "pods", "-o", "custom-columns-file=/etc/shadow"},
		{"kubectl", "get", "pods", "--output=go-template-file=/etc/shadow"},
		{"kubectl", "get", "pods", "--template", "{{.}}"},
		{"kubectl", "get", "pods", "-o"},
		// systemctl
		{"systemctl", "restart", "sshd"},
		{"systemctl", "stop", "sshd"},
		{"systemctl", "disable", "--now", "sshd"},
		{"systemctl", "daemon-reload"},
		{"systemctl", "isolate", "rescue.target"},
		{"systemctl", "edit", "x"},
		{"systemctl", "status", "-H", "root@other"},
		{"systemctl", "status", "--host", "other"},
		{"systemctl", "status", "-M", "container"},
		{"systemctl", "status", "--user"},
		{"systemctl", "status", "--root=/mnt"},
		{"systemctl", "status", "sshd", "--force"},
		{"systemctl"},
		// journalctl
		{"journalctl", "--vacuum-size=1M"},
		{"journalctl", "--vacuum-time=1s"},
		{"journalctl", "--rotate"},
		{"journalctl", "--flush"},
		{"journalctl", "--sync"},
		{"journalctl", "-D", "/var/lib/other"},
		{"journalctl", "--directory=/mnt/other"},
		{"journalctl", "--file", "/tmp/evil.journal"},
		{"journalctl", "--root=/mnt"},
		{"journalctl", "--setup-keys"},
		{"journalctl", "-f"},
		{"journalctl", "--update-catalog"},
		// dpkg-query
		{"dpkg-query", "--admindir=/tmp/evil", "-l"},
		{"dpkg-query", "--root=/mnt", "-l"},
		{"dpkg-query", "--load-avail"},
		{"dpkg-query", "--version", "-l"},
		// rpm
		{"rpm", "--eval", "%(id)"},
		{"rpm", "--eval=%(id)"},
		{"rpm", "-q", "--eval", "%(id)"},
		{"rpm", "-q", "--define", "x %(id)"},
		{"rpm", "-i", "/tmp/evil.rpm"},
		{"rpm", "-U", "/tmp/evil.rpm"},
		{"rpm", "-e", "bash"},
		{"rpm", "--erase", "bash"},
		{"rpm", "-V", "bash"},
		{"rpm", "-a"},
		{"rpm", "-i", "-f", "x"},
		{"rpm", "--version", "-q"},
		{"rpm", "-q", "--queryformat", "%(id)"},
		{"rpm", "-q", "--qf", "$(id)"},
		{"rpm", "-q", "--qf=`id`"},
		{"rpm", "-q", "%(id)"},
		{"rpm", "--root", "/mnt", "-qa"},
		{"rpm", "--rcfile", "/tmp/evil", "-qa"},
		{"rpm", "--import", "key"},
		{"rpm"},
		// the unchanged cat rule still applies
		{"cat", "/etc/shadow"},
		{"cat", "-v", "/etc/os-release"},
	}
	for _, c := range cases {
		if err := probeOK(c[0], c[1:]...); err == nil {
			t.Errorf("%q was accepted, want a refusal", strings.Join(c, " "))
		}
	}
}

func TestArgPolicy_ArgumentLimits(t *testing.T) {
	many := make([]string, 0, 40)
	many = append(many, "ps")
	for i := 0; i < 39; i++ {
		many = append(many, "-a")
	}
	if err := probeOK("docker", many...); err == nil {
		t.Error("more than maxProbeArgs arguments were accepted")
	}
	if err := probeOK("docker", "inspect", strings.Repeat("a", maxProbeArgLength+1)); err == nil {
		t.Error("an over-long argument was accepted")
	}
	if err := probeOK("docker", "inspect", "a\x00b"); err == nil {
		t.Error("an argument with a NUL byte was accepted")
	}
	if err := probeOK("docker", "ps", "--format", "line1\nline2"); err == nil {
		t.Error("a flag value with a control character was accepted")
	}
}

// A flag value must never be able to smuggle in another flag.
func TestArgPolicy_FlagValueCannotBeAFlag(t *testing.T) {
	if err := probeOK("docker", "ps", "--format", "-H"); err == nil {
		t.Error("a value starting with '-' was accepted")
	}
	if err := probeOK("systemctl", "status", "sshd", "-p", "-H"); err == nil {
		t.Error("a value starting with '-' was accepted for systemctl -p")
	}
}

// Execute re-validates, so a definition edited into config.yaml by hand
// can not bypass the policy either.
func TestExecute_RefusesDisallowedArgsBeforeSpawning(t *testing.T) {
	_, err := Execute(t.Context(), ProbeDefinition{ID: t.Name(), Binary: "docker", Args: []string{"run", "--privileged", "alpine"}})
	if err == nil {
		t.Fatal("Execute ran (or tried to run) `docker run --privileged`")
	}
}
