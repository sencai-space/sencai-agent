package secretdelivery

import (
	"errors"
	"regexp"
	"testing"
)

// TestHostTargetSHA256Golden pins §3.4's two golden target hashes.
func TestHostTargetSHA256Golden(t *testing.T) {
	cases := []struct {
		name   string
		target Target
		want   string
	}{
		{"file", Target{Method: MethodFile, Path: goldenFilePath}, goldenFileTargetSHA},
		{"env_var", Target{Method: MethodEnvVar, Unit: "app.service", Name: "DB_PASSWORD"}, goldenEnvTargetSHA},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TargetSHA256(goldenAgentID, tc.target)
			if err != nil {
				t.Fatalf("TargetSHA256: %v", err)
			}
			if got != tc.want {
				t.Fatalf("TargetSHA256 = %s, want %s", got, tc.want)
			}
		})
	}
	other, err := TargetSHA256("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Target{Method: MethodFile, Path: goldenFilePath})
	if err != nil || other == goldenFileTargetSHA {
		t.Fatalf("the same path on another agent hashed to %s (%v) — the hash must bind the host", other, err)
	}
}

// TestHostSerialKey — the contract gives no golden serial key, so these
// values were computed with coreutils, independently of this code:
//
//	printf 'file\n/run/sencai-secrets/app/db-password' | sha256sum
//	printf 'env_var\napp.service' | sha256sum
//
// and cut to their first 40 hex characters.
func TestHostSerialKey(t *testing.T) {
	shape := regexp.MustCompile(`^hsd:[0-9a-f]{40}$`)
	file, err := SerialKey(Target{Method: MethodFile, Path: goldenFilePath})
	if err != nil {
		t.Fatal(err)
	}
	if file != "hsd:862faef4683562509a3c9c0e50aaad05c4d7194a" {
		t.Fatalf("file serial key = %s", file)
	}
	env, err := SerialKey(Target{Method: MethodEnvVar, Unit: "app.service", Name: "DB_PASSWORD"})
	if err != nil {
		t.Fatal(err)
	}
	if env != "hsd:8b66e9829b187051d383e5a12170beb8de216bee" {
		t.Fatalf("env serial key = %s", env)
	}
	if !shape.MatchString(file) || !shape.MatchString(env) {
		t.Fatalf("serial keys %q / %q do not have the hsd:<40 hex> shape", file, env)
	}

	// Per UNIT, not per variable: every variable of one unit shares one
	// EnvironmentFile.
	sameUnit, _ := SerialKey(Target{Method: MethodEnvVar, Unit: "app.service", Name: "API_TOKEN"})
	if sameUnit != env {
		t.Errorf("two variables of app.service have different serial keys (%s, %s)", env, sameUnit)
	}
	otherUnit, _ := SerialKey(Target{Method: MethodEnvVar, Unit: "web.service", Name: "DB_PASSWORD"})
	if otherUnit == env {
		t.Error("two different units share a serial key")
	}
}

func TestTargetRejectsShapesOutsideItsMethod(t *testing.T) {
	cases := map[string]Target{
		"unknown method":            {Method: "k8s_secret", Path: goldenFilePath},
		"empty method":              {Path: goldenFilePath},
		"file with a unit":          {Method: MethodFile, Path: goldenFilePath, Unit: "app.service"},
		"file with a name":          {Method: MethodFile, Path: goldenFilePath, Name: "X"},
		"file without a path":       {Method: MethodFile},
		"file with a relative path": {Method: MethodFile, Path: "run/x"},
		"file with a dotdot path":   {Method: MethodFile, Path: "/run/sencai-secrets/../x"},
		"env with a path":           {Method: MethodEnvVar, Unit: "app.service", Name: "X", Path: goldenFilePath},
		"env without a name":        {Method: MethodEnvVar, Unit: "app.service"},
		"env unit not .service":     {Method: MethodEnvVar, Unit: "app.socket", Name: "X"},
		"env name with a newline":   {Method: MethodEnvVar, Unit: "app.service", Name: "A\nB"},
		"env unit with a newline":   {Method: MethodEnvVar, Unit: "a\nb.service", Name: "X"},
	}
	for name, target := range cases {
		if _, err := TargetSHA256(goldenAgentID, target); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("%s: TargetSHA256 = %v, want ErrInvalidTarget", name, err)
		}
		if _, err := SerialKey(target); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("%s: SerialKey = %v, want ErrInvalidTarget", name, err)
		}
	}
	if _, err := TargetSHA256("AAAA", Target{Method: MethodFile, Path: goldenFilePath}); err == nil {
		t.Error("an agent id that is not a document id was accepted")
	}
}

// TestTargetIdentityIgnoresDenylists — a denied target still has a
// well-defined identity. Refusing it is the policy layer's job, and mixing
// the two would make "denied" look like "malformed".
func TestTargetIdentityIgnoresDenylists(t *testing.T) {
	if _, err := TargetSHA256(goldenAgentID, Target{Method: MethodFile, Path: "/etc/shadow"}); err != nil {
		t.Errorf("a denylisted path has no identity: %v", err)
	}
	if _, err := TargetSHA256(goldenAgentID, Target{Method: MethodEnvVar, Unit: "sshd.service", Name: "LD_PRELOAD"}); err != nil {
		t.Errorf("a denylisted unit/name has no identity: %v", err)
	}
}
