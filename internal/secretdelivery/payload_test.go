package secretdelivery

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func structFieldSet(t reflect.Type) []string {
	out := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		out = append(out, f.Name+" "+f.Type.String()+" "+f.Tag.Get("json"))
	}
	return out
}

// TestHostPayloadFieldSet pins the payload Go types to contract §3.2 and to
// sencai-backend's internal/sencaiagent/payload.go, which has the same test
// with the same expected lists.
func TestHostPayloadFieldSet(t *testing.T) {
	wantApply := []string{
		"V int v",
		"SecretInjectionID string secret_injection_id",
		"Method string method",
		"Path string path,omitempty",
		"Mode string mode,omitempty",
		"Owner string owner,omitempty",
		"Group string group,omitempty",
		"Unit string unit,omitempty",
		"Name string name,omitempty",
		"Restart string restart,omitempty",
		"ValueVersion uint32 value_version",
		"Generation uint32 generation",
	}
	if got := structFieldSet(reflect.TypeOf(HostApplyPayload{})); !reflect.DeepEqual(got, wantApply) {
		t.Errorf("HostApplyPayload fields =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantApply, "\n"))
	}
	wantDelete := []string{
		"V int v",
		"SecretInjectionID string secret_injection_id",
		"Method string method",
		"Path string path,omitempty",
		"Unit string unit,omitempty",
		"Name string name,omitempty",
		"Restart string restart,omitempty",
		"Generation uint32 generation",
	}
	if got := structFieldSet(reflect.TypeOf(HostDeletePayload{})); !reflect.DeepEqual(got, wantDelete) {
		t.Errorf("HostDeletePayload fields =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantDelete, "\n"))
	}
}

// The §3.2 examples, with a concrete injection id.
const (
	contractFileApplyJSON  = `{"v":1,"secret_injection_id":"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii","method":"file","path":"/run/sencai-secrets/app/db-password","mode":"0600","owner":"root","group":"root","value_version":3,"generation":7}`
	contractEnvApplyJSON   = `{"v":1,"secret_injection_id":"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii","method":"env_var","unit":"app.service","name":"DB_PASSWORD","restart":"none","value_version":3,"generation":7}`
	contractFileDeleteJSON = `{"v":1,"secret_injection_id":"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii","method":"file","path":"/run/sencai-secrets/app/db-password","generation":7}`
	contractEnvDeleteJSON  = `{"v":1,"secret_injection_id":"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii","method":"env_var","unit":"app.service","name":"DB_PASSWORD","restart":"none","generation":7}`
)

func TestDecodeHostPayloadsAcceptTheContractShapes(t *testing.T) {
	const id = "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii"
	applies := []struct {
		raw  string
		want HostApplyPayload
	}{
		{contractFileApplyJSON, HostApplyPayload{V: 1, SecretInjectionID: id, Method: MethodFile, Path: "/run/sencai-secrets/app/db-password", Mode: "0600", Owner: "root", Group: "root", ValueVersion: 3, Generation: 7}},
		{contractEnvApplyJSON, HostApplyPayload{V: 1, SecretInjectionID: id, Method: MethodEnvVar, Unit: "app.service", Name: "DB_PASSWORD", Restart: "none", ValueVersion: 3, Generation: 7}},
	}
	for _, c := range applies {
		got, err := DecodeHostApplyPayload([]byte(c.raw))
		if err != nil {
			t.Fatalf("DecodeHostApplyPayload(%s): %v", c.raw, err)
		}
		if got != c.want {
			t.Errorf("decoded %+v, want %+v", got, c.want)
		}
		if b, _ := json.Marshal(got); string(b) != c.raw {
			t.Errorf("re-encoded %s, want the exact contract bytes %s", b, c.raw)
		}
	}
	deletes := []struct {
		raw  string
		want HostDeletePayload
	}{
		{contractFileDeleteJSON, HostDeletePayload{V: 1, SecretInjectionID: id, Method: MethodFile, Path: "/run/sencai-secrets/app/db-password", Generation: 7}},
		{contractEnvDeleteJSON, HostDeletePayload{V: 1, SecretInjectionID: id, Method: MethodEnvVar, Unit: "app.service", Name: "DB_PASSWORD", Restart: "none", Generation: 7}},
	}
	for _, c := range deletes {
		got, err := DecodeHostDeletePayload([]byte(c.raw))
		if err != nil {
			t.Fatalf("DecodeHostDeletePayload(%s): %v", c.raw, err)
		}
		if got != c.want {
			t.Errorf("decoded %+v, want %+v", got, c.want)
		}
		if b, _ := json.Marshal(got); string(b) != c.raw {
			t.Errorf("re-encoded %s, want %s", b, c.raw)
		}
	}
}

func TestDecodeHostApplyPayloadRefuses(t *testing.T) {
	file, env := contractFileApplyJSON, contractEnvApplyJSON
	r := func(s, old, repl string) string {
		if !strings.Contains(s, old) {
			t.Fatalf("test fixture: %q not in %s", old, s)
		}
		return strings.Replace(s, old, repl, 1)
	}
	cases := map[string]string{
		"empty":                            ``,
		"larger than 2048 bytes":           r(file, `"mode":"0600"`, `"mode":"0600","pad":"`+strings.Repeat("x", 2048)+`"`),
		"not an object":                    `[1]`,
		"nested value":                     r(file, `"mode":"0600"`, `"mode":{"a":1}`),
		"null value":                       r(file, `"mode":"0600"`, `"mode":null`),
		"boolean value":                    r(file, `"mode":"0600"`, `"mode":true`),
		"duplicate key":                    r(file, `"owner"`, `"mode":"0600","owner"`),
		"key in another case":              r(file, `"method"`, `"Method"`),
		"trailing data":                    file + ` {}`,
		"unknown field":                    r(file, `"generation":7}`, `"generation":7,"extra":"x"}`),
		"missing field":                    r(file, `,"group":"root"`, ``),
		"field of the other method, empty": r(file, `"generation":7}`, `"generation":7,"unit":""}`),
		"v is 2":                           r(file, `"v":1`, `"v":2`),
		"id is not a document id":          r(file, `"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii"`, `"IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII"`),
		"unknown method":                   r(file, `"method":"file"`, `"method":"k8s_secret"`),
		"value_version 0":                  r(file, `"value_version":3`, `"value_version":0`),
		"generation 0":                     r(file, `"generation":7`, `"generation":0`),
		"negative generation":              r(file, `"generation":7`, `"generation":-1`),
		"fractional generation":            r(file, `"generation":7`, `"generation":1.5`),
		"generation beyond uint32":         r(file, `"generation":7`, `"generation":4294967296`),
		"relative path":                    r(file, `"/run/sencai-secrets/app/db-password"`, `"run/sencai-secrets/app/db-password"`),
		"mode outside the four":            r(file, `"mode":"0600"`, `"mode":"0644"`),
		"owner that is not an account":     r(file, `"owner":"root"`, `"owner":"Root"`),
		"unknown restart policy":           r(env, `"restart":"none"`, `"restart":"always"`),
		"unit that is not a service":       r(env, `"unit":"app.service"`, `"unit":"app"`),
		"invalid variable name":            r(env, `"name":"DB_PASSWORD"`, `"name":"1BAD"`),
		"env apply carrying a path":        r(env, `"generation":7}`, `"generation":7,"path":"/run/sencai-secrets/x"}`),
		"a delete payload":                 contractFileDeleteJSON,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := DecodeHostApplyPayload([]byte(raw))
			if err == nil {
				t.Fatalf("accepted %s as %+v", raw, got)
			}
			if got != (HostApplyPayload{}) {
				t.Errorf("a refused payload returned %+v", got)
			}
		})
	}
}

func TestDecodeHostDeletePayloadRefuses(t *testing.T) {
	cases := map[string]string{
		"an apply payload":           contractFileApplyJSON,
		"file delete carrying mode":  strings.Replace(contractFileDeleteJSON, `"generation":7}`, `"mode":"0600","generation":7}`, 1),
		"env delete without restart": strings.Replace(contractEnvDeleteJSON, `"restart":"none",`, ``, 1),
		"generation 0":               strings.Replace(contractEnvDeleteJSON, `"generation":7`, `"generation":0`, 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if got, err := DecodeHostDeletePayload([]byte(raw)); err == nil {
				t.Fatalf("accepted %s as %+v", raw, got)
			}
		})
	}
}

// TestPayloadValidationLeavesDenylistsToTheGates: a denied target is a
// well-formed payload; the local gates refuse it with its specific code.
func TestPayloadValidationLeavesDenylistsToTheGates(t *testing.T) {
	file := strings.Replace(contractFileApplyJSON, "/run/sencai-secrets/app/db-password", "/etc/shadow", 1)
	if _, err := DecodeHostApplyPayload([]byte(file)); err != nil {
		t.Errorf("a reserved path is refused by the decoder instead of the gate: %v", err)
	}
	env := strings.Replace(strings.Replace(contractEnvApplyJSON, "app.service", "sshd.service", 1), "DB_PASSWORD", "LD_PRELOAD", 1)
	if _, err := DecodeHostApplyPayload([]byte(env)); err != nil {
		t.Errorf("a denied unit/name is refused by the decoder instead of the gate: %v", err)
	}
}

func TestPayloadErrorsNeverEchoTheirInput(t *testing.T) {
	const canary = "SencaiCanary"
	inputs := []string{
		strings.Replace(contractFileApplyJSON, "/run/sencai-secrets/app/db-password", "/run/x/"+canary+" y", 1),
		strings.Replace(contractFileApplyJSON, `"owner":"root"`, `"owner":"`+canary+`"`, 1),
		strings.Replace(contractEnvApplyJSON, `"name":"DB_PASSWORD"`, `"name":"`+canary+`-x"`, 1),
		strings.Replace(contractFileApplyJSON, `"method":"file"`, `"method":"`+canary+`"`, 1),
		`{"` + canary + `":1}`,
	}
	for _, raw := range inputs {
		_, err := DecodeHostApplyPayload([]byte(raw))
		if err == nil {
			t.Fatalf("accepted %s", raw)
		}
		if strings.Contains(err.Error(), canary) {
			t.Errorf("error %q echoes the payload", err)
		}
	}
}
