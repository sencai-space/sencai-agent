package k8s

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestLabelSubsetKeepsOnlyAllowedKeys(t *testing.T) {
	var got labelSubset
	in := `{
	  "app": "CANARY-LABEL-1", "tier": "CANARY-LABEL-2", "pod-template-hash": "7d9f8b6c5",
	  "node-role.kubernetes.io/control-plane": "", "node-role.kubernetes.io/master": "true",
	  "pod-security.kubernetes.io/enforce": "baseline", "pod-security.kubernetes.io/audit": "restricted", "pod-security.kubernetes.io/warn": "privileged",
	  "pod-security.kubernetes.io/enforce-version": "CANARY-LABEL-3", "x": {"deep": ["CANARY-LABEL-4"]}, "n": 12, "pod-template-hash-2": "CANARY-LABEL-5"
	}`
	if err := json.Unmarshal([]byte(in), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 {
		t.Fatalf("kept %d keys: %v", len(got), got)
	}
	for k, v := range got {
		if !closedLabelKeys[k] || strings.Contains(v, "CANARY") {
			t.Errorf("kept %q=%q", k, v)
		}
	}
	// The closed set itself is a tripwire: widening it is a reviewed change to what leaves the cluster.
	var keys []string
	for k := range closedLabelKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := "node-role.kubernetes.io/control-plane,node-role.kubernetes.io/master,pod-security.kubernetes.io/audit,pod-security.kubernetes.io/enforce,pod-security.kubernetes.io/warn,pod-template-hash"
	if strings.Join(keys, ",") != want {
		t.Errorf("closedLabelKeys = %v", keys)
	}

	// Shapes that are not objects, and values that are not strings, never fail the page and keep nothing.
	for _, bad := range []string{`null`, `"str"`, `[1,2]`, `123`, `{"pod-template-hash": 5}`, `{"pod-template-hash": null}`, `{"pod-template-hash": {"a":1}}`} {
		var l labelSubset
		if err := json.Unmarshal([]byte(bad), &l); err != nil {
			t.Errorf("%s: %v", bad, err)
		}
		if len(l) != 0 {
			t.Errorf("%s kept %v", bad, l)
		}
	}
	// An over-long value is not kept either.
	var l labelSubset
	_ = json.Unmarshal([]byte(`{"pod-template-hash":"`+strings.Repeat("a", 300)+`"}`), &l)
	if len(l) != 0 {
		t.Error("an over-long label value was kept")
	}
}

func TestPresenceSetNeverKeepsValues(t *testing.T) {
	var p presenceSet
	if err := json.Unmarshal([]byte(`{"cpu":"CANARY-CPU","memory":{"nested":"CANARY-MEM"},"ephemeral-storage":"CANARY-ES","nvidia.com/gpu":1}`), &p); err != nil {
		t.Fatal(err)
	}
	if !p.CPU || !p.Memory {
		t.Errorf("%+v", p)
	}
	// The type can hold nothing but two booleans.
	if reflect.TypeOf(p).NumField() != 2 || reflect.TypeOf(p).Field(0).Type.Kind() != reflect.Bool || reflect.TypeOf(p).Field(1).Type.Kind() != reflect.Bool {
		t.Error("presenceSet grew a field that could hold a value")
	}
	var only presenceSet
	_ = json.Unmarshal([]byte(`{"memory":"1Gi"}`), &only)
	if only.CPU || !only.Memory {
		t.Errorf("%+v", only)
	}
	for _, bad := range []string{`null`, `[]`, `"x"`} {
		var q presenceSet
		if err := json.Unmarshal([]byte(bad), &q); err != nil || q.CPU || q.Memory {
			t.Errorf("%s: %v %+v", bad, err, q)
		}
	}
}

func TestCountOnly(t *testing.T) {
	var c countOnly
	if err := json.Unmarshal([]byte(`[{"from":[{"ipBlock":{"cidr":"CANARY-CIDR"}}]},"x",3,[1,2],{}]`), &c); err != nil {
		t.Fatal(err)
	}
	if c != 5 {
		t.Errorf("count = %d", c)
	}
	for _, bad := range []string{`null`, `{}`, `"x"`, `[]`} {
		var z countOnly
		if err := json.Unmarshal([]byte(bad), &z); err != nil || z != 0 {
			t.Errorf("%s: %v %d", bad, err, z)
		}
	}
}

// TestProjectionStructsHaveNoForbiddenFields walks every projection struct and fails if any JSON member of the
// never-decode list ever appears, so a well-meaning "just read the env too" cannot slip in unnoticed.
func TestProjectionStructsHaveNoForbiddenFields(t *testing.T) {
	forbidden := map[string]bool{
		"env": true, "envFrom": true, "args": true, "command": true, "volumes": true, "volumeMounts": true, "imagePullSecrets": true,
		"annotations": true, "managedFields": true, "uid": true, "podIP": true, "podIPs": true, "hostIP": true, "ports": true, "livenessProbe": true, "readinessProbe": true, "startupProbe": true, "lifecycle": true, "limits": true,
		"ephemeralContainers": true, "hostAliases": true, "machineID": true, "systemUUID": true, "bootID": true, "images": true,
		"taints": true, "capacity": true, "allocatable": true, "workingDir": true, "secretKeyRef": true, "configMapKeyRef": true,
	}
	seen := map[reflect.Type]bool{}
	var walk func(typ reflect.Type, path string)
	walk = func(typ reflect.Type, path string) {
		for typ.Kind() == reflect.Ptr || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if forbidden[name] {
				t.Errorf("%s.%s decodes %q, which must never be read", path, f.Name, name)
			}
			walk(f.Type, path+"."+f.Name)
		}
	}
	for _, v := range []any{podList{}, nodeList{}, namespaceList{}} {
		walk(reflect.TypeOf(v), reflect.TypeOf(v).Name())
	}
	// The one place a uid is decoded is the single GET of kube-system, and nothing else is decoded there.
	if b := invMust(t, namespaceUID{}); b != `{"metadata":{"uid":""}}` {
		t.Errorf("namespaceUID = %s", b)
	}
	// "conditions" is allowed on nodes (Ready) but not on pods.
	if _, ok := reflect.TypeOf(podProj{}).FieldByName("Conditions"); ok {
		t.Error("pods must not decode conditions")
	}
}

// TestInventoryFilesDoNotImportCoreV1: the typed Kubernetes API objects would bring every field with them. Only metav1
// (and client-go's REST, discovery and error packages) are allowed in the inventory path.
func TestInventoryFilesDoNotImportCoreV1(t *testing.T) {
	forbidden := []string{
		"k8s.io/api/core/v1", "k8s.io/api/networking/v1", "k8s.io/api/rbac/v1", "k8s.io/api/apps/v1", "k8s.io/api/batch/v1",
		"k8s.io/client-go/kubernetes",
	}
	files, err := filepath.Glob("inventory*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob: %v %v", files, err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		checked++
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbidden {
				if path == bad || strings.HasPrefix(path, bad+"/") && !strings.HasPrefix(path, "k8s.io/client-go/kubernetes/fake") {
					t.Errorf("%s imports %s: the inventory path must decode into its own projection structs", f, path)
				}
			}
			if strings.Contains(path, "k8s.io/apimachinery/pkg/apis/meta/v1") {
				continue // metav1 is the one allowed
			}
		}
	}
	if checked < 5 {
		t.Fatalf("only %d inventory files checked; the glob is wrong", checked)
	}
}

// TestInventoryCollectorsDoNotCallListPagesDirectly: a collector that pages must go through listAll, which owns the 410
// Gone restart rule (§4.3) and discards what an abandoned pass accumulated. A direct kr.ListPages call in a collector
// silently loses that rule. The only legitimate callers are listAll itself (inventory_kube.go) and the single GET of
// kube-system that reads the cluster uid (readClusterUID, a single object, no continue token to lose).
func TestInventoryCollectorsDoNotCallListPagesDirectly(t *testing.T) {
	files, err := filepath.Glob("inventory*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob: %v %v", files, err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "inventory_kube.go" {
			continue
		}
		checked++
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			enclosing := ""
			if fd, ok := decl.(*ast.FuncDecl); ok {
				enclosing = fd.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "ListPages" {
					return true
				}
				if f == "inventory_namespaces.go" && enclosing == "readClusterUID" {
					return true
				}
				t.Errorf("%s: %s uses ListPages directly: use listAll (inventory_kube.go), which owns the 410 Gone restart rule", fset.Position(sel.Pos()), enclosingName(enclosing))
				return true
			})
		}
	}
	if checked < 5 {
		t.Fatalf("only %d inventory files checked; the glob is wrong", checked)
	}
}

func enclosingName(fn string) string {
	if fn == "" {
		return "package-level code"
	}
	return fn
}

// The runner and its pieces must never be able to reach Health (decision D-26).
func TestInventoryFilesDoNotTouchHealth(t *testing.T) {
	files, _ := filepath.Glob("inventory*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, _ := os.ReadFile(f)
		for _, banned := range []string{"MarkProgress", "MarkRegistered", "MarkHeartbeat", "*Health", "NewHealth"} {
			if strings.Contains(string(src), banned) {
				t.Errorf("%s mentions %s: a failing inventory must not be able to move liveness or readiness", f, banned)
			}
		}
	}
}
