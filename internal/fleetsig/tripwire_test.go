package fleetsig

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Once signed commands are enforced, config.yaml's Capabilities and Probes are no
// longer the truth: the verified, leased set is. A handler that still reads
// cfg.Capabilities would keep honouring a grant the signature layer withdrew (a
// lapsed lease, a revoked key). So every access to those two fields outside the one
// access point (ws.Client.effectiveCaps / effectiveProbes) must be on this list, and
// the list must stay as short as it is. A new read fails this test.
//
// Entries are "<path relative to the module root>:<enclosing func>".
var allowedConfigAccess = map[string]string{
	"cmd/enroll.go:runEnroll":                           "writes the enrollment response into the new config",
	"cmd/enroll.go:carryOverSettings":                   "copies the probes a re-enrollment keeps",
	"cmd/status.go:runStatus":                           "prints the legacy list when signing is not enforced",
	"cmd/shell.go:runShellStatus":                       "prints whether the capability shell is granted (display only); same rule as runStatus",
	"cmd/update.go:localCapabilities":                   "the legacy branch of the local capability gate",
	"internal/ws/fleet.go:effectiveCaps":                "THE access point (legacy branch)",
	"internal/ws/fleet.go:effectiveProbes":              "THE access point (legacy branch)",
	"internal/ws/client.go:readLoop":                    "reads serverMsg.Capabilities/Probes of an UNSIGNED frame, which the gate refuses once enforced",
	"internal/ws/client.go:handleCapabilitiesUpdate":    "legacy unsigned update, refused once enforced",
	"internal/ws/client.go:handleProbesUpdate":          "legacy unsigned update, refused once enforced",
	"internal/logshipper/shipper.go:shipOnce":           "legacy wrapper around shipOnceWithCaps",
	"internal/logshipper/shipper.go:RunShipperWithCaps": "legacy default when no source is given",
}

func TestConfigCapabilitiesAndProbesAreReadOnlyThroughTheAccessPoint(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	found := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "testdata" || n == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Capabilities" && sel.Sel.Name != "Probes") {
					return true
				}
				// k8s agent packages have unrelated types with such field names.
				// internal/fleetsig has its own State.Caps/Probes (verified, leased), which is the point.
				if strings.HasPrefix(rel, "cmd/k8sagent/") || strings.HasPrefix(rel, "internal/k8s/") || strings.HasPrefix(rel, "internal/fleetsig/") {
					return true
				}
				found[rel+":"+fd.Name.Name] = true
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var bad []string
	for k := range found {
		if _, ok := allowedConfigAccess[k]; !ok {
			bad = append(bad, k)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("config Capabilities/Probes accessed outside the allowed access point: %v\n"+
			"use ws.Client.effectiveCaps()/effectiveProbes(); if the access is legitimate, justify it in allowedConfigAccess", bad)
	}
	// A stale allowlist entry hides a future regression behind a name that no longer exists.
	for k := range allowedConfigAccess {
		if !found[k] {
			t.Errorf("allowedConfigAccess has an entry that no longer matches anything: %s", k)
		}
	}
}
