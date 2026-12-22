package k8s

// The `argo` section (cluster-inventory contract §4.4/§4.6.1, optional): the Argo CD Applications of the cluster with
// their sync and health state and the revision they are on. It exists so that "the fix is deployed" can be checked
// against what Argo CD says is synced, not only against what runs.
//
// What Argo CD stores in an Application can be secret: spec.source.helm.values (and valuesObject, parameters), kustomize,
// plugin env, directory/jsonnet arguments, the repository URL with credentials in it. NONE of that is decoded: the
// projection below has no field for it, so it is never retained, sent or logged. Only the repository URL is read, and
// only to be sanitised (sanitizeRepoURL) - scheme, user info, query and fragment never leave the cluster.
//
// The namespace filter applies to where an Application DEPLOYS as well as to where it lives: on a shared cluster all
// Applications live in one namespace, so filtering that one alone would report every product in it. An Application left
// out for its destination is only counted (argoLeftOut).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
)

const (
	argoAPIBase  = "/apis/argoproj.io/v1alpha1"
	argoResource = "applications"
)

// objectPresent records whether a JSON value is an object and nothing of what is in it. It answers "does
// spec.syncPolicy.automated exist" without the automation settings ever being retained.
type objectPresent bool

func (o *objectPresent) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	*o = len(trimmed) > 0 && trimmed[0] == '{'
	return nil
}

type argoList struct {
	Items []argoProj `json:"items"`
}

// argoSourceProj is one Application source as far as the inventory reads it: the repository URL (to be sanitised), the
// target revision and the path. There is deliberately no field for helm, kustomize, plugin, directory, chart, ref or
// anything else a source can carry.
type argoSourceProj struct {
	RepoURL        string `json:"repoURL"`
	TargetRevision string `json:"targetRevision"`
	Path           string `json:"path"`
}

// argoProj is the Argo Application allowlist of §4.4. There is deliberately no field for annotations, labels,
// status.resources, status.operationState, status.summary, ignoreDifferences, info or anything under a source other than
// the three members above.
type argoProj struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Project     string           `json:"project"`
		Source      *argoSourceProj  `json:"source"`
		Sources     []argoSourceProj `json:"sources"`
		Destination struct {
			Namespace string `json:"namespace"`
		} `json:"destination"`
		SyncPolicy struct {
			Automated objectPresent `json:"automated"`
		} `json:"syncPolicy"`
	} `json:"spec"`
	Status struct {
		Sync struct {
			Status   string `json:"status"`
			Revision string `json:"revision"`
		} `json:"sync"`
		Health struct {
			Status string `json:"status"`
		} `json:"health"`
	} `json:"status"`
}

type collectArgo struct{}

func (collectArgo) Name() string { return secArgo }

func (collectArgo) Collect(ctx context.Context, kr kubeReader, f nsFilter, _ *cycleFacts, lg *log.Logger) sectionResult {
	var recs []wireArgo
	var left argoLeftOut
	err := listNamespaced(ctx, kr, f, argoAPIBase, argoResource, pageSizeArgo, func() (func([]byte) error, func()) {
		var pass []wireArgo
		var passLeft argoLeftOut
		page := func(b []byte) error {
			var l argoList
			if err := decodeJSON(b, &l); err != nil {
				return errors.New("unparseable argo application list")
			}
			for i := range l.Items {
				switch rec, verdict := argoRecord(&l.Items[i], f); verdict {
				case argoSend:
					pass = append(pass, rec)
				case argoDestExcluded:
					passLeft.excluded++
				case argoDestUnset:
					passLeft.unset++
				}
			}
			return nil
		}
		return page, func() {
			recs = append(recs, pass...)
			left.excluded += passLeft.excluded
			left.unset += passLeft.unset
		}
	})
	switch {
	case err == nil:
	case classOf(err) == kubeNotFound:
		// A missing CRD answers 404 on the list path: Argo CD is not installed. That is a complete answer with no
		// record (the backend empties the section), not an error. Whatever an earlier list of this cycle gathered is
		// dropped: if the API is gone, so are its objects.
		return sectionResult{Status: invNotInstalled}
	default:
		return kubeErrorResult(argoResource, err)
	}
	res := sectionResult{Status: invOK, Argo: recs}
	if n := left.excluded + left.unset; n > 0 {
		// The section reason is the one member of the wire contract every backend keeps and the UI shows, also for a
		// complete section. It is part of the content hash, so a change of the number alone is uploaded.
		noun := "applications"
		if n == 1 {
			noun = "application"
		}
		res.Reason = fmt.Sprintf("%d %s left out: destination namespace excluded or not set", n, noun)
		lg.Printf("inventory: argo: applications left out: %d with an excluded destination namespace, %d with no destination namespace", left.excluded, left.unset)
	}
	res.normalizeAndSort(secArgo)
	return res
}

// Argo CD's own vocabularies; anything else is sent as Unknown.
var (
	argoSyncValues   = map[string]bool{"Synced": true, "OutOfSync": true, "Unknown": true}
	argoHealthValues = map[string]bool{"Healthy": true, "Progressing": true, "Degraded": true, "Suspended": true, "Missing": true, "Unknown": true}
)

func argoEnum(v string, allowed map[string]bool) string {
	if allowed[v] {
		return v
	}
	return "Unknown"
}

// argoVerdict says what becomes of one Application.
type argoVerdict int

const (
	argoSend         argoVerdict = iota // a record
	argoSkip                            // no name, or it lives in a namespace the filter denies: not counted
	argoDestExcluded                    // it deploys into a namespace the filter denies
	argoDestUnset                       // a filter is set and it names no destination namespace
)

// argoLeftOut counts the Applications left out for their destination. Numbers only, never names.
type argoLeftOut struct{ excluded, unset int }

// argoRecord projects one Application. Only an argoSend result carries a record.
//
// Without a destination namespace the manifests of an Application decide where it deploys, and those are not read, so
// under any filter it is left out: its name, path and repository could describe an excluded namespace.
func argoRecord(p *argoProj, f nsFilter) (wireArgo, argoVerdict) {
	ns, name := p.Metadata.Namespace, p.Metadata.Name
	if ns == "" || name == "" || !f.Allowed(ns) {
		return wireArgo{}, argoSkip
	}
	dest := p.Spec.Destination.Namespace
	switch {
	case dest == "" && f.Mode() != filterModeAll:
		return wireArgo{}, argoDestUnset
	case dest != "" && !f.Allowed(dest):
		return wireArgo{}, argoDestExcluded
	}
	rec := wireArgo{
		Namespace: ns, Name: name, Project: p.Spec.Project,
		Sync:          argoEnum(p.Status.Sync.Status, argoSyncValues),
		Health:        argoEnum(p.Status.Health.Status, argoHealthValues),
		Revision:      p.Status.Sync.Revision,
		AutoSync:      bool(p.Spec.SyncPolicy.Automated),
		DestNamespace: dest,
	}
	// A multi-source Application has spec.sources and no spec.source; the first source stands for it.
	src := p.Spec.Source
	if src == nil && len(p.Spec.Sources) > 0 {
		src = &p.Spec.Sources[0]
	}
	if src != nil {
		rec.TargetRevision, rec.Path, rec.Repo = src.TargetRevision, src.Path, sanitizeRepoURL(src.RepoURL)
	}
	return rec, argoSend
}

// sanitizeRepoURL reduces a repository URL to host and path: scheme, user info, query and fragment are removed
// (`https://u:p@git.example/x.git?a=b` -> `git.example/x.git`, `git@host:org/r.git` -> `host/org/r.git`).
//
// It fails CLOSED: when it cannot tell where the user info ends it returns "" (the repository is then not reported) rather
// than a guess that could carry a credential. The case that matters is a password with a raw '/', '?' or '#' in it - a
// URL that should have escaped them - where an '@' follows the point at which the host would normally end. The backend
// refuses a repo that still holds '@', '?', '#', whitespace or "://", so the result never does.
func sanitizeRepoURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] == 0x7f {
			return "" // whitespace or a control character: not a URL worth reporting
		}
	}
	scheme := false
	if i := strings.Index(s, "://"); i >= 0 {
		if !validURLScheme(s[:i]) {
			return ""
		}
		s, scheme = s[i+3:], true
	}
	// The authority ends at the first '/', '?' or '#'.
	end := strings.IndexAny(s, "/?#")
	if end < 0 {
		end = len(s)
	}
	authority, rest := s[:end], s[end:]
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	} else if strings.Contains(rest, "@") {
		return "" // an '@' after the point where the host should have ended: the user info cannot be located
	}
	if cut := strings.IndexAny(rest, "?#"); cut >= 0 {
		rest = rest[:cut]
	}
	if !scheme {
		// scp-like form host:org/repo.git
		authority = strings.Replace(authority, ":", "/", 1)
	}
	out := authority + rest
	if out == "" || strings.ContainsAny(out, "@?#") || strings.Contains(out, "://") {
		return ""
	}
	return out
}

// validURLScheme: a letter, then letters, digits, '+', '-' or '.' (RFC 3986).
func validURLScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !(letter || i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return false
		}
	}
	return true
}
