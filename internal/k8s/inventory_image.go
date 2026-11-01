package k8s

// Image reference parsing and digest resolution (cluster-inventory-design.md §4.5.2, decision D-14).
//
// The agent only sees runtime strings: the `image` of a container spec as written, and the `imageID` the runtime put
// in the container status. Both sides of the wire run the same algorithm and the same vectors
// (testdata/image-ref-vectors.json, TestImageRefVectors); the backend is authoritative and recomputes its own value,
// so a modified agent cannot dictate what Sencai scans.

import (
	"regexp"
	"strings"
)

var (
	digestRe      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	tagRe         = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	repositoryRe  = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)
	repoDigestRe  = regexp.MustCompile(`^([^@\s]+)@(sha256:[a-f0-9]{64})$`)
	configIDRe    = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	hubAliasHosts = map[string]bool{"index.docker.io": true, "registry-1.docker.io": true, "registry.hub.docker.com": true}
)

// imageIDSchemes are the runtime prefixes of containerStatuses[].imageID; at most one is stripped.
var imageIDSchemes = []string{"docker-pullable://", "docker://", "containerd://"}

// ParseImage splits an image reference into registry, repository, tag and digest. ok is false (and everything else
// empty) for a reference that is empty, longer than 1024 bytes, contains whitespace or control characters, has a
// malformed digest or tag, or whose repository is not a valid lower-case repository path (which rejects upper case).
func ParseImage(s string) (registry, repository, tag, digest string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 1024 {
		return "", "", "", "", false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= 0x20 || c == 0x7f {
			return "", "", "", "", false
		}
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		digest = s[i+1:]
		s = s[:i]
		if !digestRe.MatchString(digest) {
			return "", "", "", "", false
		}
	}
	if colon := strings.LastIndex(s, ":"); colon > strings.LastIndex(s, "/") {
		tag = s[colon+1:]
		s = s[:colon]
		if !tagRe.MatchString(tag) {
			return "", "", "", "", false
		}
	}
	if slash := strings.Index(s, "/"); slash >= 0 {
		first := s[:slash]
		if strings.ContainsAny(first, ".:") || first == "localhost" {
			registry = strings.ToLower(first)
			repository = s[slash+1:]
		}
	}
	if registry == "" {
		registry = "docker.io"
		repository = s
	}
	if hubAliasHosts[registry] {
		registry = "docker.io"
	}
	if registry == "docker.io" && !strings.Contains(repository, "/") {
		repository = "library/" + repository
	}
	if len(repository) > 255 || !repositoryRe.MatchString(repository) {
		return "", "", "", "", false
	}
	return registry, repository, tag, digest, true
}

// ImageResolution is ResolveDigest's answer.
type ImageResolution struct {
	Digest     string // "sha256:..." or ""
	Kind       string // repo_digest | spec_pinned | config_id | none
	Registry   string
	Repository string
	Tag        string
	Pinned     bool // the image as written carries a digest
	ParseOK    bool // the image as written parsed
}

// ResolveDigest decides which digest a running container actually has. A running digest (repo_digest) wins over a
// pinned one in the spec on purpose: it is what runs (vector spec-index-vs-running-platform-digest). Only repo_digest
// and spec_pinned are scannable.
func ResolveDigest(image, imageID string) ImageResolution {
	id := imageID
	for _, scheme := range imageIDSchemes {
		if strings.HasPrefix(id, scheme) {
			id = strings.TrimPrefix(id, scheme)
			break
		}
	}
	var idName, idDigest string
	configID := false
	if m := repoDigestRe.FindStringSubmatch(id); m != nil {
		idName, idDigest = m[1], m[2]
	} else if configIDRe.MatchString(id) {
		configID = true
	}

	specRegistry, specRepo, specTag, specDigest, specOK := ParseImage(image)
	res := ImageResolution{ParseOK: specOK, Tag: specTag, Pinned: specOK && specDigest != ""}
	switch {
	case idDigest != "":
		res.Digest, res.Kind = idDigest, digestRepo
	case specDigest != "":
		res.Digest, res.Kind = specDigest, digestSpec
	case configID:
		res.Kind = digestConfig
	default:
		res.Kind = digestNone
	}

	// Registry and repository: from the runtime's name when it parses, else from the spec.
	if idDigest != "" {
		if r, p, _, _, ok := ParseImage(idName); ok {
			res.Registry, res.Repository = r, p
			return res
		}
	}
	if specOK {
		res.Registry, res.Repository = specRegistry, specRepo
		return res
	}
	// Neither parsed: nothing about the name is known.
	res.Registry, res.Repository, res.Tag, res.Pinned = "", "", "", false
	return res
}
