package k8s

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type invVector struct {
	Name    string `json:"name"`
	Image   string `json:"image"`
	ImageID string `json:"imageId"`
	Want    struct {
		Digest     string `json:"digest"`
		DigestKind string `json:"digestKind"`
		Registry   string `json:"registry"`
		Repository string `json:"repository"`
		Tag        string `json:"tag"`
		Pinned     bool   `json:"pinned"`
		ParseOK    bool   `json:"parseOk"`
	} `json:"want"`
}

// TestImageRefVectors runs the vectors file shared with sencai-backend; both sides must agree on every one.
func TestImageRefVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/image-ref-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Version int         `json:"version"`
		Vectors []invVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Version != 1 || len(f.Vectors) < 15 {
		t.Fatalf("unexpected vectors file: version %d, %d vectors", f.Version, len(f.Vectors))
	}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			got := ResolveDigest(v.Image, v.ImageID)
			want := ImageResolution{
				Digest: v.Want.Digest, Kind: v.Want.DigestKind, Registry: v.Want.Registry, Repository: v.Want.Repository,
				Tag: v.Want.Tag, Pinned: v.Want.Pinned, ParseOK: v.Want.ParseOK,
			}
			if got != want {
				t.Errorf("ResolveDigest(%q, %q)\n got %+v\nwant %+v", v.Image, v.ImageID, got, want)
			}
		})
	}
}

func TestParseImageRejects(t *testing.T) {
	for _, s := range []string{
		"", "   ", "a b", "nginx\x00", "Nginx", "a/B", "nginx:", "nginx:-bad", "nginx@sha256:A", "x@sha256:",
		"ghcr.io/org/app:" + strings.Repeat("a", 129), "nginx@sha256:" + strings.Repeat("A", 64), strings.Repeat("a", 1025),
	} {
		if _, _, _, _, ok := ParseImage(s); ok {
			t.Errorf("ParseImage(%q) accepted", s)
		}
	}
}

func TestResolveDigestStripsOnlyOneScheme(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	if got := ResolveDigest("nginx:1", "docker://containerd://"+d); got.Kind != digestNone {
		t.Errorf("two stacked schemes must not resolve: %+v", got)
	}
	if got := ResolveDigest("nginx:1", "containerd://docker.io/library/nginx@"+d); got.Kind != digestRepo || got.Digest != d {
		t.Errorf("one scheme must be stripped: %+v", got)
	}
}
