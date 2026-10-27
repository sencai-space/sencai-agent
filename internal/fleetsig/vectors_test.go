package fleetsig

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// vectorsSHA256 pins testdata/fleet-vectors-v1.json to the normative file generated
// by the reference implementation. The same file is copied into the gateway and the
// backend repositories; the three copies must stay byte-identical.
const vectorsSHA256 = "686bb8aae5bb64af7b4e1cf69f7873ac24e24b68002a2b0d737362eb362f98fe"

type vKey struct {
	Kid    string `json:"kid"`
	PubPEM string `json:"pub_pem"`
}

type vCheckCaps struct {
	Now    int64    `json:"now"`
	Expect []string `json:"expect"`
}

type vector struct {
	ID            string         `json:"id"`
	Desc          string         `json:"desc"`
	Now           int64          `json:"now"`
	Mode          string         `json:"mode"`
	StateBefore   map[string]any `json:"state_before"`
	Prelude       []string       `json:"prelude"`
	Payload       string         `json:"payload"`
	SigningSHA256 string         `json:"signing_input_sha256"`
	Frame         string         `json:"frame"`
	LegacyFrame   map[string]any `json:"legacy_frame"`
	Expect        map[string]any `json:"expect"`
	Synthetic     string         `json:"synthetic"`
	RestartBefore bool           `json:"restart_before"`
	CheckCaps     []vCheckCaps   `json:"check_caps"`
}

type vectorDoc struct {
	Keys  map[string]vKey `json:"keys"`
	Agent struct {
		AgentID string `json:"agent_id"`
		OrgID   string `json:"org_id"`
	} `json:"agent"`
	EmbeddedCmd  []string `json:"agent_embedded_command_kids"`
	EmbeddedRoot []string `json:"agent_embedded_root_kids"`
	AutoSunset   int64    `json:"auto_sunset_unix"`
	Vectors      []vector `json:"vectors"`
}

func loadVectors(t testing.TB) (*vectorDoc, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/fleet-vectors-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc vectorDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return &doc, raw
}

func TestVectorsFileIsTheNormativeOne(t *testing.T) {
	_, raw := loadVectors(t)
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != vectorsSHA256 {
		t.Fatalf("testdata/fleet-vectors-v1.json is not the normative vector file: sha256 %s", got)
	}
}

// vecEnv is one verifier built from a vector document, with a clock the test drives.
type vecEnv struct {
	t     *testing.T
	doc   *vectorDoc
	store *MemStore
	v     *Verifier
	clock *atomic.Int64
}

func vecKey(t testing.TB, doc *vectorDoc, name string, role Role) *Key {
	t.Helper()
	ki, ok := doc.Keys[name]
	if !ok {
		t.Fatalf("vector key %q missing", name)
	}
	k, err := ParsePublicKeyPEM(ki.PubPEM, role)
	if err != nil {
		t.Fatalf("vector key %q: %v", name, err)
	}
	if k.KID != ki.Kid {
		t.Fatalf("vector key %q: kid %s, file says %s", name, k.KID, ki.Kid)
	}
	return k
}

func newVecEnv(t *testing.T, doc *vectorDoc, store *MemStore, extraRoots []string, mode string) *vecEnv {
	t.Helper()
	e := &vecEnv{t: t, doc: doc, store: store, clock: new(atomic.Int64)}
	var keys []*Key
	for _, n := range doc.EmbeddedCmd {
		keys = append(keys, vecKey(t, doc, n, RoleCommand))
	}
	for _, n := range doc.EmbeddedRoot {
		keys = append(keys, vecKey(t, doc, n, RoleRoot))
	}
	for _, n := range extraRoots {
		keys = append(keys, vecKey(t, doc, n, RoleRoot))
	}
	ks, err := NewKeySetFromKeys(keys...)
	if err != nil {
		t.Fatal(err)
	}
	e.v = New(Options{
		AgentID: doc.Agent.AgentID, Mode: mode, Keys: ks, Store: store,
		Now:            func() time.Time { return time.Unix(e.clock.Load(), 0) },
		AutoSunsetUnix: doc.AutoSunset,
	})
	return e
}

func vecMode(m string) string {
	if m == "auto" {
		return ModeAuto
	}
	return ModeRequired
}

func (e *vecEnv) run(vec *vector) Result {
	e.clock.Store(vec.Now)
	if vec.LegacyFrame != nil {
		typ, _ := vec.LegacyFrame["type"].(string)
		switch e.v.Gate(typ) {
		case GateIgnore:
			return Result{Reason: "ignored"}
		case GateRefuse:
			return Result{Reason: UnsignedRefused}
		default:
			return Result{Reason: "legacy_accepted"}
		}
	}
	frame := []byte(vec.Frame)
	switch {
	case vec.Synthetic == "oversized_frame":
		frame = bytes.Repeat([]byte("x"), maxFrame+1)
	case vec.Synthetic == "seen_full":
		for i := 0; i < maxSeen; i++ {
			e.v.st.Seen[fmt.Sprintf("%032x", i+1)] = vec.Now + 1000
		}
	case strings.HasPrefix(vec.Synthetic, "seen_fill:"):
		n, _ := strconv.Atoi(strings.TrimPrefix(vec.Synthetic, "seen_fill:"))
		for i := 0; i < n; i++ {
			e.v.st.Seen[fmt.Sprintf("%032x", i+1)] = vec.Now + 1000
		}
	}
	return e.v.Process(frame)
}

// restart builds a new verifier over the same (JSON round-tripped) store.
func (e *vecEnv) restart(extraRoots []string, mode string) {
	n := newVecEnv(e.t, e.doc, e.store, extraRoots, mode)
	n.clock.Store(e.clock.Load())
	e.v, e.clock = n.v, n.clock
}

func stringsOf(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func applyStateBefore(t *testing.T, e *vecEnv, sb map[string]any) {
	if sb == nil {
		return
	}
	if r, ok := sb["ratchet"].(bool); ok {
		e.store.SetLocked(r)
		e.v.latched = r
	}
	if p, ok := sb["oid_pin"].(string); ok {
		e.v.st.OID = p
	}
	if f, ok := sb["fence"].(float64); ok {
		e.v.st.Fence = int64(f)
	}
	if tr, ok := sb["trust"].(map[string]any); ok {
		b, _ := json.Marshal(tr)
		if err := json.Unmarshal(b, &e.v.st.Trust); err != nil {
			t.Fatal(err)
		}
	}
}

// TestGoldenVectors replays every vector of the normative file: all eleven kinds,
// trust_update with cosigns, the clock and ver boundaries, replay, lease and the
// legacy/latch behaviour. Every negative vector must be refused with the exact reason.
func TestGoldenVectors(t *testing.T) {
	doc, _ := loadVectors(t)
	if len(doc.Vectors) < 148 {
		t.Fatalf("expected at least 148 vectors, found %d", len(doc.Vectors))
	}
	byID := map[string]*vector{}
	for i := range doc.Vectors {
		byID[doc.Vectors[i].ID] = &doc.Vectors[i]
	}
	for i := range doc.Vectors {
		vec := &doc.Vectors[i]
		t.Run(vec.ID, func(t *testing.T) {
			var extra []string
			if er, ok := vec.StateBefore["embedded_roots"]; ok {
				extra = stringsOf(er)
			}
			mode := vecMode(vec.Mode)
			e := newVecEnv(t, doc, &MemStore{}, extra, mode)
			applyStateBefore(t, e, vec.StateBefore)
			for _, pid := range vec.Prelude {
				pv := byID[pid]
				if r := e.run(pv); !r.Accepted {
					t.Fatalf("prelude %s was not accepted: %v", pid, r)
				}
			}
			if vec.RestartBefore {
				e.restart(extra, mode)
			}
			if vec.Payload != "" && vec.Frame != "" {
				var f map[string]any
				if json.Unmarshal([]byte(vec.Frame), &f) == nil {
					if ps, _ := f["payload"].(string); ps != "" {
						if b, err := base64.RawURLEncoding.DecodeString(ps); err == nil && string(b) != vec.Payload && !strings.HasPrefix(vec.ID, "N01") &&
							!strings.HasPrefix(vec.ID, "N67") && !strings.HasPrefix(vec.ID, "N68") {
							t.Fatalf("payload text differs from the bytes in the frame")
						}
					}
				}
			}
			if len(vec.CheckCaps) > 0 {
				for _, cc := range vec.CheckCaps {
					e.clock.Store(cc.Now)
					got := e.v.EffectiveCaps()
					if fmt.Sprint(got) != fmt.Sprint(cc.Expect) {
						t.Fatalf("effective caps at %d = %v, want %v", cc.Now, got, cc.Expect)
					}
				}
				return
			}
			res := e.run(vec)
			if n := len(e.v.st.Seen); n > maxSeen {
				t.Fatalf("the seen set holds %d entries, more than the %d cap", n, maxSeen)
			}
			want, _ := vec.Expect["result"].(string)
			wantReason, _ := vec.Expect["reason"].(string)
			switch want {
			case "accept":
				if !res.Accepted {
					t.Fatalf("want accept, got %v", res)
				}
				if wa, ok := vec.Expect["applied"].(bool); ok && res.Applied != wa {
					t.Fatalf("applied = %v, want %v", res.Applied, wa)
				}
			case "reject":
				if res.Accepted || string(res.Reason) != wantReason {
					t.Fatalf("want reject/%s, got %v", wantReason, res)
				}
			case "legacy_accepted", "ignored":
				if string(res.Reason) != want {
					t.Fatalf("want %s, got %v", want, res)
				}
			default:
				t.Fatalf("unexpected expectation %q", want)
			}
		})
	}
}
