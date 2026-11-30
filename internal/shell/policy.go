package shell

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// The host's local shell policy, /etc/sencai-agent/shell.yaml (AGENT-SHELL-PROTOCOL.md section 12).
//
// It is the host administrator's decision and the one thing a compromised platform cannot change: a
// signed command opens a session only if this file allows it. The agent only reads it. The parser is
// strict and fails closed: a file that does not parse (an unknown key, a duplicate key, a wrong type,
// a value out of range, an anchor or alias, a second document) counts as DISABLED, never as "use the
// defaults". An absent file means disabled. The parser is a walk over the YAML nodes, not a decode into
// a struct, so the rules do not depend on how a decoder treats duplicates or null.

// Defaults and bounds of the file.
const (
	DefaultMaxSessions       = 2
	MinMaxSessions           = 1
	MaxMaxSessions           = 8
	DefaultMaxSessionSeconds = 14400
	MinMaxSessionSeconds     = 60
	MaxMaxSessionSeconds     = 28800
	DefaultIdleSeconds       = 1800
	MinIdleSeconds           = 60
	MaxIdleSeconds           = 3600

	// MaxPolicyFileBytes bounds the file; a larger one is refused before it is parsed.
	MaxPolicyFileBytes = 16 << 10
	// MaxUsers bounds the users map (a person has at most two keys: e-mail and subject).
	MaxUsers = 512
)

// Policy is a validated policy with every default applied.
type Policy struct {
	Enabled           bool
	Users             map[string]string // key (e-mail or Keycloak subject) -> local account
	AllowRoot         bool
	MaxSessions       int
	MaxSessionSeconds int
	IdleSeconds       int
}

// Snapshot is the policy as the agent sees it at one moment. Err is set when the file exists but is
// unusable (insecure or unparsable); Policy is then the zero value (disabled). An absent file is a
// disabled Policy with no Err.
type Snapshot struct {
	Policy Policy
	Err    string
}

// Usable reports whether the snapshot allows any session at all.
func (s Snapshot) Usable() bool { return s.Err == "" && s.Policy.Enabled }

// Close codes of a refusal at open that the policy decides (section 10.1).
const (
	CodeShellDisabled = 2002
	CodeUserNotMapped = 2003
)

// ErrNotMapped and ErrShellDisabled are the two refusals Resolve can give.
var (
	ErrShellDisabled = errors.New("shell: shell.yaml is absent, invalid or disabled")
	ErrNotMapped     = errors.New("shell: the person is not mapped to a local account")
)

// Resolve finds the local account of a person. email comes from the signed args, sub is the
// envelope's by.sub. If both keys exist they must name the same account; if neither exists the
// person is not mapped. It does not look at the host's user database.
func (p Policy) Resolve(email, sub string) (string, error) {
	if !p.Enabled {
		return "", ErrShellDisabled
	}
	byMail, okMail := p.Users[email]
	bySub, okSub := p.Users[sub]
	switch {
	case okMail && okSub && byMail != bySub:
		return "", ErrNotMapped
	case okMail:
		return byMail, nil
	case okSub:
		return bySub, nil
	}
	return "", ErrNotMapped
}

// ParsePolicy decodes and validates the bytes of a policy file. It never panics. The error text is
// short and never quotes the file (it may hold personal data).
func ParsePolicy(data []byte) (pol Policy, err error) {
	defer func() {
		if r := recover(); r != nil {
			pol, err = Policy{}, errors.New("policy file could not be parsed")
		}
	}()
	if len(data) > MaxPolicyFileBytes {
		return Policy{}, errors.New("policy file is larger than 16 KiB")
	}
	def := Policy{
		MaxSessions: DefaultMaxSessions, MaxSessionSeconds: DefaultMaxSessionSeconds, IdleSeconds: DefaultIdleSeconds,
		Users: map[string]string{},
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if derr := dec.Decode(&doc); derr != nil {
		if errors.Is(derr, io.EOF) {
			return def, nil // an empty file is the defaults: disabled
		}
		return Policy{}, errors.New("policy file is not valid YAML")
	}
	var extra yaml.Node
	if derr := dec.Decode(&extra); !errors.Is(derr, io.EOF) {
		return Policy{}, errors.New("policy file must hold exactly one YAML document")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return Policy{}, errors.New("policy file is not a YAML document")
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return def, nil // a document that holds only a comment or `~`
	}
	if root.Kind != yaml.MappingNode {
		return Policy{}, errors.New("policy file must be a mapping")
	}
	pairs, err := mappingPairs(root)
	if err != nil {
		return Policy{}, err
	}
	pol = def
	for _, kv := range pairs {
		switch kv.key {
		case "enabled":
			b, err := boolNode(kv.val, "enabled")
			if err != nil {
				return Policy{}, err
			}
			pol.Enabled = b
		case "allow_root":
			b, err := boolNode(kv.val, "allow_root")
			if err != nil {
				return Policy{}, err
			}
			pol.AllowRoot = b
		case "max_sessions":
			n, err := intNode(kv.val, "max_sessions", MinMaxSessions, MaxMaxSessions)
			if err != nil {
				return Policy{}, err
			}
			pol.MaxSessions = n
		case "max_session_seconds":
			n, err := intNode(kv.val, "max_session_seconds", MinMaxSessionSeconds, MaxMaxSessionSeconds)
			if err != nil {
				return Policy{}, err
			}
			pol.MaxSessionSeconds = n
		case "idle_seconds":
			n, err := intNode(kv.val, "idle_seconds", MinIdleSeconds, MaxIdleSeconds)
			if err != nil {
				return Policy{}, err
			}
			pol.IdleSeconds = n
		case "users":
			u, err := usersNode(kv.val)
			if err != nil {
				return Policy{}, err
			}
			pol.Users = u
		default:
			return Policy{}, fmt.Errorf("policy file has an unknown key %q", clip(kv.key))
		}
	}
	return pol, nil
}

type pair struct {
	key string
	val *yaml.Node
}

// mappingPairs lists the key/value pairs of a mapping node. A key must be a plain string scalar, may
// not repeat, and no node may be an alias or carry an anchor.
func mappingPairs(n *yaml.Node) ([]pair, error) {
	if len(n.Content)%2 != 0 {
		return nil, errors.New("policy file is not a valid mapping")
	}
	var out []pair
	seen := map[string]bool{}
	for i := 0; i < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Alias != nil || k.Anchor != "" || v.Alias != nil || v.Anchor != "" ||
			v.Kind == yaml.AliasNode || k.Kind == yaml.AliasNode {
			return nil, errors.New("policy file may not use anchors, aliases or non-string keys")
		}
		if seen[k.Value] {
			return nil, fmt.Errorf("policy file repeats the key %q", clip(k.Value))
		}
		seen[k.Value] = true
		out = append(out, pair{k.Value, v})
	}
	return out, nil
}

func boolNode(n *yaml.Node, name string) (bool, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" {
		return false, fmt.Errorf("%s must be true or false", name)
	}
	switch n.Value {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	// YAML 1.1 spellings (yes, on, True ...) are refused: a typo must not enable a shell.
	return false, fmt.Errorf("%s must be written true or false", name)
}

func intNode(n *yaml.Node, name string, lo, hi int) (int, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	if v := n.Value; v == "" || (len(v) > 1 && v[0] == '0') || strings.ContainsAny(v, "+_xob") {
		return 0, fmt.Errorf("%s must be written as a plain decimal integer", name)
	}
	v, err := strconv.Atoi(n.Value)
	if err != nil || v < lo || v > hi {
		return 0, fmt.Errorf("%s must be between %d and %d", name, lo, hi)
	}
	return v, nil
}

func usersNode(n *yaml.Node) (map[string]string, error) {
	out := map[string]string{}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return out, nil // `users:` with no value, the skeleton install.sh writes
	}
	if n.Kind == yaml.MappingNode && len(n.Content) == 0 {
		return out, nil // users: {}
	}
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("users must be a mapping from a person to a local account")
	}
	if len(n.Content)/2 > MaxUsers {
		return nil, fmt.Errorf("users has more than %d entries", MaxUsers)
	}
	pairs, err := mappingPairs(n)
	if err != nil {
		return nil, err
	}
	for _, kv := range pairs {
		if !fleetsig.ValidShellEmail(kv.key) && !fleetsig.ValidShellSub(kv.key) {
			return nil, fmt.Errorf("users has a key that is neither a lower-case e-mail address nor a lower-case subject UUID: %q", clip(kv.key))
		}
		if kv.val.Kind != yaml.ScalarNode || kv.val.Tag != "!!str" || !ValidLocalUser(kv.val.Value) {
			return nil, fmt.Errorf("users maps %q to something that is not a local account name", clip(kv.key))
		}
		out[kv.key] = kv.val.Value
	}
	return out, nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

// Status is the informative summary of the policy that goes into command_status. It never carries a
// name, an address or a key of the users map.
type Status struct {
	Enabled        bool   `json:"enabled"`
	MappedUsers    int    `json:"mapped_users"`
	AllowRoot      bool   `json:"allow_root"`
	MaxSessions    int    `json:"max_sessions"`
	ActiveSessions int    `json:"active_sessions"`
	Error          string `json:"error,omitempty"`
}

// Summary builds the status of a snapshot. active is the number of running sessions.
func (s Snapshot) Summary(active int) Status {
	st := Status{ActiveSessions: active}
	if s.Err != "" {
		st.Error = s.Err
		return st
	}
	p := s.Policy
	st.Enabled, st.AllowRoot, st.MaxSessions = p.Enabled, p.AllowRoot, p.MaxSessions
	st.MappedUsers = len(p.Users)
	return st
}

// MappedAccounts returns the distinct accounts of the users map, sorted (for the CLI).
func (p Policy) MappedAccounts() []string {
	set := map[string]bool{}
	for _, a := range p.Users {
		set[a] = true
	}
	var out []string
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}
