package fleetsig

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// The helpers here exist because encoding/json is too forgiving for a security
// boundary (each trap has a golden vector):
//   - encoding/base64 silently skips \r and \n: the alphabet is checked first;
//   - decoding into a struct matches member names case-insensitively and keeps
//     the LAST duplicate: everything is decoded into map[string]json.RawMessage
//     and duplicates are detected by a token scan;
//   - JSON null silently becomes the zero value: every value is typed by its
//     first byte and null is an error;
//   - invalid UTF-8 inside a string is silently replaced by U+FFFD: utf8.Valid
//     runs over the whole input first.

const maxSafeInt = 1<<53 - 1

var (
	reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reHex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reDocID = regexp.MustCompile(`^[a-z0-9]{24,32}$`)
	// reK8sName is a DNS-1123 label, at most 63 characters: the namespace and object names an envelope may name.
	reK8sName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	reCID     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	reB64URL  = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
	reCap     = regexp.MustCompile(`^[a-z0-9_:.-]{1,64}$`)
	reVer     = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
)

var errStrict = errors.New("strict json")

// b64uStrict decodes unpadded base64url with a pre-checked alphabet.
func b64uStrict(s string) ([]byte, error) {
	if !reB64URL.MatchString(s) {
		return nil, errStrict
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// scanStrict accepts exactly one JSON value without a duplicate member name (exact
// string match) on any level and without trailing data.
func scanStrict(raw []byte) error {
	type frame struct {
		obj     bool
		wantKey bool
		keys    map[string]bool
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var stack []*frame
	values := 0
	after := func() {
		if len(stack) == 0 {
			values++
			return
		}
		if top := stack[len(stack)-1]; top.obj {
			top.wantKey = true
		}
	}
	for {
		t, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errStrict
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{':
				stack = append(stack, &frame{obj: true, wantKey: true, keys: map[string]bool{}})
			case '[':
				stack = append(stack, &frame{})
			default:
				stack = stack[:len(stack)-1]
				after()
			}
			continue
		}
		if len(stack) > 0 {
			if top := stack[len(stack)-1]; top.obj && top.wantKey {
				k, _ := t.(string)
				if top.keys[k] {
					return errStrict
				}
				top.keys[k] = true
				top.wantKey = false
				continue
			}
		}
		after()
	}
	if values != 1 {
		return errStrict
	}
	return nil
}

// parseObject decodes one strict JSON object into raw members.
func parseObject(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, errStrict
	}
	if err := scanStrict(raw); err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, errStrict
	}
	return m, nil
}

// exactKeys reports whether m has every required member, no member outside
// required+optional (case-sensitive).
func exactKeys(m map[string]json.RawMessage, required []string, optional ...string) bool {
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return false
		}
		allowed[k] = true
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			return false
		}
	}
	return true
}

func gStr(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// gInt reads a non-negative integer without sign, fraction or exponent, <= 2^53-1.
func gInt(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' || (len(raw) > 1 && raw[0] == '0') {
		return 0, false
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || n > maxSafeInt {
		return 0, false
	}
	return n, true
}

func gBool(raw json.RawMessage) (bool, bool) {
	switch string(raw) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

func gStrArray(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 || raw[0] != '[' {
		return nil, false
	}
	var els []json.RawMessage
	if json.Unmarshal(raw, &els) != nil {
		return nil, false
	}
	out := make([]string, 0, len(els))
	for _, e := range els {
		s, ok := gStr(e)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func gStrMap(raw json.RawMessage) (map[string]string, bool) {
	if len(raw) == 0 || raw[0] != '{' {
		return nil, false
	}
	m, err := parseObject(raw)
	if err != nil {
		return nil, false
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		s, ok := gStr(v)
		if !ok {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

// noCtl reports whether s contains no control character (< 0x20, 0x7f).
func noCtl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
