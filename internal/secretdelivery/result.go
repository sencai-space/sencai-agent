package secretdelivery

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Result codes (contract §5.12). The allow-list is shared with
// sencai-backend, which stores any code outside it as "unknown"; a new code
// therefore needs a contract and backend change first, and
// TestHostResultCodeSetHash pins the whole set by its canonical hash.

// Result statuses the agent may report.
const (
	StatusCompleted = "completed"
	StatusFailed    = "failed"
)

// Code is a result code the agent emits. Every constant of this type must be
// in the contract's set with the status the table gives it; the tests find
// every such constant in this package's source and check it.
type Code string

// Completed codes.
const (
	CodeAppliedCreated        Code = "applied_created"
	CodeAppliedUpdated        Code = "applied_updated"
	CodeAppliedRestartFailed  Code = "applied_restart_failed"
	CodeAlreadyCurrent        Code = "already_current"
	CodeSupersededNoop        Code = "superseded_noop"
	CodeDeleted               Code = "deleted"
	CodeKeyRemoved            Code = "key_removed"
	CodeAlreadyAbsent         Code = "already_absent"
	CodeNotOwnedLeftUntouched Code = "not_owned_left_untouched"
)

// Failed codes.
const (
	CodeRefusedDisabled           Code = "refused_disabled"
	CodeRefusedInvalidPayload     Code = "refused_invalid_payload"
	CodeRefusedPathNotAllowed     Code = "refused_path_not_allowed"
	CodeRefusedPathReserved       Code = "refused_path_reserved"
	CodeRefusedSymlink            Code = "refused_symlink"
	CodeRefusedNotRegularFile     Code = "refused_not_regular_file"
	CodeRefusedHardlink           Code = "refused_hardlink"
	CodeRefusedParentInsecure     Code = "refused_parent_insecure"
	CodeRefusedNotOwned           Code = "refused_not_owned"
	CodeRefusedOwnerUnknown       Code = "refused_owner_unknown"
	CodeRefusedUnitNotAllowed     Code = "refused_unit_not_allowed"
	CodeRefusedEnvNameDenied      Code = "refused_env_name_denied"
	CodeRefusedValueNotEnvSafe    Code = "refused_value_not_env_safe"
	CodeRefusedRestartNotAllowed  Code = "refused_restart_not_allowed"
	CodeRefusedSystemdUnavailable Code = "refused_systemd_unavailable"
	CodeMaterialRefused           Code = "material_refused"
	CodeMaterialError             Code = "material_error"
	CodeFSError                   Code = "fs_error"
	CodeSystemdError              Code = "systemd_error"
	CodeTimeout                   Code = "timeout"
)

var completedCodes = []Code{
	CodeAppliedCreated, CodeAppliedUpdated, CodeAppliedRestartFailed, CodeAlreadyCurrent, CodeSupersededNoop,
	CodeDeleted, CodeKeyRemoved, CodeAlreadyAbsent, CodeNotOwnedLeftUntouched,
}

var failedCodes = []Code{
	CodeRefusedDisabled, CodeRefusedInvalidPayload, CodeRefusedPathNotAllowed, CodeRefusedPathReserved,
	CodeRefusedSymlink, CodeRefusedNotRegularFile, CodeRefusedHardlink, CodeRefusedParentInsecure,
	CodeRefusedNotOwned, CodeRefusedOwnerUnknown, CodeRefusedUnitNotAllowed, CodeRefusedEnvNameDenied,
	CodeRefusedValueNotEnvSafe, CodeRefusedRestartNotAllowed, CodeRefusedSystemdUnavailable,
	CodeMaterialRefused, CodeMaterialError, CodeFSError, CodeSystemdError, CodeTimeout,
}

// backendSynthesizedCodes are part of the shared set but only the backend
// writes them (expiry, supersede, revocation, dispatch). The agent never
// emits them; they are listed so the set hash covers the whole contract.
var backendSynthesizedCodes = []string{
	"superseded", "expired_uncollected", "expired_unconfirmed", "target_disconnected", "dispatch_refused", "trust_void", "unknown",
}

// Status returns the status the contract assigns to an agent-emitted code.
// ok is false for anything the agent must not emit.
func (c Code) Status() (status string, ok bool) {
	if slices.Contains(completedCodes, c) {
		return StatusCompleted, true
	}
	if slices.Contains(failedCodes, c) {
		return StatusFailed, true
	}
	return "", false
}

// HostResultCodeSet returns the contract's whole code set (agent-emitted and
// backend-synthesized), sorted.
func HostResultCodeSet() []string {
	all := make([]string, 0, len(completedCodes)+len(failedCodes)+len(backendSynthesizedCodes))
	for _, c := range completedCodes {
		all = append(all, string(c))
	}
	for _, c := range failedCodes {
		all = append(all, string(c))
	}
	all = append(all, backendSynthesizedCodes...)
	slices.Sort(all)
	return all
}

// MaxResultTextBytes bounds the text after "<code>: ".
const MaxResultTextBytes = 500

// redactedMarker replaces every occurrence of a held value.
const redactedMarker = "[redacted]"

// FormatResultMessage renders "<code>: <text>" for a secret_delivery_result.
//
// values are the secret values the handler held while building text (pass
// every one; pass none when it held none). Each is removed from text raw, in
// standard and URL-safe base64 (padded and unpadded) and in lower- and
// upper-case hex, longest form first, BEFORE anything else happens — so
// truncation can never leave a partial value and control-character
// flattening cannot break a match. Then invalid UTF-8 is replaced,
// tab/CR/LF collapse to one space, every other control character and the
// Unicode line/paragraph separators are dropped (the backend's
// SanitizeResultText does the same), surrounding space is trimmed, and the
// text is cut to MaxResultTextBytes on a rune boundary.
//
// Best-effort hygiene: the working copies made here are zeroed, but text is
// an immutable string the caller built and cannot be zeroed by anyone.
func FormatResultMessage(code Code, text string, values ...[]byte) string {
	text = redactValues(text, values...)
	text = sanitizeResultText(text, MaxResultTextBytes)
	if text == "" {
		text = "(no detail)"
	}
	return string(code) + ": " + text
}

// redactValues removes every held value, in every encoding a program is
// likely to print it in, from text.
func redactValues(text string, values ...[]byte) string {
	if text == "" {
		return text
	}
	var forms [][]byte
	var encoded [][]byte
	defer func() {
		for _, e := range encoded {
			clear(e)
		}
	}()
	for _, v := range values {
		if len(v) == 0 {
			continue
		}
		forms = append(forms, v)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			e := make([]byte, enc.EncodedLen(len(v)))
			enc.Encode(e, v)
			encoded = append(encoded, e)
			forms = append(forms, e)
		}
		lower := make([]byte, hex.EncodedLen(len(v)))
		hex.Encode(lower, v)
		upper := bytes.ToUpper(lower)
		encoded = append(encoded, lower, upper)
		forms = append(forms, lower, upper)
	}
	if len(forms) == 0 {
		return text
	}
	// Longest first: one form can contain another (a value inside its own
	// padded base64, a short value inside a long one), and replacing the
	// shorter first would break the longer match.
	slices.SortStableFunc(forms, func(a, b []byte) int { return len(b) - len(a) })
	buf := []byte(text)
	for _, f := range forms {
		next := bytes.ReplaceAll(buf, f, []byte(redactedMarker))
		clear(buf)
		buf = next
	}
	out := string(buf)
	clear(buf)
	return out
}

// sanitizeResultText makes text one clean line of at most maxBytes bytes.
func sanitizeResultText(s string, maxBytes int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
		case unicode.IsControl(r) || r == '\u2028' || r == '\u2029':
			// dropped
		default:
			b.WriteRune(r)
			lastSpace = r == ' '
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxBytes {
		cut := 0
		for i, r := range out {
			if i+utf8.RuneLen(r) > maxBytes {
				break
			}
			cut = i + utf8.RuneLen(r)
		}
		out = strings.TrimRight(out[:cut], " ")
	}
	return out
}
