package secretdelivery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Command payloads for host secret delivery (contract §3.2). They are the same
// shapes sencai-backend's internal/sencaiagent/payload.go produces, decoded
// just as strictly: a flat JSON object of strings and numbers, v == 1, exactly
// the fields of its command type and method (a field of the other method must
// be ABSENT, not merely empty), unique case-sensitive keys, no trailing data,
// at most 2048 bytes. TestHostPayloadFieldSet pins the Go field set to the
// backend's.
//
// A payload carries identifiers only, never a value, its length or a hash of
// it. Decoder errors are fixed texts, so a payload never echoes into a result.
//
// One deliberate difference from the backend: Validate here checks SHAPE
// only. The compiled-in denylists (reserved paths, denied units and variable
// names) are applied by the local gates, so a denied target is answered with
// its specific code (refused_path_reserved, refused_unit_not_allowed,
// refused_env_name_denied) instead of refused_invalid_payload. The backend
// never emits such a payload, so nothing it sends is refused differently.

// HostPayloadVersion is the only payload version this agent accepts.
const HostPayloadVersion = 1

// Host command types.
const (
	CommandTypeApply  = "secret_delivery.apply"
	CommandTypeDelete = "secret_delivery.delete"
)

const maxPayloadBytes = 2048

var (
	errPayloadRequired = errors.New("payload is required")
	errPayloadTooLarge = fmt.Errorf("payload exceeds %d bytes", maxPayloadBytes)
	errPayloadShape    = errors.New("payload is not a flat JSON object of strings and numbers with unique keys")
	errPayloadTypes    = errors.New("payload has a field of the wrong type or out of range")
	errPayloadTrailing = errors.New("payload has trailing data")
	errPayloadFieldSet = errors.New("payload does not carry exactly the fields of its command type and method")
	errPayloadMethod   = errors.New("method must be file or env_var")
)

// HostApplyPayload is the payload of a secret_delivery.apply command.
type HostApplyPayload struct {
	V                 int    `json:"v"`
	SecretInjectionID string `json:"secret_injection_id"`
	Method            string `json:"method"`
	Path              string `json:"path,omitempty"`
	Mode              string `json:"mode,omitempty"`
	Owner             string `json:"owner,omitempty"`
	Group             string `json:"group,omitempty"`
	Unit              string `json:"unit,omitempty"`
	Name              string `json:"name,omitempty"`
	Restart           string `json:"restart,omitempty"`
	ValueVersion      uint32 `json:"value_version"`
	Generation        uint32 `json:"generation"`
}

// HostDeletePayload is the payload of a secret_delivery.delete command: the
// apply payload without value_version, and for a file target without
// mode/owner/group. An env_var delete keeps restart, because removal honours
// the row's restart policy.
type HostDeletePayload struct {
	V                 int    `json:"v"`
	SecretInjectionID string `json:"secret_injection_id"`
	Method            string `json:"method"`
	Path              string `json:"path,omitempty"`
	Unit              string `json:"unit,omitempty"`
	Name              string `json:"name,omitempty"`
	Restart           string `json:"restart,omitempty"`
	Generation        uint32 `json:"generation"`
}

var (
	applyFileFields    = []string{"v", "secret_injection_id", "method", "path", "mode", "owner", "group", "value_version", "generation"}
	applyEnvVarFields  = []string{"v", "secret_injection_id", "method", "unit", "name", "restart", "value_version", "generation"}
	deleteFileFields   = []string{"v", "secret_injection_id", "method", "path", "generation"}
	deleteEnvVarFields = []string{"v", "secret_injection_id", "method", "unit", "name", "restart", "generation"}
)

func applyFieldsFor(method string) []string {
	switch method {
	case MethodFile:
		return applyFileFields
	case MethodEnvVar:
		return applyEnvVarFields
	}
	return nil
}

func deleteFieldsFor(method string) []string {
	switch method {
	case MethodFile:
		return deleteFileFields
	case MethodEnvVar:
		return deleteEnvVarFields
	}
	return nil
}

// Target returns the payload's delivery target.
func (p HostApplyPayload) Target() Target {
	if p.Method == MethodFile {
		return Target{Method: MethodFile, Path: p.Path}
	}
	return Target{Method: p.Method, Unit: p.Unit, Name: p.Name}
}

// Target returns the payload's delivery target.
func (p HostDeletePayload) Target() Target {
	if p.Method == MethodFile {
		return Target{Method: MethodFile, Path: p.Path}
	}
	return Target{Method: p.Method, Unit: p.Unit, Name: p.Name}
}

// Validate checks every field against the §3.3 shape rules (not the
// denylists; see the package comment above).
func (p HostApplyPayload) Validate() error {
	if err := validatePayloadHeader(p.V, p.SecretInjectionID); err != nil {
		return err
	}
	switch p.Method {
	case MethodFile:
		if p.Unit != "" || p.Name != "" || p.Restart != "" {
			return errPayloadFieldSet
		}
		if ValidateFilePath(p.Path) != nil {
			return errors.New("path is not a valid file path")
		}
		if _, ok := FileModeBits(p.Mode); !ok {
			return errors.New("mode must be 0400, 0440, 0600 or 0640")
		}
		if !ValidOwnerOrGroup(p.Owner) {
			return errors.New("owner is not a valid account name or numeric id")
		}
		if !ValidOwnerOrGroup(p.Group) {
			return errors.New("group is not a valid group name or numeric id")
		}
	case MethodEnvVar:
		if p.Path != "" || p.Mode != "" || p.Owner != "" || p.Group != "" {
			return errPayloadFieldSet
		}
		if err := validateEnvTargetShape(p.Unit, p.Name, p.Restart); err != nil {
			return err
		}
	default:
		return errPayloadMethod
	}
	if p.ValueVersion == 0 {
		return errors.New("value_version must be at least 1")
	}
	if p.Generation == 0 {
		return errors.New("generation must be at least 1")
	}
	return nil
}

// Validate checks every field against the §3.3 shape rules.
func (p HostDeletePayload) Validate() error {
	if err := validatePayloadHeader(p.V, p.SecretInjectionID); err != nil {
		return err
	}
	switch p.Method {
	case MethodFile:
		if p.Unit != "" || p.Name != "" || p.Restart != "" {
			return errPayloadFieldSet
		}
		if ValidateFilePath(p.Path) != nil {
			return errors.New("path is not a valid file path")
		}
	case MethodEnvVar:
		if p.Path != "" {
			return errPayloadFieldSet
		}
		if err := validateEnvTargetShape(p.Unit, p.Name, p.Restart); err != nil {
			return err
		}
	default:
		return errPayloadMethod
	}
	if p.Generation == 0 {
		return errors.New("generation must be at least 1")
	}
	return nil
}

func validatePayloadHeader(v int, injectionID string) error {
	if v != HostPayloadVersion {
		return fmt.Errorf("v must be %d", HostPayloadVersion)
	}
	if !ValidDocumentID(injectionID) {
		return errors.New("secret_injection_id is not a document id")
	}
	return nil
}

func validateEnvTargetShape(unit, name, restart string) error {
	if !ValidUnitName(unit) {
		return errors.New("unit is not a valid .service unit name")
	}
	if !ValidEnvName(name) {
		return errors.New("name is not a valid environment variable name")
	}
	if !ValidRestartPolicy(restart) {
		return errors.New("restart must be none or try-restart")
	}
	return nil
}

// DecodeHostApplyPayload strictly decodes and validates an apply payload.
func DecodeHostApplyPayload(raw []byte) (HostApplyPayload, error) {
	var p HostApplyPayload
	if err := decodePayload(raw, applyFieldsFor, &p); err != nil {
		return HostApplyPayload{}, err
	}
	if err := p.Validate(); err != nil {
		return HostApplyPayload{}, err
	}
	return p, nil
}

// DecodeHostDeletePayload strictly decodes and validates a delete payload. A
// delete carrying value_version, or a file delete carrying mode/owner/group,
// is refused.
func DecodeHostDeletePayload(raw []byte) (HostDeletePayload, error) {
	var p HostDeletePayload
	if err := decodePayload(raw, deleteFieldsFor, &p); err != nil {
		return HostDeletePayload{}, err
	}
	if err := p.Validate(); err != nil {
		return HostDeletePayload{}, err
	}
	return p, nil
}

// decodePayload checks the raw shape first — encoding/json alone cannot tell
// an absent field from an empty one, matches keys case-insensitively and keeps
// the last of two duplicate keys — then decodes into dst.
func decodePayload(raw []byte, fieldsFor func(method string) []string, dst any) error {
	if len(raw) == 0 {
		return errPayloadRequired
	}
	if len(raw) > maxPayloadBytes {
		return errPayloadTooLarge
	}
	present, method, err := scanPayloadObject(raw)
	if err != nil {
		return err
	}
	want := fieldsFor(method)
	if want == nil {
		return errPayloadMethod
	}
	if len(present) != len(want) {
		return errPayloadFieldSet
	}
	for _, field := range want {
		if !present[field] {
			return errPayloadFieldSet
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errPayloadTypes
	}
	if _, err := dec.Token(); err != io.EOF {
		return errPayloadTrailing
	}
	return nil
}

// scanPayloadObject walks the raw tokens: one JSON object, keys unique (exact,
// case-sensitive), every value a string or a number, nothing after the closing
// brace. It returns the keys present and the method string.
func scanPayloadObject(raw []byte) (map[string]bool, string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	open, err := dec.Token()
	if err != nil || open != json.Delim('{') {
		return nil, "", errPayloadShape
	}
	present := make(map[string]bool)
	method := ""
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, "", errPayloadShape
		}
		key, ok := keyTok.(string)
		if !ok || present[key] {
			return nil, "", errPayloadShape
		}
		present[key] = true
		valueTok, err := dec.Token()
		if err != nil {
			return nil, "", errPayloadShape
		}
		switch v := valueTok.(type) {
		case string:
			if key == "method" {
				method = v
			}
		case json.Number:
		default:
			return nil, "", errPayloadShape
		}
	}
	closing, err := dec.Token()
	if err != nil || closing != json.Delim('}') {
		return nil, "", errPayloadShape
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, "", errPayloadTrailing
	}
	return present, method, nil
}
