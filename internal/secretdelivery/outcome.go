package secretdelivery

// Outcome is what one delivery operation reports to the platform: a result
// code from the contract's allow-list (§5.12) and the finished result message
// "<code>: <text>", already sanitised, bounded and redacted. Writers never put
// a value into a text; the redaction FormatResultMessage performs is the
// second line of defence, not the first.
type Outcome struct {
	Code    Code
	Message string
}

// Status is the status the contract assigns to the outcome's code.
func (o Outcome) Status() string {
	s, _ := o.Code.Status()
	return s
}

// outcome builds an Outcome. held are every secret value the caller holds at
// that moment (the value being delivered, and on the environment path the
// values of the other variables it read back).
func outcome(code Code, text string, held ...[]byte) Outcome {
	return Outcome{Code: code, Message: FormatResultMessage(code, text, held...)}
}

// disabledOutcome is refused_disabled for a policy snapshot that does not
// allow delivery: the config error when there is one, otherwise the hint that
// the policy file does not enable it.
func disabledOutcome(snap PolicySnapshot, held ...[]byte) Outcome {
	if snap.ConfigError != "" {
		return outcome(CodeRefusedDisabled, "secret delivery is disabled on this host: "+snap.ConfigError, held...)
	}
	return outcome(CodeRefusedDisabled, "secret delivery is not enabled in "+PolicyPath+" on this host", held...)
}

// opError is a refusal or failure raised deep inside a writer. It carries the
// result code and a text that never contains a value; the operation that
// catches it turns it into an Outcome.
type opError struct {
	code Code
	text string
}

func (e *opError) Error() string { return string(e.code) + ": " + e.text }

func refusal(code Code, text string) *opError { return &opError{code: code, text: text} }

// CleanupResult is what revoke cleanup (§5.10) did for one injection. Only
// the code is kept: cleanup sends no results and logs codes only.
type CleanupResult struct {
	SecretInjectionID string
	Code              Code
}
