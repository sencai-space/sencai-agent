package fleetsig

import (
	"strconv"
	"time"
)

// Command signing modes (config.yaml command_signing). There is deliberately no
// "off": the weakest setting is "auto".
const (
	ModeAuto     = "auto"
	ModeRequired = "required"
)

// autoSunsetUnixStr is overridden at build time:
//
//	-ldflags "-X github.com/sencai/sencai-agent/internal/fleetsig.autoSunsetUnixStr=<unix>"
//
// with the build date plus 30 days (release.yml). After that moment a build in
// "auto" behaves like "required": the window in which a compromised gateway could
// keep feeding an unlatched agent unsigned frames has a fixed end. It is a
// compiled-in constant on purpose; no config value or message can move it.
// "0" (a local build without the flag) means no sunset.
var autoSunsetUnixStr = "0"

// AutoSunsetUnix returns the compiled-in sunset of the "auto" mode, 0 = none.
func AutoSunsetUnix() int64 {
	n, err := strconv.ParseInt(autoSunsetUnixStr, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// NormaliseMode maps the config value to a mode. An empty value is "auto" (an
// agent upgraded from a build without signing). An unrecognised value is
// "required" and ok is false so the caller logs an ERROR: a fail-open switch would
// turn a typo into a downgrade.
func NormaliseMode(raw string) (mode string, ok bool) {
	switch raw {
	case "", ModeAuto:
		return ModeAuto, true
	case ModeRequired:
		return ModeRequired, true
	}
	return ModeRequired, false
}

// Clock returns the current time; injected so tests control it.
type Clock func() time.Time
