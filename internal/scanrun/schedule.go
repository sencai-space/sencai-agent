package scanrun

import (
	"context"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"time"
)

// The schedule of the recurring scans (inventory, patch scan, CIS audit).
//
// Until VM-204 the first scan of each kind fired a fixed 5 / 10 / 15 minutes after the
// PROCESS started (patch / inventory / CIS), so a freshly enrolled host showed nothing
// for about ten minutes. Now the first scan runs a short while after the connection to
// the gateway first came up: inventory 60 to 120 s, patch scan 120 to 240 s, CIS 180 to
// 360 s. The delay is the base value plus a random share of the SAME base value (the
// jitter is as wide as the delay), and each later scan comes 24 h plus up to 5 % of that
// after the previous one. Both matter at fleet size: thousands of agents behind one
// gateway that restart together (a gateway rollout, a power cut, a release) would
// otherwise scan inside the same few seconds and, with a fixed 24 h cadence, stay in
// that phase for ever.
//
// A restart of the agent starts the schedule again, so a restart triggers the same
// quick first scans. That is intended: it is a legitimate way to get data fast.
//
// The old process-start deadlines stay as a FALLBACK: a host whose gateway is
// unreachable is still scanned (the result goes to the on-disk spool and is sent after
// the next successful connect), exactly as before.

// Defaults of the first scan, counted from the first successful gateway connection.
const (
	DefaultFirstInventory = 60 * time.Second
	DefaultFirstPatches   = 2 * time.Minute
	DefaultFirstCIS       = 3 * time.Minute
	// DefaultInterval is the cadence after the first scan (plus DefaultIntervalJitter).
	DefaultInterval = 24 * time.Hour
	// intervalJitterDivisor makes the interval jitter 1/20 = 5 % of the interval.
	intervalJitterDivisor = 20

	// The process-start deadlines that were the only schedule before VM-204.
	FallbackPatches   = 5 * time.Minute
	FallbackInventory = 10 * time.Minute
	FallbackCIS       = 15 * time.Minute
)

// Environment variables that override the config file value (seconds).
const (
	EnvFirstScanInventorySeconds = "SENCAI_FIRST_SCAN_INVENTORY_SECONDS"
	EnvFirstScanPatchesSeconds   = "SENCAI_FIRST_SCAN_PATCHES_SECONDS"
	EnvFirstScanCISSeconds       = "SENCAI_FIRST_SCAN_CIS_SECONDS"

	maxFirstDelaySeconds = 86400
)

// FirstDelays are the resolved first-scan delays.
type FirstDelays struct {
	Inventory, Patches, CIS time.Duration
}

// ResolveFirstDelays turns the config file values (seconds, 0 = not set) and the
// environment into delays. The environment wins over the config file, the config
// file over the default. A value that is not a whole number of seconds in 1..86400 is
// ignored with a warning (the default is used): a typo must not turn the first scan
// into "never" or into "in a nanosecond".
func ResolveFirstDelays(cfgInventory, cfgPatches, cfgCIS int, getenv func(string) string) (FirstDelays, []string) {
	var warns []string
	one := func(env string, cfg int, def time.Duration) time.Duration {
		if raw := strings.TrimSpace(getenv(env)); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > maxFirstDelaySeconds {
				warns = append(warns, fmt.Sprintf("%s=%q is not a whole number of seconds between 1 and %d, ignored", env, raw, maxFirstDelaySeconds))
			} else {
				return time.Duration(n) * time.Second
			}
		}
		if cfg != 0 {
			if cfg < 1 || cfg > maxFirstDelaySeconds {
				warns = append(warns, fmt.Sprintf("the %s first scan delay %d in config.yaml is not between 1 and %d seconds, ignored", env, cfg, maxFirstDelaySeconds))
			} else {
				return time.Duration(cfg) * time.Second
			}
		}
		return def
	}
	return FirstDelays{
		Inventory: one(EnvFirstScanInventorySeconds, cfgInventory, DefaultFirstInventory),
		Patches:   one(EnvFirstScanPatchesSeconds, cfgPatches, DefaultFirstPatches),
		CIS:       one(EnvFirstScanCISSeconds, cfgCIS, DefaultFirstCIS),
	}, warns
}

// Clock is the time source of Periodic; tests substitute a fake one.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// RealClock is the wall clock.
func RealClock() Clock { return realClock{} }

// Schedule is when one kind of scan runs.
type Schedule struct {
	// First is the delay after the first gateway connection.
	First time.Duration
	// Jitter is the most that is added to First (a random value in [0, Jitter]).
	// NewSchedule makes it as wide as First itself.
	Jitter time.Duration
	// Fallback is the delay after PROCESS start at which the first scan runs even if
	// the gateway was never reachable. normalised() makes it at least First+Jitter.
	Fallback time.Duration
	// Interval is the delay between scans after the first one.
	Interval time.Duration
	// IntervalJitter is the most that is added to each Interval (a random value in
	// [0, IntervalJitter], drawn again for every scan, so the phases of a fleet keep
	// spreading). NewSchedule makes it 5 % of Interval. 0 = none.
	IntervalJitter time.Duration

	// jitterFn picks the jitter; nil = a uniform random value. Tests set it.
	jitterFn func(max time.Duration) time.Duration
}

// NewSchedule is the schedule the agent runs: the first scan First after the first
// gateway connection plus a random share of First (so inventory at 60 to 120 s, patch
// scan at 120 to 240 s, CIS at 180 to 360 s with the default delays), process-start
// Fallback if the gateway never comes up, then every 24 h plus up to 5 %.
func NewSchedule(first, fallback time.Duration) Schedule {
	return Schedule{
		First:          first,
		Jitter:         first,
		Fallback:       fallback,
		Interval:       DefaultInterval,
		IntervalJitter: DefaultInterval / intervalJitterDivisor,
	}
}

// normalised fills defaults and makes sure the fallback never shortens a first delay
// an operator configured on purpose.
func (s Schedule) normalised() Schedule {
	if s.Interval <= 0 {
		s.Interval = DefaultInterval
	}
	if s.Jitter < 0 {
		s.Jitter = 0
	}
	if s.IntervalJitter < 0 {
		s.IntervalJitter = 0
	}
	if min := s.First + s.Jitter; s.Fallback < min {
		s.Fallback = min
	}
	if s.jitterFn == nil {
		s.jitterFn = func(max time.Duration) time.Duration {
			if max <= 0 {
				return 0
			}
			return time.Duration(rand.Int63n(int64(max) + 1))
		}
	}
	return s
}

// Periodic drives r: the first request First(+jitter) after up is closed (the first
// gateway connection), or Fallback after the call if up never closes, whichever comes
// first; then one request every Interval(+interval jitter) until ctx ends. Requests go through the
// Runner, so a scan that falls due while another run is active is coalesced, never run
// in parallel. Periodic blocks; run it in a goroutine.
func Periodic(ctx context.Context, clk Clock, up <-chan struct{}, sched Schedule, r *Runner) {
	s := sched.normalised()
	fallback := clk.After(s.Fallback)

	select {
	case <-ctx.Done():
		return
	case <-fallback:
	case <-up:
		first := clk.After(s.First + s.jitterFn(s.Jitter))
		select {
		case <-ctx.Done():
			return
		case <-first:
		case <-fallback:
		}
	}

	for {
		r.Request()
		select {
		case <-ctx.Done():
			return
		case <-clk.After(s.Interval + s.jitterFn(s.IntervalJitter)):
		}
	}
}
