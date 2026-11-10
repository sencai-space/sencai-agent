package fleetsig

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Inspection is a read-only view of the command signing state in a directory, for
// the CLI (status, update). It never creates, renames or writes anything, so it is
// safe to run next to a live agent.
type Inspection struct {
	Mode           string
	ModeRecognised bool
	Enforce        bool
	Latched        bool
	AutoSunsetUnix int64
	TestKeys       bool
	DevReference   bool // a DEV REFERENCE BUILD (tag devtrust): carries the pinned dev key
	KeysError      error
	State          *State
	StateError     error
	EffectiveCaps  []string
	TrustedKIDs    []string
}

// Inspect reads dir the way the agent would, without side effects.
func Inspect(dir, configuredMode string, now time.Time) Inspection {
	in := Inspection{AutoSunsetUnix: AutoSunsetUnix(), DevReference: DevReference}
	in.Mode, in.ModeRecognised = NormaliseMode(configuredMode)

	if _, err := os.Lstat(filepath.Join(dir, LockFileName)); err == nil {
		in.Latched = true
	} else if !errors.Is(err, os.ErrNotExist) {
		in.Latched = true // an unreadable latch reads as set
	}
	if ks, err := EmbeddedKeySet(); err != nil {
		in.KeysError = err
	} else {
		in.TestKeys = ks.hasTestKey()
		for _, k := range ks.CommandKeys() {
			in.TrustedKIDs = append(in.TrustedKIDs, k.KID)
		}
	}
	st, err := peekState(dir)
	in.State, in.StateError = st, err

	nowEff := now.Unix()
	if st != nil && st.MaxIAT > nowEff {
		nowEff = st.MaxIAT
	}
	in.Enforce = in.Mode == ModeRequired || in.Latched || (in.Mode == ModeAuto && in.AutoSunsetUnix > 0 && nowEff >= in.AutoSunsetUnix)
	if in.Enforce {
		if st != nil {
			in.EffectiveCaps = st.effectiveCaps(nowEff)
			for _, e := range st.Trust.Extra {
				if e.Role == string(RoleCommand) && !contains(st.Trust.Revoked, e.Kid) {
					in.TrustedKIDs = append(in.TrustedKIDs, e.Kid)
				}
			}
		} else {
			in.EffectiveCaps = []string{"monitor"}
		}
	}
	if st != nil {
		var kept []string
		for _, kid := range in.TrustedKIDs {
			if !contains(st.Trust.Revoked, kid) {
				kept = append(kept, kid)
			}
		}
		in.TrustedKIDs = kept
	}
	sort.Strings(in.TrustedKIDs)
	return in
}
