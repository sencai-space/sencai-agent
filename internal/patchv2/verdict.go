package patchv2

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Stable reason codes (fix-design 8.2) used by the verdict. Two codes are an addition of this
// implementation, for failures the vocabulary has no word for; the backend shows an unknown
// code verbatim and treats it as a human-class failure (10.4.2a: "every other reason"):
//   - apt_simulation_failed: apt could not simulate the transaction (it refused for a reason
//     other than a missing package or version, or its output did not parse);
//   - apt_install_failed: apt-get install itself exited non-zero without leaving dpkg broken.
const (
	ReasonExcluded         = "excluded_package"
	ReasonWouldRemove      = "would_remove"
	ReasonTransactionGrew  = "transaction_grew"
	ReasonHeld             = "held_package"
	ReasonNotInstalled     = "package_not_installed"
	ReasonVersionMissing   = "version_unavailable"
	ReasonBelowMinimum     = "version_below_minimum"
	ReasonOrigin           = "origin_not_security"
	ReasonSimulationFailed = "apt_simulation_failed"
	ReasonInstallFailed    = "apt_install_failed"
	ReasonUpdateFailed     = "apt_update_failed"
	ReasonLockTimeout      = "lock_timeout"
	ReasonDiskSpace        = "insufficient_disk"
	ReasonDpkgInconsistent = "dpkg_inconsistent"
)

// Item statuses of a preview (fix-design 7.5).
const (
	ItemOK                 = "ok"
	ItemNotInstalled       = "not_installed"
	ItemVersionUnavailable = "version_unavailable"
	ItemBelowMinimum       = "version_below_minimum"
	ItemOriginNotSecurity  = "origin_not_security"
	ItemHeld               = "held"
	ItemExcluded           = "excluded"
	ItemRemoval            = "removal"
)

// ItemOutcome is the verdict for one requested package.
type ItemOutcome struct {
	Name      string `json:"name"`
	Arch      string `json:"arch"`
	Before    string `json:"before"`
	Candidate string `json:"candidate"`
	Origin    string `json:"origin"`
	Security  bool   `json:"security"`
	Status    string `json:"status"`
	Reason    string `json:"reason"`
	// Pending is true when apt would change this package (an Inst line exists).
	Pending bool `json:"-"`
}

// Dep is a package of the transaction that is not one of the requested items.
type Dep struct {
	Name      string `json:"name"`
	Before    string `json:"before"`
	Candidate string `json:"candidate"`
	Change    string `json:"change"` // upgrade | install | remove
}

// Verdict is the result of simulating the transaction for an item list.
type Verdict struct {
	Items []ItemOutcome
	Deps  []Dep

	Installs int
	Upgrades int
	Removals int

	Held         []string
	ExcludedHits []string
	// Grew lists transaction packages that are neither items nor allowed dependencies
	// (apply only).
	Grew []string
	// KernelInTransaction: a kernel package is part of the transaction.
	KernelInTransaction bool

	DownloadBytes     int64
	InstallDeltaBytes int64
	EstimatedSeconds  int

	TxnHash string
	// Lines is the transaction in apt order, for the install and its final check.
	Lines []Inst

	// Refusal is the reason code when the transaction must not run, "" when it may.
	Refusal string
	// Detail is human text for the log (first apt error); it never travels on the wire as a code.
	Detail string
}

// OK reports whether the transaction may run.
func (v *Verdict) OK() bool { return v.Refusal == "" }

// priority of item reasons when several items fail: the first in this list names the verdict.
var itemReasonOrder = []string{ReasonNotInstalled, ReasonHeld, ReasonVersionMissing, ReasonBelowMinimum, ReasonOrigin}

func reasonOfStatus(status string) string {
	switch status {
	case ItemNotInstalled:
		return ReasonNotInstalled
	case ItemHeld:
		return ReasonHeld
	case ItemVersionUnavailable:
		return ReasonVersionMissing
	case ItemBelowMinimum:
		return ReasonBelowMinimum
	case ItemOriginNotSecurity:
		return ReasonOrigin
	case ItemExcluded:
		return ReasonExcluded
	case ItemRemoval:
		return ReasonWouldRemove
	}
	return ""
}

// decide sets v.Refusal from the facts collected so far, in the order of fix-design 8.5.3.
func (v *Verdict) decide(applying bool) {
	switch {
	case len(v.ExcludedHits) > 0:
		v.Refusal = ReasonExcluded
	case v.Removals > 0:
		v.Refusal = ReasonWouldRemove
	case applying && len(v.Grew) > 0:
		v.Refusal = ReasonTransactionGrew
	}
	if v.Refusal != "" {
		return
	}
	bad := map[string]bool{}
	for _, it := range v.Items {
		if it.Status != ItemOK {
			bad[reasonOfStatus(it.Status)] = true
		}
	}
	for _, r := range itemReasonOrder {
		if bad[r] {
			v.Refusal = r
			return
		}
	}
	// A held dependency (not an item) also refuses.
	if len(v.Held) > 0 {
		v.Refusal = ReasonHeld
	}
}

// computeHash is the sha256 of the sorted lines "name old new\n" of the transaction.
func computeHash(lines []Inst) string {
	rows := make([]string, 0, len(lines))
	for _, l := range lines {
		n := l.Name
		if l.Arch != "" {
			n += ":" + l.Arch
		}
		rows = append(rows, n+" "+l.Old+" "+l.New+"\n")
	}
	sort.Strings(rows)
	sum := sha256.Sum256([]byte(strings.Join(rows, "")))
	return hex.EncodeToString(sum[:])
}
