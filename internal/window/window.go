// Package window decides whether a patch apply may START now (fix-design 8.8).
//
// It replaces the hour-and-weekday UTC matcher of the retired internal/patch/window.go
// (minute, day of month and month were ignored; an empty list meant never). The window is
// not a cron expression any more: the backend computes the absolute opening in the
// environment's time zone and signs two unix instants, so the agent only compares numbers.
//
// The window is a START constraint (decision D11): a transaction that has begun is never
// signalled or killed when the window ends, because a killed dpkg is worse than a late one.
// The helper therefore calls Check before it starts, and once more right before the install
// begins (the update and the simulations can take minutes); never after the install has begun.
package window

// Reasons Check returns. They are the stable refusal codes of fix-design 8.2.
const (
	OutsideWindow  = "outside_window"
	WindowTooShort = "window_too_short"
	Invalid        = "window_invalid"
)

// Bounds of the contract (fix-design 7.2), the same ones the signed-args decoder enforces.
const (
	MinSpan         = 60
	MaxSpan         = 86400
	MinMinRemaining = 60
	MaxMinRemaining = 3600
)

// Check returns "" when an apply may start at now (unix seconds), else one of the reason
// codes above. start and end are the signed window bounds, minRemaining the signed time
// that must be left (so a start one second before the end is refused as too short).
//
// now comes from fleetsig.Verifier.AuthenticatedNow() in the agent: max(wall clock, highest
// authenticated iat). A wall clock set back cannot reopen a closed window (the iat bound
// wins), one set forward closes it early. The helper passes its wall clock.
func Check(now, start, end, minRemaining int64) string {
	span := end - start
	if span < MinSpan || span > MaxSpan || minRemaining < MinMinRemaining || minRemaining > MaxMinRemaining || minRemaining > span {
		return Invalid
	}
	if now < start || now >= end {
		return OutsideWindow
	}
	if end-now < minRemaining {
		return WindowTooShort
	}
	return ""
}
