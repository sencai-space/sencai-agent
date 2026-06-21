package patch

import (
	"fmt"
	"strings"
	"time"
)

// InMaintenanceWindow returns true if the current time falls within any of the given
// cron-style windows (format: "* * * * *" — min hour dom month dow).
// Simplified: only checks hour and weekday fields (fields 2 and 5).
func InMaintenanceWindow(windows []string) bool {
	now := time.Now().UTC()
	for _, w := range windows {
		if matchWindow(w, now) {
			return true
		}
	}
	return false
}

func matchWindow(cronExpr string, t time.Time) bool {
	fields := strings.Fields(cronExpr)
	if len(fields) != 5 {
		return false
	}
	// fields: min hour dom month dow
	hourField := fields[1]
	dowField := fields[4]

	if hourField != "*" {
		if !matchField(hourField, t.Hour(), 0, 23) {
			return false
		}
	}
	if dowField != "*" {
		dow := int(t.Weekday()) // 0=Sunday
		if !matchField(dowField, dow, 0, 6) {
			return false
		}
	}
	return true
}

func matchField(field string, val, min, max int) bool {
	if field == "*" {
		return true
	}
	// Handle comma-separated and ranges
	for _, part := range strings.Split(field, ",") {
		if strings.Contains(part, "-") {
			var lo, hi int
			if _, err := fmt.Sscanf(part, "%d-%d", &lo, &hi); err == nil {
				if lo < min {
					lo = min
				}
				if hi > max {
					hi = max
				}
				if val >= lo && val <= hi {
					return true
				}
			}
		} else {
			var n int
			if _, err := fmt.Sscanf(part, "%d", &n); err == nil && n == val {
				return true
			}
		}
	}
	return false
}
