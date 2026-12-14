package store

import (
	"testing"
	"time"
)

func TestDeviceSeatExpiredBoundary(t *testing.T) {
	deadline := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name      string
		now       time.Time
		graceDays int
		want      bool
	}{
		{"before deadline", deadline.Add(-time.Nanosecond), 0, false},
		{"at deadline", deadline, 0, true},
		{"after deadline", deadline.Add(time.Nanosecond), 0, true},
		{"inside grace", deadline.Add(24*time.Hour - time.Nanosecond), 1, false},
		{"at grace deadline", deadline.Add(24 * time.Hour), 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := deviceSeatExpired(tc.now, deadline, tc.graceDays); got != tc.want {
				t.Fatalf("deviceSeatExpired(%v, %v, %d) = %v, want %v",
					tc.now, deadline, tc.graceDays, got, tc.want)
			}
		})
	}
}
