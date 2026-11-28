package model

import (
	"testing"
	"time"
)

func TestLastUsedRefreshInterval(t *testing.T) {
	cases := []struct {
		name    string
		seconds uint
		want    time.Duration
	}{
		{"never expires", 0, MaxLastUsedRefreshInterval},
		{"tiny window", 1, 500 * time.Millisecond},
		{"short window", 120, time.Minute},
		{"window at the cap", 600, MaxLastUsedRefreshInterval},
		{"window above the cap", 3600, MaxLastUsedRefreshInterval},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client := Client{ExpiresAfterInactivitySeconds: c.seconds}
			if got := client.LastUsedRefreshInterval(); got != c.want {
				t.Fatalf("LastUsedRefreshInterval() = %v, want %v", got, c.want)
			}
		})
	}
}
