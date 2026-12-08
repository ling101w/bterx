package db

import "testing"

func TestNormalizeHeartbeat(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{-10, DefaultPlanHeartbeatSeconds},
		{0, DefaultPlanHeartbeatSeconds},
		{1, MinPlanHeartbeatSeconds},
		{59, MinPlanHeartbeatSeconds},
		{60, 60},
		{120, 120},
		{600, 600},
		{900, 900},
	}
	for _, tc := range cases {
		if got := normalizeHeartbeat(tc.in); got != tc.want {
			t.Fatalf("normalizeHeartbeat(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
