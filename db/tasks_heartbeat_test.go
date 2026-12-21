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

func TestDeadlineExtensionBounds(t *testing.T) {
	stepCases := []struct{ in, want int }{
		{-10, MinDeadlineExtensionSeconds},
		{0, MinDeadlineExtensionSeconds},
		{30, MinDeadlineExtensionSeconds},
		{60, 60},
		{300, 300},
		{600, 600},
		{900, MaxDeadlineExtensionStepSeconds},
		{1800, MaxDeadlineExtensionStepSeconds},
	}
	for _, tc := range stepCases {
		if got := ClampDeadlineExtensionStep(tc.in); got != tc.want {
			t.Fatalf("ClampDeadlineExtensionStep(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}

	capCases := []struct{ timeout, want int }{
		{0, 0},
		{-60, 0},
		{600, MinMaxTotalExtensionSeconds},
		{1200, 400},
		{1800, 600},
		{2700, MaxMaxTotalExtensionSeconds},
		{3600, MaxMaxTotalExtensionSeconds},
		{7200, MaxMaxTotalExtensionSeconds},
	}
	for _, tc := range capCases {
		if got := MaxDeadlineExtensionCap(tc.timeout); got != tc.want {
			t.Fatalf("MaxDeadlineExtensionCap(%d) = %d, want %d", tc.timeout, got, tc.want)
		}
	}
}
