package llmpool

import (
	"testing"
	"time"
)

// A configured soft-trip threshold replaces the default: two transient failures
// are enough, and the fixed cooldown replaces the 1/5/30min ladder.
func TestSetPolicyOverridesThresholdAndCooldown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(2, 90*time.Second)
	if reg.Trip(1, "429", false) {
		t.Fatal("tripped on the first transient failure, want the second")
	}
	if !reg.Trip(1, "429", false) {
		t.Fatal("should trip on transient failure #2")
	}
	st := reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("cooldown=%v, want ~90s", d)
	}
	// Every later trip keeps the same fixed window instead of climbing the ladder.
	reg.Trip(1, "429", true)
	st = reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("second cooldown=%v, want ~90s (fixed)", d)
	}
}

// A negative threshold turns off soft tripping entirely: transient failures never
// open the breaker, deterministic ones still do immediately.
func TestSetPolicyDisablesSoftTrip(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(-1, 0)
	for i := range 10 {
		if reg.Trip(1, "429", false) {
			t.Fatalf("transient failure #%d tripped the breaker, want never", i+1)
		}
	}
	if reg.IsOpen(1) {
		t.Fatal("breaker should stay closed for transient failures")
	}
	if !reg.Trip(1, "no credit", true) {
		t.Fatal("a hard failure must still trip immediately")
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown=%v, want the default first rung (~1min)", d)
	}
}

// The zero policy is the historical behaviour: 3 transient failures, ladder cooldown.
func TestZeroPolicyKeepsDefaults(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(0, 0)
	for i := 1; i < softTripAfter; i++ {
		if reg.Trip(1, "429", false) {
			t.Fatalf("tripped after %d transient failures, want %d", i, softTripAfter)
		}
	}
	if !reg.Trip(1, "429", false) {
		t.Fatalf("should trip on failure #%d", softTripAfter)
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown=%v, want the first ladder rung (~1min)", d)
	}
}

func TestParseResetTimeAndHardTripExtendsCooldown(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, loc)

	msg := `status 429: {"error":{"code":"1310","message":"您已达到每周/每月使用上限，您的限额将在 2026-12-30 11:01:23 重置。"}}`
	got, ok := ParseResetTime(msg, now)
	if !ok {
		t.Fatalf("expected ParseResetTime to parse %q", msg)
	}
	want := time.Date(2026, 12, 30, 11, 1, 23, 0, loc)
	if !got.Equal(want) {
		t.Fatalf("parsed=%v, want %v", got, want)
	}

	// Leading request/log timestamp in the past must not shadow the future reset timestamp.
	prefixedMsg := `[2026-12-29 10:00:00] status 429: {"error":{"code":"1310","message":"您的限额将在 2026-12-30 11:01:23 重置。"}}`
	gotPrefixed, ok := ParseResetTime(prefixedMsg, now)
	if !ok || !gotPrefixed.Equal(want) {
		t.Fatalf("prefixed parsed=%v (ok=%v), want %v", gotPrefixed, ok, want)
	}

	// RFC3339 UTC timestamp must preserve UTC timezone accurately.
	rfcMsg := `quota reset at 2026-12-30T03:01:23Z`
	gotRFC, ok := ParseResetTime(rfcMsg, now)
	if !ok || !gotRFC.Equal(want) {
		t.Fatalf("rfc3339 parsed=%v (ok=%v), want %v", gotRFC, ok, want)
	}

	// Minute-precision timestamp (without seconds).
	minMsg := `您的限额将在 2026-12-30 11:01 重置。`
	wantMin := time.Date(2026, 12, 30, 11, 1, 0, 0, loc)
	gotMin, ok := ParseResetTime(minMsg, now)
	if !ok || !gotMin.Equal(wantMin) {
		t.Fatalf("minute parsed=%v (ok=%v), want %v", gotMin, ok, wantMin)
	}

	// Far-future timestamps must be clamped to 7 days.
	farMsg := `您的限额将在 2030-01-01 00:00:00 重置。`
	clamped, ok := ParseResetTime(farMsg, now)
	if !ok || !clamped.Equal(now.Add(maxParsedResetCooldown)) {
		t.Fatalf("expected 7d clamp, got ok=%v t=%v", ok, clamped)
	}

	// Hard trip honors future reset time; soft trip does not.
	reg := NewRegistry(nil, nil)
	future := time.Now().Add(6 * time.Hour).Truncate(time.Second)
	futureMsg := `status 429: {"error":{"code":"1310","message":"您的限额将在 ` + future.Format("2006-01-02 15:04:05") + ` 重置。"}}`
	if !reg.Trip(9, futureMsg, true) {
		t.Fatal("expected hard trip to open breaker")
	}
	if d := time.Until(reg.Get(9).OpenUntil); d < 5*time.Hour {
		t.Fatalf("expected OpenUntil to honor reset timestamp (~6h), got remaining=%v", d)
	}
}
