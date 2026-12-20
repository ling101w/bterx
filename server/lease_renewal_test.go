package server

import (
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

func TestShouldRenewWorkerLease(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ampleDeadline := now.Add(10 * time.Minute).Unix()
	nearDeadline := now.Add(30 * time.Second).Unix()

	cases := []struct {
		name       string
		reason     harness.TerminalReason
		err        error
		wrote      agent.WriteCounts
		used       int
		settling   bool
		deadline   int64
		isSeed     bool
		hasFinding bool
		want       bool
	}{
		{
			name:     "renews on timeout with facts persisted (first renewal)",
			reason:   harness.ReasonTimeout,
			wrote:    agent.WriteCounts{Facts: 1},
			used:     0,
			deadline: ampleDeadline,
			want:     true,
		},
		{
			name:     "rejects second renewal when fact-only (no finding cap=1)",
			reason:   harness.ReasonTimeout,
			wrote:    agent.WriteCounts{Facts: 2},
			used:     workerNoFindingMaxLeaseRenewals,
			deadline: ampleDeadline,
			want:     false,
		},
		{
			name:     "rejects seed intent auto-renewal even with facts/findings",
			reason:   harness.ReasonTimeout,
			wrote:    agent.WriteCounts{Facts: 2, Findings: 1},
			used:     0,
			deadline: ampleDeadline,
			isSeed:   true,
			want:     false,
		},
		{
			name:       "renews on timeout with findings persisted up to finding cap",
			reason:     harness.ReasonTimeout,
			wrote:      agent.WriteCounts{Findings: 1},
			used:       workerMaxLeaseRenewals - 1,
			deadline:   0,
			hasFinding: true,
			want:       true,
		},
		{
			name:     "rejects when no facts or findings persisted",
			reason:   harness.ReasonTimeout,
			wrote:    agent.WriteCounts{Assets: 5},
			used:     0,
			deadline: ampleDeadline,
			want:     false,
		},
		{
			name:       "rejects once finding renewal cap reached",
			reason:     harness.ReasonTimeout,
			wrote:      agent.WriteCounts{Facts: 2, Findings: 1},
			used:       workerMaxLeaseRenewals,
			deadline:   ampleDeadline,
			hasFinding: true,
			want:       false,
		},
		{
			name:     "rejects when task is settling",
			reason:   harness.ReasonTimeout,
			wrote:    agent.WriteCounts{Facts: 1},
			used:     0,
			settling: true,
			deadline: ampleDeadline,
			want:     false,
		},
		{
			name:     "rejects when task deadline is imminent",
			reason:   harness.ReasonTimeout,
			wrote:    agent.WriteCounts{Facts: 1},
			used:     0,
			deadline: nearDeadline,
			want:     false,
		},
		{
			name:     "rejects non-timeout terminal reason",
			reason:   harness.ReasonMaxTurns,
			wrote:    agent.WriteCounts{Facts: 1},
			used:     0,
			deadline: ampleDeadline,
			want:     false,
		},
		{
			name:     "rejects on error",
			reason:   harness.ReasonTimeout,
			err:      errors.New("boom"),
			wrote:    agent.WriteCounts{Facts: 1},
			used:     0,
			deadline: ampleDeadline,
			want:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldRenewWorkerLease(tc.reason, tc.err, tc.wrote, tc.used, tc.settling, tc.deadline, now, tc.isSeed, tc.hasFinding)
			if got != tc.want {
				t.Fatalf("shouldRenewWorkerLease = %v, want %v", got, tc.want)
			}
		})
	}

	if !isSeedIntent(&db.Node{Origin: "seed"}) {
		t.Fatal("expected origin=seed to be detected as seed intent")
	}
	if !isSeedIntent(&db.Node{Origin: "planner", Payload: []byte(`{"seed":true}`)}) {
		t.Fatal("expected payload seed=true to be detected as seed intent")
	}
	if isSeedIntent(&db.Node{Origin: "planner", Payload: []byte(`{"summary":"deep"}`)}) {
		t.Fatal("expected normal planner intent not to be detected as seed intent")
	}
}

func TestEngineLeaseRenewalCounter(t *testing.T) {
	e := &Engine{}
	const intentID = int64(4242)
	if got := e.leaseRenewalCount(intentID); got != 0 {
		t.Fatalf("initial leaseRenewalCount = %d, want 0", got)
	}
	if got := e.bumpLeaseRenewal(intentID); got != 1 {
		t.Fatalf("first bumpLeaseRenewal = %d, want 1", got)
	}
	if got := e.bumpLeaseRenewal(intentID); got != 2 {
		t.Fatalf("second bumpLeaseRenewal = %d, want 2", got)
	}
	if got := e.leaseRenewalCount(intentID); got != 2 {
		t.Fatalf("leaseRenewalCount after 2 bumps = %d, want 2", got)
	}
	e.leaseRenewals.Delete(intentID)
	if got := e.leaseRenewalCount(intentID); got != 0 {
		t.Fatalf("leaseRenewalCount after delete = %d, want 0", got)
	}
}
