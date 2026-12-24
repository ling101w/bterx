package evidence

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/vault"
)

func TestRunRaceProbePreConnectedBarrierAndDenoisedClustering(t *testing.T) {
	// Vulnerable non-atomic check-then-act endpoint (classic coupon TOCTOU).
	var redeemed atomic.Int32
	var reqID atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Deliberately emit unique X-Request-Id and Date on every response to verify
		// denoised body clustering does NOT false-positive on volatile headers!
		w.Header().Set("X-Request-Id", fmt.Sprintf("req-%d", reqID.Add(1)))
		w.Header().Set("Content-Type", "application/json")
		if redeemed.Load() == 0 {
			time.Sleep(15 * time.Millisecond)
			redeemed.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"redeemed":true}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"redeemed":false}`))
	}))
	defer srv.Close()

	res, err := RunRaceProbe(context.Background(), RaceProbeSpec{
		Method:      http.MethodPost,
		URL:         srv.URL + "/api/coupon/redeem",
		Body:        `{"code":"FREE100"}`,
		Concurrency: 6,
	})
	if err != nil {
		t.Fatalf("RunRaceProbe: %v", err)
	}
	if res.SyncMode != "http1_last_byte_barrier" {
		t.Fatalf("unexpected sync_mode: %s", res.SyncMode)
	}
	if res.SuccessCount2xx < 2 {
		t.Fatalf("expected race window to yield >=2 2xx responses, got %+v", res)
	}

	// Deterministic constant endpoint must report ResponsesDiverged=false despite
	// changing X-Request-Id / Date headers.
	steady := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", fmt.Sprintf("steady-%d", reqID.Add(1)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"identical"}`))
	}))
	defer steady.Close()

	mut := &vault.RequestMutator{
		ID:            "per_slot",
		Mode:          vault.MutatorModeDeclarative,
		Algorithm:     "hmac_sha256",
		PrimarySecret: "race_secret_key",
	}
	steadyRes, err := RunRaceProbe(context.Background(), RaceProbeSpec{
		Method:         http.MethodPost,
		URL:            steady.URL + "/api/idempotent",
		Body:           `{}`,
		Concurrency:    4,
		PerSlotMutator: true,
		Mutator:        mut,
	})
	if err != nil {
		t.Fatalf("steady RunRaceProbe: %v", err)
	}
	if steadyRes.ResponsesDiverged || steadyRes.DistinctBodyDigests != 1 {
		t.Fatalf("volatile headers should not cause ResponsesDiverged=true: %+v", steadyRes)
	}
}
