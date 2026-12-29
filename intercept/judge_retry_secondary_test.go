package intercept

import (
	"context"
	"testing"
	"time"
)

func TestReviewWithRetryPreservesSecondaryBudgetOnPrimaryTimeout(t *testing.T) {
	cfg := JudgeConfig{
		Enabled:            true,
		ProfileID:          5,
		SecondaryProfileID: 1,
		TimeoutSeconds:     1,
		RetryCount:         0,
	}
	dec, err := reviewWithRetry(t.Context(), cfg, func(ctx context.Context, _ int64, _ string, _ ReviewInput) (Decision, error) {
		jevCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
		<-jevCtx.Done()
		if ctx.Err() != nil {
			return Decision{}, ctx.Err()
		}
		return Decision{Action: "allow", ProfileID: 1, Message: "secondary recovered"}, nil
	}, ReviewInput{Tool: "Bash"})
	if err != nil || dec.Action != "allow" || dec.ProfileID != 1 {
		t.Fatalf("expected secondary recovery after Jev timeout, got dec=%+v err=%v", dec, err)
	}
}
