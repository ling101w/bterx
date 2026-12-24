package evidence

import "testing"

func TestEvaluateCVSS31OfficialVectors(t *testing.T) {
	cases := []struct {
		name     string
		vec      string
		wantBase float64
		wantSev  string
	}{
		{
			name:     "Log4Shell critical 10.0",
			vec:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			wantBase: 10.0,
			wantSev:  "critical",
		},
		{
			name:     "Unauth RCE scope unchanged 9.8",
			vec:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			wantBase: 9.8,
			wantSev:  "critical",
		},
		{
			name:     "Reflected XSS 6.1",
			vec:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
			wantBase: 6.1,
			wantSev:  "medium",
		},
		{
			name:     "Authenticated IDOR read high 6.5",
			vec:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
			wantBase: 6.5,
			wantSev:  "medium",
		},
		{
			name:     "Zero impact 0.0",
			vec:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			wantBase: 0.0,
			wantSev:  "none",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := EvaluateCVSS31(CVSSInput{Vector: tc.vec})
			if err != nil {
				t.Fatalf("EvaluateCVSS31(%s): %v", tc.vec, err)
			}
			if res.BaseScore != tc.wantBase || res.BaseSeverity != tc.wantSev {
				t.Fatalf("got %.1f/%s, want %.1f/%s", res.BaseScore, res.BaseSeverity, tc.wantBase, tc.wantSev)
			}
		})
	}
}

func TestEvaluateCVSS31MismatchAndRequiredReasons(t *testing.T) {
	wrong := 9.8
	if _, err := EvaluateCVSS31(CVSSInput{
		Vector:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		ClaimedBaseScore: &wrong,
	}); err == nil {
		t.Fatalf("expected cvss_mismatch error for claimed 9.8 on 6.1 vector")
	}

	if _, err := EvaluateCVSS31(CVSSInput{
		Vector:         "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		RequireReasons: true,
		MetricReasons:  map[string]string{"AV": "public internet"},
	}); err == nil {
		t.Fatalf("expected error when RequireReasons=true and base metrics lack reasons")
	}

	capPending := EffectiveSeverityCap(9.8, "pending")
	if !capPending.Capped || capPending.EffectiveScore != 6.9 || capPending.EffectiveSeverity != "medium" {
		t.Fatalf("pending 9.8 should cap to 6.9/medium, got %+v", capPending)
	}
	capConfirmed := EffectiveSeverityCap(9.8, "confirmed")
	if capConfirmed.Capped || capConfirmed.EffectiveScore != 9.8 || capConfirmed.EffectiveSeverity != "critical" {
		t.Fatalf("confirmed 9.8 should stay 9.8/critical, got %+v", capConfirmed)
	}
}
