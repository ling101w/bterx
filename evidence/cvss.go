package evidence

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// CVSSResult holds the official CVSS 3.1 computed scores, severity ratings,
// confidence-capped effective severity, and per-metric evidence justifications.
type CVSSResult struct {
	CalculatorVersion    string            `json:"calculator_version"`
	Vector               string            `json:"vector"`
	BaseScore            float64           `json:"base_score"`
	BaseSeverity         string            `json:"base_severity"`
	TemporalScore        float64           `json:"temporal_score"`
	TemporalSeverity     string            `json:"temporal_severity"`
	EnvironmentalScore   float64           `json:"environmental_score"`
	EnvironmentalSeverity string           `json:"environmental_severity"`
	MetricReasons        map[string]string `json:"metric_reasons,omitempty"`
}

// EffectiveSeverityResult caps displayed severity based on verification confidence
// so unverified/pending claims cannot present as Critical/High on export.
type EffectiveSeverityResult struct {
	AssessedScore    float64 `json:"assessed_score"`
	AssessedSeverity string  `json:"assessed_severity"`
	EffectiveScore   float64 `json:"effective_score"`
	EffectiveSeverity string `json:"effective_severity"`
	Confidence       string  `json:"confidence"` // confirmed | likely | possible
	Capped           bool    `json:"capped"`
}

// CVSSInput supplies a CVSS:3.1 vector, optional per-metric reasons, and optional
// caller-claimed base score for strict anti-hallucination verification.
type CVSSInput struct {
	Vector           string            `json:"vector"`
	MetricReasons    map[string]string `json:"metric_reasons,omitempty"`
	RequireReasons   bool              `json:"require_reasons,omitempty"`
	ClaimedBaseScore *float64          `json:"claimed_base_score,omitempty"`
}

var cvssBaseMetricKeys = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// EvaluateCVSS31 parses, validates, and scores a CVSS 3.1 vector using the
// official FIRST CVSS v3.1 specification (exact integer 5-decimal Roundup).
func EvaluateCVSS31(in CVSSInput) (*CVSSResult, error) {
	vec := strings.TrimSpace(in.Vector)
	if !strings.HasPrefix(vec, "CVSS:3.1/") {
		return nil, fmt.Errorf("CVSS 向量必须以 CVSS:3.1/ 开头，实际为 %q", vec)
	}
	metrics, err := parseCVSS31Vector(vec)
	if err != nil {
		return nil, err
	}
	if in.RequireReasons {
		for _, k := range cvssBaseMetricKeys {
			if strings.TrimSpace(in.MetricReasons[k]) == "" {
				return nil, fmt.Errorf("缺少必填基础指标 %s 的证据理由 (metric_reasons.%s)", k, k)
			}
		}
		for k := range in.MetricReasons {
			if _, ok := validCVSS31MetricNames[k]; !ok {
				return nil, fmt.Errorf("metric_reasons 包含未知指标名 %q", k)
			}
		}
	}

	base := calcCVSS31BaseScore(metrics)
	if in.ClaimedBaseScore != nil && math.Abs(*in.ClaimedBaseScore-base) > 0.001 {
		return nil, fmt.Errorf("cvss_mismatch: 声明分数 %.1f 与向量 %s 计算结果 %.1f 不一致", *in.ClaimedBaseScore, vec, base)
	}
	temporal := calcCVSS31TemporalScore(base, metrics)
	env := calcCVSS31EnvironmentalScore(metrics)

	reasons := map[string]string{}
	for k, v := range in.MetricReasons {
		if t := strings.TrimSpace(v); t != "" {
			reasons[k] = t
		}
	}
	return &CVSSResult{
		CalculatorVersion:     "cvss-3.1-official-v1",
		Vector:                vec,
		BaseScore:             base,
		BaseSeverity:          CVSSRating(base),
		TemporalScore:         temporal,
		TemporalSeverity:      CVSSRating(temporal),
		EnvironmentalScore:    env,
		EnvironmentalSeverity: CVSSRating(env),
		MetricReasons:         reasons,
	}, nil
}

// EffectiveSeverityCap caps score according to verification status:
// confirmed/verified -> 10.0, pending/in_progress/likely -> 6.9 (medium),
// unverified/possible -> 3.9 (low).
func EffectiveSeverityCap(score float64, findingStatus string) EffectiveSeverityResult {
	var (
		capVal     float64
		confidence string
	)
	switch strings.ToLower(strings.TrimSpace(findingStatus)) {
	case "confirmed", "resolved", "fixed", "green":
		capVal = 10.0
		confidence = "confirmed"
	case "pending", "in_progress", "yellow", "likely":
		capVal = 6.9
		confidence = "likely"
	default:
		capVal = 3.9
		confidence = "possible"
	}
	eff := score
	capped := false
	if eff > capVal {
		eff = capVal
		capped = true
	}
	return EffectiveSeverityResult{
		AssessedScore:     score,
		AssessedSeverity:  CVSSRating(score),
		EffectiveScore:    eff,
		EffectiveSeverity: CVSSRating(eff),
		Confidence:        confidence,
		Capped:            capped,
	}
}

// CVSSRating maps a CVSS 3.1 numeric score to its lowercase severity band.
func CVSSRating(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0.0:
		return "low"
	default:
		return "none"
	}
}

var validCVSS31MetricNames = map[string]bool{
	"AV": true, "AC": true, "PR": true, "UI": true, "S": true, "C": true, "I": true, "A": true,
	"E": true, "RL": true, "RC": true,
	"CR": true, "IR": true, "AR": true,
	"MAV": true, "MAC": true, "MPR": true, "MUI": true, "MS": true, "MC": true, "MI": true, "MA": true,
}

func parseCVSS31Vector(vec string) (map[string]string, error) {
	body := strings.TrimPrefix(vec, "CVSS:3.1/")
	parts := strings.Split(body, "/")
	if len(parts) < 8 {
		return nil, errors.New("CVSS 3.1 向量缺少必填 8 项基础指标")
	}
	metrics := make(map[string]string, len(parts))
	for _, p := range parts {
		k, v, ok := strings.Cut(p, ":")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("无效 CVSS 指标段 %q", p)
		}
		if !validCVSS31MetricNames[k] {
			return nil, fmt.Errorf("未知 CVSS 3.1 指标 %q", k)
		}
		if _, dup := metrics[k]; dup {
			return nil, fmt.Errorf("重复 CVSS 3.1 指标 %q", k)
		}
		if !validCVSS31MetricValue(k, v) {
			return nil, fmt.Errorf("CVSS 指标 %s 的取值 %q 无效", k, v)
		}
		metrics[k] = v
	}
	for _, req := range cvssBaseMetricKeys {
		if _, ok := metrics[req]; !ok {
			return nil, fmt.Errorf("CVSS 3.1 向量缺少必填指标 %s", req)
		}
	}
	return metrics, nil
}

func validCVSS31MetricValue(k, v string) bool {
	switch k {
	case "AV":
		return v == "N" || v == "A" || v == "L" || v == "P"
	case "MAV":
		return v == "X" || v == "N" || v == "A" || v == "L" || v == "P"
	case "AC":
		return v == "L" || v == "H"
	case "MAC":
		return v == "X" || v == "L" || v == "H"
	case "PR":
		return v == "N" || v == "L" || v == "H"
	case "MPR":
		return v == "X" || v == "N" || v == "L" || v == "H"
	case "UI":
		return v == "N" || v == "R"
	case "MUI":
		return v == "X" || v == "N" || v == "R"
	case "S":
		return v == "U" || v == "C"
	case "MS":
		return v == "X" || v == "U" || v == "C"
	case "C", "I", "A":
		return v == "N" || v == "L" || v == "H"
	case "MC", "MI", "MA":
		return v == "X" || v == "N" || v == "L" || v == "H"
	case "E":
		return v == "X" || v == "U" || v == "P" || v == "F" || v == "H"
	case "RL":
		return v == "X" || v == "O" || v == "T" || v == "W" || v == "U"
	case "RC":
		return v == "X" || v == "U" || v == "R" || v == "C"
	case "CR", "IR", "AR":
		return v == "X" || v == "L" || v == "M" || v == "H"
	default:
		return false
	}
}

// cvssRoundup implements FIRST CVSS 3.1 Appendix A integer Roundup to avoid
// IEEE-754 floating-point boundary drift.
func cvssRoundup(input float64) float64 {
	intInput := int64(math.Round(input * 100000.0))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return float64((intInput/10000)+1) / 10.0
}

func avWeight(v string) float64 {
	switch v {
	case "N":
		return 0.85
	case "A":
		return 0.62
	case "L":
		return 0.55
	case "P":
		return 0.2
	default:
		return 0
	}
}

func acWeight(v string) float64 {
	if v == "L" {
		return 0.77
	}
	return 0.44
}

func prWeight(v string, scopeChanged bool) float64 {
	switch v {
	case "N":
		return 0.85
	case "L":
		if scopeChanged {
			return 0.68
		}
		return 0.62
	case "H":
		if scopeChanged {
			return 0.50
		}
		return 0.27
	default:
		return 0
	}
}

func uiWeight(v string) float64 {
	if v == "N" {
		return 0.85
	}
	return 0.62
}

func ciaWeight(v string) float64 {
	switch v {
	case "H":
		return 0.56
	case "L":
		return 0.22
	default:
		return 0.0
	}
}

func temporalFactor(m map[string]string) float64 {
	e := 1.0
	switch m["E"] {
	case "U":
		e = 0.91
	case "P":
		e = 0.94
	case "F":
		e = 0.97
	}
	rl := 1.0
	switch m["RL"] {
	case "O":
		rl = 0.95
	case "T":
		rl = 0.96
	case "W":
		rl = 0.97
	}
	rc := 1.0
	switch m["RC"] {
	case "U":
		rc = 0.92
	case "R":
		rc = 0.96
	}
	return e * rl * rc
}

func reqWeight(v string) float64 {
	switch v {
	case "L":
		return 0.5
	case "H":
		return 1.5
	default:
		return 1.0
	}
}

func calcCVSS31BaseScore(m map[string]string) float64 {
	scopeChanged := m["S"] == "C"
	isc := 1.0 - (1.0-ciaWeight(m["C"]))*(1.0-ciaWeight(m["I"]))*(1.0-ciaWeight(m["A"]))
	var impact float64
	if !scopeChanged {
		impact = 6.42 * isc
	} else {
		impact = 7.52*(isc-0.029) - 3.25*math.Pow(isc-0.02, 15)
	}
	if impact <= 0 {
		return 0.0
	}
	exploitability := 8.22 * avWeight(m["AV"]) * acWeight(m["AC"]) * prWeight(m["PR"], scopeChanged) * uiWeight(m["UI"])
	if !scopeChanged {
		return cvssRoundup(math.Min(impact+exploitability, 10.0))
	}
	return cvssRoundup(math.Min(1.08*(impact+exploitability), 10.0))
}

func calcCVSS31TemporalScore(base float64, m map[string]string) float64 {
	return cvssRoundup(base * temporalFactor(m))
}

func modifiedMetric(m map[string]string, modKey, baseKey string) string {
	if v, ok := m[modKey]; ok && v != "" && v != "X" {
		return v
	}
	return m[baseKey]
}

func calcCVSS31EnvironmentalScore(m map[string]string) float64 {
	ms := modifiedMetric(m, "MS", "S")
	scopeChanged := ms == "C"
	mc := ciaWeight(modifiedMetric(m, "MC", "C"))
	mi := ciaWeight(modifiedMetric(m, "MI", "I"))
	ma := ciaWeight(modifiedMetric(m, "MA", "A"))
	miss := math.Min(1.0-(1.0-mc*reqWeight(m["CR"]))*(1.0-mi*reqWeight(m["IR"]))*(1.0-ma*reqWeight(m["AR"])), 0.915)
	var impact float64
	if !scopeChanged {
		impact = 6.42 * miss
	} else {
		impact = 7.52*(miss-0.029) - 3.25*math.Pow(miss*0.9731-0.02, 13)
	}
	if impact <= 0 {
		return 0.0
	}
	exp := 8.22 *
		avWeight(modifiedMetric(m, "MAV", "AV")) *
		acWeight(modifiedMetric(m, "MAC", "AC")) *
		prWeight(modifiedMetric(m, "MPR", "PR"), scopeChanged) *
		uiWeight(modifiedMetric(m, "MUI", "UI"))
	var interim float64
	if !scopeChanged {
		interim = cvssRoundup(math.Min(impact+exp, 10.0))
	} else {
		interim = cvssRoundup(math.Min(1.08*(impact+exp), 10.0))
	}
	return cvssRoundup(interim * temporalFactor(m))
}
