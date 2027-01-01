package gate

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	ackBlastRadiusAssessed     = "blast_radius_assessed"
	ackRollbackPlanVerified    = "rollback_plan_verified"
	ackStakeholderNotified     = "stakeholder_notified"
	ackErrorBudgetExhausted    = "error_budget_exhausted_ack"
	ackEmergencyOverride       = "emergency_override_approved"
	ackErrorBudgetImpactReview = "error_budget_impact_reviewed"
	ackCanaryPlanVerified      = "canary_plan_verified"
	ackBurnRateMonitored       = "burn_rate_monitored"
)

var sensitiveKeySubstrings = []string{
	"token", "secret", "password", "passwd", "api_key", "apikey",
	"authorization", "private_key", "credential", "cookie",
}

var sensitiveValuePrefixes = []string{
	"Bearer ", "sk-", "ghp_", "AKIA",
}

// PackInput is the raw JSON structure accepted by SynthesizeContextPack.
type PackInput struct {
	CaseID        string         `json:"case_id"`
	Mode          string         `json:"mode"`
	Service       string         `json:"service"`
	Severity      string         `json:"severity"`
	Reversibility string         `json:"reversibility"`
	BlastRadius   string         `json:"blast_radius"`
	SLO           SLO            `json:"slo"`
	Signals       map[string]any `json:"signals"`
}

// SynthesizeContextPack parses raw fixture JSON, masks secrets, records missing
// fields, and computes the autonomy policy.
func SynthesizeContextPack(raw []byte, now time.Time) (ContextPack, error) {
	var input PackInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return ContextPack{}, fmt.Errorf("parse pack input: %w", err)
	}
	if input.Mode != ModeIncident && input.Mode != ModeChangeRisk {
		return ContextPack{}, fmt.Errorf("unsupported mode %q", input.Mode)
	}

	missing := collectMissingFields(input)
	sanitized, redacted := sanitizeSignals(input.Signals)
	policy := ComputeAutonomyPolicy(input.Mode, input.Reversibility, input.BlastRadius, input.SLO)

	return ContextPack{
		CaseID:        input.CaseID,
		Mode:          input.Mode,
		GeneratedAt:   now.UTC(),
		Service:       input.Service,
		Severity:      input.Severity,
		Reversibility: input.Reversibility,
		BlastRadius:   input.BlastRadius,
		SLO:           input.SLO,
		Autonomy:      policy,
		Signals:       sanitized,
		MissingFields: missing,
		RedactedKeys:  redacted,
	}, nil
}

// ComputeAutonomyPolicy derives the autonomy level from mode-specific risk axes.
func ComputeAutonomyPolicy(mode, reversibility, blastRadius string, slo SLO) AutonomyPolicy {
	if mode == ModeChangeRisk {
		return computeChangeRiskPolicy(slo)
	}
	return computeIncidentPolicy(reversibility, blastRadius)
}

func computeIncidentPolicy(reversibility, blastRadius string) AutonomyPolicy {
	if reversibility == ReversibilityIrreversible || blastRadius == BlastRadiusCritical {
		return AutonomyPolicy{
			Mode:              ModeIncident,
			Level:             AutonomyHumanGate,
			ReadOnlyEnforced:  true,
			RequiresHumanGate: true,
			RequiredAckItems:  []string{ackBlastRadiusAssessed, ackRollbackPlanVerified, ackStakeholderNotified},
			Reason:            "irreversible action or critical blast radius requires human gate",
		}
	}
	if reversibility == ReversibilityPartiallyReversible || blastRadius == BlastRadiusHigh {
		return AutonomyPolicy{
			Mode:              ModeIncident,
			Level:             AutonomyHumanGate,
			ReadOnlyEnforced:  true,
			RequiresHumanGate: true,
			RequiredAckItems:  []string{ackBlastRadiusAssessed, ackRollbackPlanVerified},
			Reason:            "partially reversible action or high blast radius requires human gate",
		}
	}
	if blastRadius == BlastRadiusMedium {
		return AutonomyPolicy{
			Mode:              ModeIncident,
			Level:             AutonomySupervised,
			ReadOnlyEnforced:  false,
			RequiresHumanGate: false,
			RequiredAckItems:  []string{ackBlastRadiusAssessed},
			Reason:            "reversible medium blast radius allows supervised execution",
		}
	}
	return AutonomyPolicy{
		Mode:              ModeIncident,
		Level:             AutonomyAuto,
		ReadOnlyEnforced:  false,
		RequiresHumanGate: false,
		RequiredAckItems:  []string{},
		Reason:            "reversible low blast radius allows autonomous execution",
	}
}

func computeChangeRiskPolicy(slo SLO) AutonomyPolicy {
	if slo.ErrorBudgetRemainingPct <= ErrorBudgetFreeze || slo.BurnRate1h >= BurnRateCritical {
		return AutonomyPolicy{
			Mode:              ModeChangeRisk,
			Level:             AutonomyFreeze,
			ReadOnlyEnforced:  true,
			RequiresHumanGate: true,
			RequiredAckItems:  []string{ackErrorBudgetExhausted, ackEmergencyOverride, ackRollbackPlanVerified},
			Reason:            "error budget exhausted or critical burn rate enforces change freeze",
		}
	}
	if slo.ErrorBudgetRemainingPct < ErrorBudgetLow || slo.BurnRate1h >= BurnRateHigh || slo.BurnRate6h >= BurnRateHigh {
		return AutonomyPolicy{
			Mode:              ModeChangeRisk,
			Level:             AutonomyHumanGate,
			ReadOnlyEnforced:  true,
			RequiresHumanGate: true,
			RequiredAckItems:  []string{ackErrorBudgetImpactReview, ackCanaryPlanVerified},
			Reason:            "low error budget or high burn rate requires human gate",
		}
	}
	if slo.BurnRate1h >= BurnRateElevated || slo.BurnRate6h >= BurnRateElevated {
		return AutonomyPolicy{
			Mode:              ModeChangeRisk,
			Level:             AutonomySupervised,
			ReadOnlyEnforced:  false,
			RequiresHumanGate: false,
			RequiredAckItems:  []string{ackBurnRateMonitored},
			Reason:            "elevated burn rate requires supervised rollout",
		}
	}
	return AutonomyPolicy{
		Mode:              ModeChangeRisk,
		Level:             AutonomyAuto,
		ReadOnlyEnforced:  false,
		RequiresHumanGate: false,
		RequiredAckItems:  []string{},
		Reason:            "healthy error budget and burn rate allow autonomous rollout",
	}
}

func collectMissingFields(input PackInput) []string {
	var missing []string
	if strings.TrimSpace(input.CaseID) == "" {
		missing = append(missing, "case_id")
	}
	if strings.TrimSpace(input.Service) == "" {
		missing = append(missing, "service")
	}
	if strings.TrimSpace(input.SLO.Service) == "" {
		missing = append(missing, "slo.service")
	}
	if len(input.Signals) == 0 {
		missing = append(missing, "signals")
	}
	if input.Mode == ModeIncident {
		if strings.TrimSpace(input.Reversibility) == "" {
			missing = append(missing, "reversibility")
		}
		if strings.TrimSpace(input.BlastRadius) == "" {
			missing = append(missing, "blast_radius")
		}
	}
	if input.Mode == ModeChangeRisk && input.SLO.Objective <= 0 {
		missing = append(missing, "slo.objective")
	}
	return missing
}

func sanitizeSignals(signals map[string]any) (map[string]any, []string) {
	if signals == nil {
		return map[string]any{}, nil
	}
	var redacted []string
	clean := sanitizeMap(signals, "", &redacted)
	sort.Strings(redacted)
	return clean, redacted
}

func sanitizeMap(src map[string]any, prefix string, redacted *[]string) map[string]any {
	dst := make(map[string]any, len(src))
	for key, val := range src {
		fullPath := key
		if prefix != "" {
			fullPath = prefix + "." + key
		}
		if isSensitiveKey(key) {
			dst[key] = RedactedValue
			*redacted = append(*redacted, fullPath)
			continue
		}
		dst[key] = sanitizeValue(val, fullPath, redacted)
	}
	return dst
}

func sanitizeValue(val any, path string, redacted *[]string) any {
	switch typed := val.(type) {
	case map[string]any:
		return sanitizeMap(typed, path, redacted)
	case []any:
		out := make([]any, len(typed))
		for idx, item := range typed {
			out[idx] = sanitizeValue(item, fmt.Sprintf("%s[%d]", path, idx), redacted)
		}
		return out
	case string:
		if hasSensitiveValuePrefix(typed) {
			*redacted = append(*redacted, path)
			return RedactedValue
		}
		return typed
	default:
		return val
	}
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func hasSensitiveValuePrefix(val string) bool {
	trimmed := strings.TrimSpace(val)
	for _, prefix := range sensitiveValuePrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}
