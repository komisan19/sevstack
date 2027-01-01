package gate

import (
	"fmt"
	"strings"
	"time"
)

// VerifyClose deterministically validates all close invariants for a case.
func VerifyClose(state CaseState, now time.Time) CloseVerificationResult {
	var violations []string
	for _, claim := range state.Claims {
		violations = append(violations, verifyClaim(claim, state.Evidences, now)...)
	}
	violations = append(violations, verifyGates(state)...)

	return CloseVerificationResult{
		Passed:     len(violations) == 0,
		Violations: violations,
	}
}

func verifyClaim(claim Claim, evidences map[string]Evidence, now time.Time) []string {
	switch claim.Type {
	case ClaimTypeFact:
		return verifyFactClaim(claim, evidences)
	case ClaimTypeHypothesis:
		return verifyHypothesisClaim(claim)
	case ClaimTypeRecovery:
		return verifyRecoveryClaim(claim, evidences, now)
	default:
		return []string{fmt.Sprintf("claim %s has unknown type %q", claim.ID, claim.Type)}
	}
}

func verifyFactClaim(claim Claim, evidences map[string]Evidence) []string {
	if len(claim.EvidenceIDs) == 0 {
		return []string{fmt.Sprintf("fact claim %s lacks evidence_ids", claim.ID)}
	}
	var violations []string
	for _, evID := range claim.EvidenceIDs {
		if _, ok := evidences[evID]; !ok {
			violations = append(violations, fmt.Sprintf("fact claim %s references missing evidence %s", claim.ID, evID))
		}
	}
	return violations
}

func verifyHypothesisClaim(claim Claim) []string {
	if strings.TrimSpace(claim.FalsificationCondition) == "" {
		return []string{fmt.Sprintf("hypothesis claim %s lacks falsification_condition", claim.ID)}
	}
	return nil
}

func verifyRecoveryClaim(claim Claim, evidences map[string]Evidence, now time.Time) []string {
	if len(claim.EvidenceIDs) == 0 {
		return []string{fmt.Sprintf("recovery claim %s lacks fresh evidence", claim.ID)}
	}
	var violations []string
	for _, evID := range claim.EvidenceIDs {
		ev, ok := evidences[evID]
		if !ok {
			violations = append(violations, fmt.Sprintf("recovery claim %s references missing evidence %s", claim.ID, evID))
			continue
		}
		if !IsEvidenceFresh(ev, now) {
			violations = append(violations, fmt.Sprintf("recovery claim %s evidence %s is stale", claim.ID, evID))
		}
	}
	return violations
}

func verifyGates(state CaseState) []string {
	var violations []string
	latestByAction := make(map[string]GateDecision)
	hasApproved := false
	for _, decision := range state.Gates {
		latestByAction[decision.Action] = decision
		if decision.Status == GateStatusApproved {
			hasApproved = true
		}
	}
	for action, decision := range latestByAction {
		if decision.Status != GateStatusApproved {
			violations = append(violations, fmt.Sprintf("gate for action %q is %s (not approved)", action, decision.Status))
		}
	}
	if state.ContextPack != nil && state.ContextPack.Autonomy.RequiresHumanGate && !hasApproved {
		violations = append(violations, "human gate is required by autonomy policy but no approved gate exists")
	}
	return violations
}
