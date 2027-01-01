package gate

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSynthesizeContextPack_IncidentAndMasking(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{
		"case_id": "inc-001",
		"mode": "incident",
		"service": "checkout-api",
		"severity": "sev1",
		"reversibility": "irreversible",
		"blast_radius": "critical",
		"slo": {"service": "checkout-api", "objective": 99.9, "error_budget_remaining_pct": 40, "burn_rate_1h": 3.0},
		"signals": {
			"api_key": "super-secret-value",
			"nested": {"auth_header": "Bearer abc123", "status": 500}
		}
	}`)

	pack, err := SynthesizeContextPack(raw, now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pack.Autonomy.Level != AutonomyHumanGate || !pack.Autonomy.ReadOnlyEnforced || !pack.Autonomy.RequiresHumanGate {
		t.Fatalf("expected human-gate with read-only, got %+v", pack.Autonomy)
	}
	if pack.Signals["api_key"] != RedactedValue {
		t.Fatalf("expected api_key to be redacted, got %v", pack.Signals["api_key"])
	}
	nested := pack.Signals["nested"].(map[string]any)
	if nested["auth_header"] != RedactedValue {
		t.Fatalf("expected bearer token to be redacted, got %v", nested["auth_header"])
	}
	if len(pack.RedactedKeys) != 2 {
		t.Fatalf("expected 2 redacted keys, got %v", pack.RedactedKeys)
	}
	if len(pack.MissingFields) != 0 {
		t.Fatalf("expected no missing fields, got %v", pack.MissingFields)
	}
}

func TestSynthesizeContextPack_ChangeRiskBoundariesAndMissing(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{
		"case_id": "",
		"mode": "change-risk",
		"service": "billing",
		"slo": {"service": "billing", "objective": 0, "error_budget_remaining_pct": 0, "burn_rate_1h": 14.4}
	}`)

	pack, err := SynthesizeContextPack(raw, now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pack.Autonomy.Level != AutonomyFreeze || !pack.Autonomy.ReadOnlyEnforced {
		t.Fatalf("expected freeze autonomy, got %+v", pack.Autonomy)
	}
	if len(pack.MissingFields) < 3 {
		t.Fatalf("expected missing fields to include case_id, signals, slo.objective; got %v", pack.MissingFields)
	}

	if _, err := SynthesizeContextPack([]byte(`{"mode":"invalid"}`), now); err == nil {
		t.Fatal("expected error for unsupported mode")
	}
}

func TestLedgerAndFreshness(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")

	ev := Evidence{
		ID:          "ev-1",
		Source:      "prometheus",
		CollectedAt: now.Add(-120 * time.Second),
		Method:      "promql",
		TTLSeconds:  300,
		Summary:     "db_pool_used=100%",
	}
	if !IsEvidenceFresh(ev, now) {
		t.Fatal("expected evidence to be fresh")
	}
	if IsEvidenceFresh(ev, now.Add(5*time.Minute)) {
		t.Fatal("expected evidence to be stale after TTL")
	}

	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Seq: 1, Type: EntryTypeEvidence, Evidence: &ev}); err != nil {
		t.Fatalf("append evidence: %v", err)
	}

	invalidClaim := Claim{ID: "c-bad", Type: ClaimTypeHypothesis, Statement: "maybe dns"}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Seq: 2, Type: EntryTypeClaim, Claim: &invalidClaim}); err == nil {
		t.Fatal("expected error for hypothesis without falsification_condition")
	}

	validClaim := Claim{ID: "c-1", Type: ClaimTypeFact, Statement: "pool exhausted", EvidenceIDs: []string{"ev-1"}}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Seq: 2, Type: EntryTypeClaim, Claim: &validClaim}); err != nil {
		t.Fatalf("append claim: %v", err)
	}

	state, err := LoadCaseState(ledgerPath)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if len(state.Evidences) != 1 || len(state.Claims) != 1 {
		t.Fatalf("unexpected state counts: %+v", state)
	}
}

func TestValidateGateDecision_ProhibitsSimpleYesAndEnforcesAcks(t *testing.T) {
	simpleYes := GateDecision{
		ID:                      "g-1",
		Action:                  "rollback-db",
		BlastRadius:             BlastRadiusHigh,
		Reversibility:           ReversibilityPartiallyReversible,
		ErrorBudgetRemainingPct: 50,
		Status:                  GateStatusApproved,
		AckItems:                []string{"blast_radius_assessed", "rollback_plan_verified"},
		Rationale:               "yes",
		Approver:                "sre-lead",
	}
	if err := ValidateGateDecision(simpleYes); err == nil {
		t.Fatal("expected simple yes rationale to be rejected")
	}

	missingAck := simpleYes
	missingAck.Rationale = "Verified replica lag is zero and rollback script tested in staging."
	missingAck.AckItems = []string{"blast_radius_assessed"}
	if err := ValidateGateDecision(missingAck); err == nil || !strings.Contains(err.Error(), "rollback_plan_verified") {
		t.Fatalf("expected missing ack error, got %v", err)
	}

	valid := missingAck
	valid.AckItems = []string{"blast_radius_assessed", "rollback_plan_verified"}
	if err := ValidateGateDecision(valid); err != nil {
		t.Fatalf("expected valid gate decision, got %v", err)
	}
}

func TestVerifyClose_AllInvariants(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	state := CaseState{
		ContextPack: &ContextPack{
			Autonomy: AutonomyPolicy{RequiresHumanGate: true},
		},
		Evidences: map[string]Evidence{
			"ev-stale": {
				ID:          "ev-stale",
				Source:      "datadog",
				CollectedAt: now.Add(-10 * time.Minute),
				Method:      "query",
				TTLSeconds:  60,
				Summary:     "error rate 0%",
			},
		},
		Claims: []Claim{
			{ID: "c-fact", Type: ClaimTypeFact, Statement: "no evidence"},
			{ID: "c-hyp", Type: ClaimTypeHypothesis, Statement: "no falsification"},
			{ID: "c-rec", Type: ClaimTypeRecovery, Statement: "recovered", EvidenceIDs: []string{"ev-stale"}},
		},
	}

	res := VerifyClose(state, now)
	if res.Passed {
		t.Fatal("expected verify-close to fail")
	}
	if len(res.Violations) != 4 {
		t.Fatalf("expected 4 violations (fact, hyp, stale recovery, missing gate), got %d: %v", len(res.Violations), res.Violations)
	}
}

func TestEvaluateHook_ReadOnlyAndApprovedGate(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")

	readRes := EvaluateHook(HookInput{
		ToolName:         "Bash",
		Command:          "kubectl get pods -n prod",
		ReadOnlyEnforced: true,
	})
	if readRes.Decision != HookAllow {
		t.Fatalf("expected read-only command allowed, got %+v", readRes)
	}

	denyRes := EvaluateHook(HookInput{
		ToolName:         "Bash",
		Command:          "kubectl rollout undo deployment/api",
		ReadOnlyEnforced: true,
	})
	if denyRes.Decision != HookDeny {
		t.Fatalf("expected unapproved write command denied, got %+v", denyRes)
	}

	decision := GateDecision{
		ID:                      "gate-42",
		Action:                  "rollout-undo",
		BlastRadius:             BlastRadiusMedium,
		Reversibility:           ReversibilityReversible,
		ErrorBudgetRemainingPct: 80,
		Status:                  GateStatusApproved,
		Rationale:               "Canary error rate spiked to 8%, rolling back to v1.4.2.",
		Approver:                "oncall-sre",
	}
	if err := RecordGateDecision(ledgerPath, decision, now); err != nil {
		t.Fatalf("record gate: %v", err)
	}

	allowRes := EvaluateHook(HookInput{
		ToolName:         "Bash",
		Command:          "kubectl rollout undo deployment/api",
		ReadOnlyEnforced: true,
		ApprovedGateID:   "gate-42",
		LedgerPath:       ledgerPath,
	})
	if allowRes.Decision != HookAllow {
		t.Fatalf("expected approved write command allowed, got %+v", allowRes)
	}
}
