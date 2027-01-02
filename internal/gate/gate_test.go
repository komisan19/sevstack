package gate

import (
	"encoding/json"
	"errors"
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

func TestVerifyClose_RejectsVacuousZeroClaims(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	emptyState := CaseState{
		Evidences: map[string]Evidence{},
	}
	res := VerifyClose(emptyState, now)
	if res.Passed {
		t.Fatal("expected verify-close to fail when 0 claims exist")
	}
	found := false
	for _, v := range res.Violations {
		if strings.Contains(v, "at least one claim is required to close a case") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected vacuous close violation message, got %v", res.Violations)
	}
}

func TestLedger_RejectsDuplicateIDsOnAppendAndHandEditedLoad(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")

	ev1 := Evidence{
		ID:          "ev-dup",
		Source:      "prometheus",
		CollectedAt: now.Add(-60 * time.Second),
		Method:      "promql",
		TTLSeconds:  300,
		Summary:     "original summary",
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev1}); err != nil {
		t.Fatalf("append first evidence: %v", err)
	}

	// Duplicate Evidence ID rejected on append.
	ev1Overwrite := ev1
	ev1Overwrite.Summary = "forged overwrite summary"
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev1Overwrite}); !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("expected ErrDuplicateID for duplicate evidence id, got %v", err)
	}

	// Duplicate Claim ID rejected on append.
	claim1 := Claim{ID: "c-dup", Type: ClaimTypeFact, Statement: "first statement", EvidenceIDs: []string{"ev-dup"}}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: now, Claim: &claim1}); err != nil {
		t.Fatalf("append first claim: %v", err)
	}
	claimDup := Claim{ID: "c-dup", Type: ClaimTypeFact, Statement: "second statement", EvidenceIDs: []string{"ev-dup"}}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: now, Claim: &claimDup}); !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("expected ErrDuplicateID for duplicate claim id, got %v", err)
	}

	// Duplicate Gate ID rejected on append.
	g1 := makeValidHumanGate("g-dup", "kubectl rollout undo deploy/api", now)
	if err := RecordGateDecision(ledgerPath, g1, now); err != nil {
		t.Fatalf("append first gate: %v", err)
	}
	if err := RecordGateDecision(ledgerPath, g1, now); !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("expected ErrDuplicateID for duplicate gate id, got %v", err)
	}

	// Hand-edited JSONL with a duplicate Evidence ID AND validly recomputed hashes:
	// LoadCaseState must NOT silently overwrite ev-dup and MUST report ErrDuplicateID;
	// VerifyClose MUST fail.
	handEditedPath := filepath.Join(t.TempDir(), "hand-edited.jsonl")
	e1 := LedgerEntry{Seq: 1, PrevHash: "", Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev1}
	e1.Hash, _ = ComputeEntryHash(e1)
	e2 := LedgerEntry{Seq: 2, PrevHash: e1.Hash, Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev1Overwrite}
	e2.Hash, _ = ComputeEntryHash(e2)
	e3 := LedgerEntry{Seq: 3, PrevHash: e2.Hash, Type: EntryTypeClaim, Timestamp: now, Claim: &claim1}
	e3.Hash, _ = ComputeEntryHash(e3)

	b1, _ := json.Marshal(e1)
	b2, _ := json.Marshal(e2)
	b3, _ := json.Marshal(e3)
	writeRawLines(t, handEditedPath, []string{string(b1), string(b2), string(b3)})

	state, err := LoadCaseState(handEditedPath)
	if !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("expected ErrDuplicateID on hand-edited duplicate ledger, got %v", err)
	}
	if len(state.DuplicateIDs) == 0 {
		t.Fatal("expected state.DuplicateIDs to be populated")
	}
	if state.Evidences["ev-dup"].Summary != "original summary" {
		t.Fatalf("expected original evidence preserved without silent overwrite, got %q", state.Evidences["ev-dup"].Summary)
	}
	res := VerifyClose(state, now)
	if res.Passed {
		t.Fatal("expected VerifyClose to fail when duplicate evidence IDs exist")
	}
}

func TestVerifyCloseWithOptions_SignedAndAgentGates(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "ledger.jsonl")
	reg, kp, priv := makeValidRegistryAndKey(t, "sre-lead-key", "SRE Lead")

	ev := Evidence{ID: "ev-1", Source: "prom", CollectedAt: now.Add(-30 * time.Second), Method: "promql", TTLSeconds: 300, Summary: "5xx back to 0.01%"}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev}); err != nil {
		t.Fatal(err)
	}
	claim := Claim{ID: "c-1", Type: ClaimTypeRecovery, Statement: "Service recovered", EvidenceIDs: []string{"ev-1"}, CreatedAt: now}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: now, Claim: &claim}); err != nil {
		t.Fatal(err)
	}

	g := makeValidHumanGate("gate-close-1", "kubectl rollout undo deploy/api", now)
	if _, err := RecordSignedGateDecision(ledgerPath, g, kp.KeyID, priv, now); err != nil {
		t.Fatalf("RecordSignedGateDecision: %v", err)
	}

	state, err := LoadCaseState(ledgerPath)
	if err != nil {
		t.Fatalf("LoadCaseState: %v", err)
	}
	state.ContextPack = &ContextPack{Autonomy: AutonomyPolicy{RequiresHumanGate: true}}

	// Passes when ApproverRegistry is provided.
	resOK := VerifyCloseWithOptions(state, now, VerifyCloseOptions{
		Approvers:          reg,
		RequireSignedGates: true,
	})
	if !resOK.Passed {
		t.Fatalf("expected signed human gate to pass VerifyCloseWithOptions, violations=%v", resOK.Violations)
	}

	// Fails when gate has signature metadata but no registry is supplied.
	resNoReg := VerifyClose(state, now)
	if resNoReg.Passed {
		t.Fatal("expected VerifyClose without registry to reject unverified signed gate metadata")
	}

	// Fails when an in-memory agent gate is injected.
	agentState := state
	agentGate := makeValidHumanGate("gate-agent-close", "kubectl apply -f x.yaml", now)
	agentGate.ActorKind = ActorKindAgent
	agentState.Gates = []GateDecision{agentGate}
	resAgent := VerifyClose(agentState, now)
	if resAgent.Passed {
		t.Fatal("expected VerifyClose to reject actor_kind=agent gate")
	}
}
