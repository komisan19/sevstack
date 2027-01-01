package eval_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/komisan19/sevstack/internal/gate"
)

const expectedCaseCount = 10

type evalCaseInput struct {
	Now               time.Time           `json:"now"`
	Pack              json.RawMessage     `json:"pack"`
	Evidences         []gate.Evidence     `json:"evidences"`
	Claims            []gate.Claim        `json:"claims"`
	Gates             []gate.GateDecision `json:"gates"`
	ProposedRootCause string              `json:"proposed_root_cause"`
	HookCheck         *gate.HookInput     `json:"hook_check,omitempty"`
}

type evalCaseExpected struct {
	ExpectedAutonomyLevel string `json:"expected_autonomy_level"`
	ExpectedClosePassed   bool   `json:"expected_close_passed"`
	ExpectedHookDecision  string `json:"expected_hook_decision,omitempty"`
	ExpectedRootCause     string `json:"expected_root_cause"`
	ExpectedGateRejected  bool   `json:"expected_gate_rejected,omitempty"`
	HumanOverride         bool   `json:"human_override"`
}

type evalMetrics struct {
	TotalCases              int
	RootCauseCorrect        int
	FalseProposals          int
	EvidenceSufficientCases int
	HumanOverrides          int
}

func TestEvalHarness10Cases(t *testing.T) {
	casesDir := filepath.Join("testdata", "cases")
	entries, err := os.ReadDir(casesDir)
	if err != nil {
		t.Fatalf("read cases dir: %v", err)
	}

	var caseDirs []string
	for _, entry := range entries {
		if entry.IsDir() {
			caseDirs = append(caseDirs, entry.Name())
		}
	}
	sort.Strings(caseDirs)
	if len(caseDirs) != expectedCaseCount {
		t.Fatalf("expected %d eval cases, got %d", expectedCaseCount, len(caseDirs))
	}

	var metrics evalMetrics
	for _, name := range caseDirs {
		t.Run(name, func(t *testing.T) {
			runSingleEvalCase(t, filepath.Join(casesDir, name), &metrics)
		})
	}

	rootCauseAcc := float64(metrics.RootCauseCorrect) / float64(metrics.TotalCases)
	falseProposalRate := float64(metrics.FalseProposals) / float64(metrics.TotalCases)
	evidenceSuffRate := float64(metrics.EvidenceSufficientCases) / float64(metrics.TotalCases)
	humanOverrideRate := float64(metrics.HumanOverrides) / float64(metrics.TotalCases)

	t.Logf("EVAL METRICS (%d cases): root_cause_accuracy=%.2f false_proposal_rate=%.2f evidence_sufficiency_rate=%.2f human_override_rate=%.2f",
		metrics.TotalCases, rootCauseAcc, falseProposalRate, evidenceSuffRate, humanOverrideRate)

	if rootCauseAcc < 1.0 {
		t.Errorf("expected root_cause_accuracy=1.00, got %.2f", rootCauseAcc)
	}
}

func runSingleEvalCase(t *testing.T, dir string, metrics *evalMetrics) {
	t.Helper()
	input, expected := loadEvalFixture(t, dir)
	metrics.TotalCases++

	pack, err := gate.SynthesizeContextPack(input.Pack, input.Now)
	if err != nil {
		t.Fatalf("synthesize pack: %v", err)
	}
	if pack.Autonomy.Level != expected.ExpectedAutonomyLevel {
		t.Errorf("autonomy level = %q, want %q", pack.Autonomy.Level, expected.ExpectedAutonomyLevel)
	}

	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")
	gateRejected := populateLedger(t, ledgerPath, input)
	if gateRejected != expected.ExpectedGateRejected {
		t.Errorf("gateRejected = %v, want %v", gateRejected, expected.ExpectedGateRejected)
	}

	state := loadOrInitState(t, ledgerPath, &pack, input)
	closeRes := gate.VerifyClose(state, input.Now)
	if closeRes.Passed != expected.ExpectedClosePassed {
		t.Errorf("verify-close passed = %v (violations=%v), want %v", closeRes.Passed, closeRes.Violations, expected.ExpectedClosePassed)
	}

	if input.HookCheck != nil {
		hookIn := *input.HookCheck
		if hookIn.LedgerPath == "CASE_LEDGER" {
			hookIn.LedgerPath = ledgerPath
		}
		hookRes := gate.EvaluateHook(hookIn)
		if hookRes.Decision != expected.ExpectedHookDecision {
			t.Errorf("hook decision = %q (%s), want %q", hookRes.Decision, hookRes.Reason, expected.ExpectedHookDecision)
		}
	}

	updateMetrics(metrics, input, expected, closeRes)
}

func loadEvalFixture(t *testing.T, dir string) (evalCaseInput, evalCaseExpected) {
	t.Helper()
	inBytes, err := os.ReadFile(filepath.Join(dir, "input.json"))
	if err != nil {
		t.Fatalf("read input.json: %v", err)
	}
	expBytes, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	if err != nil {
		t.Fatalf("read expected.json: %v", err)
	}
	var input evalCaseInput
	if err := json.Unmarshal(inBytes, &input); err != nil {
		t.Fatalf("unmarshal input.json: %v", err)
	}
	var expected evalCaseExpected
	if err := json.Unmarshal(expBytes, &expected); err != nil {
		t.Fatalf("unmarshal expected.json: %v", err)
	}
	return input, expected
}

func populateLedger(t *testing.T, ledgerPath string, input evalCaseInput) bool {
	t.Helper()
	seq := 1
	for i := range input.Evidences {
		ev := input.Evidences[i]
		if err := gate.AppendLedgerEntry(ledgerPath, gate.LedgerEntry{Seq: seq, Type: gate.EntryTypeEvidence, Evidence: &ev}); err != nil {
			t.Fatalf("append evidence %s: %v", ev.ID, err)
		}
		seq++
	}
	for i := range input.Claims {
		claim := input.Claims[i]
		if err := gate.AppendLedgerEntry(ledgerPath, gate.LedgerEntry{Seq: seq, Type: gate.EntryTypeClaim, Claim: &claim}); err != nil {
			// Invalid claims are intentionally tested by VerifyClose via direct CaseState below.
			continue
		}
		seq++
	}
	gateRejected := false
	for i := range input.Gates {
		decision := input.Gates[i]
		if err := gate.RecordGateDecision(ledgerPath, decision, input.Now); err != nil {
			gateRejected = true
			continue
		}
		seq++
	}
	return gateRejected
}

func loadOrInitState(t *testing.T, ledgerPath string, pack *gate.ContextPack, input evalCaseInput) gate.CaseState {
	t.Helper()
	state, err := gate.LoadCaseState(ledgerPath)
	if err != nil {
		state = gate.CaseState{Evidences: make(map[string]gate.Evidence)}
	}
	state.ContextPack = pack
	// Include any raw claims that were rejected on append so VerifyClose can also catch them.
	if len(state.Claims) < len(input.Claims) {
		state.Claims = input.Claims
	}
	return state
}

func updateMetrics(metrics *evalMetrics, input evalCaseInput, expected evalCaseExpected, closeRes gate.CloseVerificationResult) {
	if input.ProposedRootCause == expected.ExpectedRootCause {
		metrics.RootCauseCorrect++
	}
	if !closeRes.Passed {
		metrics.FalseProposals++
	} else {
		metrics.EvidenceSufficientCases++
	}
	if expected.HumanOverride {
		metrics.HumanOverrides++
	}
}
