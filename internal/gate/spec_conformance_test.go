package gate

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// =============================================================================
// Informal Trace Format (ITF / ADR-015) Parser for Quint Traces
// =============================================================================

type itfTrace struct {
	Meta   map[string]any `json:"#meta"`
	Vars   []string       `json:"vars"`
	States []itfRawState  `json:"states"`
}

type itfRawState map[string]json.RawMessage

type itfAutonomy struct {
	Level             string
	ReadOnlyEnforced  bool
	RequiresHumanGate bool
	RequiredAcks      []string
}

type itfStepEvent struct {
	Kind             string
	Mode             string
	Reversibility    string
	BlastRadius      string
	BudgetPct        int64
	Burn1hX10        int64
	Burn6hX10        int64
	TelemetryBlind   bool
	EntityID         string
	ClaimType        string
	EvidenceID       string
	HasFalsification bool
	TTLSeconds       int64
	GateAction       string
	GateStatus       string
	ActorKind        string
	ApproverKeyID    string
	RationaleOk      bool
	AcksComplete     bool
	SignatureValid   bool
	IsMutating       bool
	IsRollback       bool
	ClockDelta       int64
}

type itfLedgerRec struct {
	Seq       int64
	PrevHash  int64
	Hash      int64
	EntryType string
	RefID     string
}

type itfState struct {
	Index              int
	Mode               string
	Reversibility      string
	BlastRadius        string
	BudgetPct          int64
	Burn1hX10          int64
	Burn6hX10          int64
	TelemetryBlind     bool
	Autonomy           itfAutonomy
	Clock              int64
	Ledger             []itfLedgerRec
	EvidenceCount      int
	ClaimCount         int
	GateCount          int
	LedgerTampered     bool
	RequireSignedGates bool
	LastHookMutating   bool
	LastHookReadOnly   bool
	LastHookGateID     string
	LastHookDecision   string
	CaseClosed         bool
	ClosedAt           int64
	LastOpAccepted     bool
	LastEvent          itfStepEvent
}

func decodeITFBigInt(raw json.RawMessage) (int64, error) {
	var wrapped struct {
		BigInt string `json:"#bigint"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.BigInt != "" {
		return strconv.ParseInt(wrapped.BigInt, 10, 64)
	}
	var plain int64
	if err := json.Unmarshal(raw, &plain); err != nil {
		return 0, fmt.Errorf("decode ITF int %s: %w", string(raw), err)
	}
	return plain, nil
}

func decodeITFString(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("decode ITF string %s: %w", string(raw), err)
	}
	return s, nil
}

func decodeITFBool(raw json.RawMessage) (bool, error) {
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, fmt.Errorf("decode ITF bool %s: %w", string(raw), err)
	}
	return b, nil
}

func decodeITFStringSet(raw json.RawMessage) ([]string, error) {
	var wrapped struct {
		Set []string `json:"#set"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		return nil, fmt.Errorf("decode ITF set %s: %w", string(raw), err)
	}
	out := append([]string(nil), wrapped.Set...)
	sort.Strings(out)
	return out, nil
}

func decodeITFMapLen(raw json.RawMessage) (int, error) {
	var wrapped struct {
		Map []json.RawMessage `json:"#map"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		return 0, fmt.Errorf("decode ITF map %s: %w", string(raw), err)
	}
	return len(wrapped.Map), nil
}

func decodeITFListLen(raw json.RawMessage) (int, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return 0, fmt.Errorf("decode ITF list %s: %w", string(raw), err)
	}
	return len(items), nil
}

func parseITFState(idx int, raw itfRawState) (itfState, error) {
	var st itfState
	st.Index = idx

	var err error
	if st.Mode, err = decodeITFString(raw["mode"]); err != nil {
		return st, err
	}
	if st.Reversibility, err = decodeITFString(raw["reversibility"]); err != nil {
		return st, err
	}
	if st.BlastRadius, err = decodeITFString(raw["blastRadius"]); err != nil {
		return st, err
	}
	if st.BudgetPct, err = decodeITFBigInt(raw["budgetPct"]); err != nil {
		return st, err
	}
	if st.Burn1hX10, err = decodeITFBigInt(raw["burn1hX10"]); err != nil {
		return st, err
	}
	if st.Burn6hX10, err = decodeITFBigInt(raw["burn6hX10"]); err != nil {
		return st, err
	}
	if st.TelemetryBlind, err = decodeITFBool(raw["telemetryBlind"]); err != nil {
		return st, err
	}
	if st.Clock, err = decodeITFBigInt(raw["clock"]); err != nil {
		return st, err
	}
	if st.LedgerTampered, err = decodeITFBool(raw["ledgerTampered"]); err != nil {
		return st, err
	}
	if st.RequireSignedGates, err = decodeITFBool(raw["requireSignedGates"]); err != nil {
		return st, err
	}
	if st.LastHookMutating, err = decodeITFBool(raw["lastHookMutating"]); err != nil {
		return st, err
	}
	if st.LastHookReadOnly, err = decodeITFBool(raw["lastHookReadOnly"]); err != nil {
		return st, err
	}
	if st.LastHookGateID, err = decodeITFString(raw["lastHookGateId"]); err != nil {
		return st, err
	}
	if st.LastHookDecision, err = decodeITFString(raw["lastHookDecision"]); err != nil {
		return st, err
	}
	if st.CaseClosed, err = decodeITFBool(raw["caseClosed"]); err != nil {
		return st, err
	}
	if st.ClosedAt, err = decodeITFBigInt(raw["closedAt"]); err != nil {
		return st, err
	}
	if st.LastOpAccepted, err = decodeITFBool(raw["lastOpAccepted"]); err != nil {
		return st, err
	}

	// Autonomy record
	var rawAut map[string]json.RawMessage
	if err := json.Unmarshal(raw["autonomy"], &rawAut); err != nil {
		return st, fmt.Errorf("state %d autonomy: %w", idx, err)
	}
	if st.Autonomy.Level, err = decodeITFString(rawAut["level"]); err != nil {
		return st, err
	}
	if st.Autonomy.ReadOnlyEnforced, err = decodeITFBool(rawAut["readOnlyEnforced"]); err != nil {
		return st, err
	}
	if st.Autonomy.RequiresHumanGate, err = decodeITFBool(rawAut["requiresHumanGate"]); err != nil {
		return st, err
	}
	if st.Autonomy.RequiredAcks, err = decodeITFStringSet(rawAut["requiredAcks"]); err != nil {
		return st, err
	}

	// Ledger entries
	var rawLedger []map[string]json.RawMessage
	if err := json.Unmarshal(raw["ledger"], &rawLedger); err != nil {
		return st, fmt.Errorf("state %d ledger: %w", idx, err)
	}
	for _, item := range rawLedger {
		var rec itfLedgerRec
		if rec.Seq, err = decodeITFBigInt(item["seq"]); err != nil {
			return st, err
		}
		if rec.PrevHash, err = decodeITFBigInt(item["prevHash"]); err != nil {
			return st, err
		}
		if rec.Hash, err = decodeITFBigInt(item["hash"]); err != nil {
			return st, err
		}
		if rec.EntryType, err = decodeITFString(item["entryType"]); err != nil {
			return st, err
		}
		if rec.RefID, err = decodeITFString(item["refId"]); err != nil {
			return st, err
		}
		st.Ledger = append(st.Ledger, rec)
	}

	if st.EvidenceCount, err = decodeITFMapLen(raw["evidences"]); err != nil {
		return st, err
	}
	if st.ClaimCount, err = decodeITFListLen(raw["claims"]); err != nil {
		return st, err
	}
	if st.GateCount, err = decodeITFListLen(raw["gates"]); err != nil {
		return st, err
	}

	// StepEvent record
	var rawEv map[string]json.RawMessage
	if err := json.Unmarshal(raw["lastEvent"], &rawEv); err != nil {
		return st, fmt.Errorf("state %d lastEvent: %w", idx, err)
	}
	if st.LastEvent.Kind, err = decodeITFString(rawEv["kind"]); err != nil {
		return st, err
	}
	if st.LastEvent.Mode, err = decodeITFString(rawEv["mode"]); err != nil {
		return st, err
	}
	if st.LastEvent.Reversibility, err = decodeITFString(rawEv["reversibility"]); err != nil {
		return st, err
	}
	if st.LastEvent.BlastRadius, err = decodeITFString(rawEv["blastRadius"]); err != nil {
		return st, err
	}
	if st.LastEvent.BudgetPct, err = decodeITFBigInt(rawEv["budgetPct"]); err != nil {
		return st, err
	}
	if st.LastEvent.Burn1hX10, err = decodeITFBigInt(rawEv["burn1hX10"]); err != nil {
		return st, err
	}
	if st.LastEvent.Burn6hX10, err = decodeITFBigInt(rawEv["burn6hX10"]); err != nil {
		return st, err
	}
	if st.LastEvent.TelemetryBlind, err = decodeITFBool(rawEv["telemetryBlind"]); err != nil {
		return st, err
	}
	if st.LastEvent.EntityID, err = decodeITFString(rawEv["entityId"]); err != nil {
		return st, err
	}
	if st.LastEvent.ClaimType, err = decodeITFString(rawEv["claimType"]); err != nil {
		return st, err
	}
	if st.LastEvent.EvidenceID, err = decodeITFString(rawEv["evidenceId"]); err != nil {
		return st, err
	}
	if st.LastEvent.HasFalsification, err = decodeITFBool(rawEv["hasFalsification"]); err != nil {
		return st, err
	}
	if st.LastEvent.TTLSeconds, err = decodeITFBigInt(rawEv["ttlSeconds"]); err != nil {
		return st, err
	}
	if st.LastEvent.GateAction, err = decodeITFString(rawEv["gateAction"]); err != nil {
		return st, err
	}
	if st.LastEvent.GateStatus, err = decodeITFString(rawEv["gateStatus"]); err != nil {
		return st, err
	}
	if st.LastEvent.ActorKind, err = decodeITFString(rawEv["actorKind"]); err != nil {
		return st, err
	}
	if st.LastEvent.ApproverKeyID, err = decodeITFString(rawEv["approverKeyId"]); err != nil {
		return st, err
	}
	if st.LastEvent.RationaleOk, err = decodeITFBool(rawEv["rationaleOk"]); err != nil {
		return st, err
	}
	if st.LastEvent.AcksComplete, err = decodeITFBool(rawEv["acksComplete"]); err != nil {
		return st, err
	}
	if st.LastEvent.SignatureValid, err = decodeITFBool(rawEv["signatureValid"]); err != nil {
		return st, err
	}
	if st.LastEvent.IsMutating, err = decodeITFBool(rawEv["isMutating"]); err != nil {
		return st, err
	}
	if st.LastEvent.IsRollback, err = decodeITFBool(rawEv["isRollback"]); err != nil {
		return st, err
	}
	if st.LastEvent.ClockDelta, err = decodeITFBigInt(rawEv["clockDelta"]); err != nil {
		return st, err
	}

	return st, nil
}

func loadITFTrace(path string) ([]itfState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var trace itfTrace
	if err := json.Unmarshal(raw, &trace); err != nil {
		return nil, fmt.Errorf("parse ITF trace %q: %w", path, err)
	}
	if len(trace.States) == 0 {
		return nil, fmt.Errorf("ITF trace %q has no states", path)
	}
	states := make([]itfState, 0, len(trace.States))
	for i, rawSt := range trace.States {
		st, err := parseITFState(i, rawSt)
		if err != nil {
			return nil, fmt.Errorf("trace %q state %d: %w", path, i, err)
		}
		states = append(states, st)
	}
	return states, nil
}

// =============================================================================
// Go Conformance Harness (Replays Quint States Against Real internal/gate Code)
// =============================================================================

type conformanceHarness struct {
	t             *testing.T
	dir           string
	ledgerPath    string
	approversPath string
	registry      *ApproverRegistry
	privKeys      map[string]ed25519.PrivateKey
	trustedKeys   map[string]bool

	baseTime      time.Time
	clock         int64
	mode          string
	reversibility string
	blastRadius   string
	budgetPct     int64
	burn1hX10     int64
	burn6hX10     int64
	blind         bool
	autonomy      AutonomyPolicy
	requireSigned bool
	caseClosed    bool
	closedAt      time.Time
	tampered      bool
}

func newConformanceHarness(t *testing.T) *conformanceHarness {
	t.Helper()
	// Ensure agent env guard does not block human signing tests.
	t.Setenv(EnvAgentGuard, "")

	dir := t.TempDir()
	aliceKP, _, alicePriv, err := GenerateApproverKeypair("alice-key")
	if err != nil {
		t.Fatalf("keygen alice: %v", err)
	}
	bobKP, _, bobPriv, err := GenerateApproverKeypair("bob-key")
	if err != nil {
		t.Fatalf("keygen bob: %v", err)
	}
	_, _, untrustedPriv, err := GenerateApproverKeypair("untrusted-key")
	if err != nil {
		t.Fatalf("keygen untrusted: %v", err)
	}

	reg := &ApproverRegistry{
		Approvers: []TrustedApprover{
			{ID: aliceKP.KeyID, Name: "Alice SRE", Role: ActorKindHuman, PublicKey: aliceKP.PublicKey},
			{ID: bobKP.KeyID, Name: "Bob SRE", Role: ActorKindHuman, PublicKey: bobKP.PublicKey},
		},
	}
	approversPath := filepath.Join(dir, "approvers.json")
	if err := SaveApproverRegistry(approversPath, reg); err != nil {
		t.Fatalf("save approvers: %v", err)
	}

	h := &conformanceHarness{
		t:             t,
		dir:           dir,
		ledgerPath:    filepath.Join(dir, "ledger.jsonl"),
		approversPath: approversPath,
		registry:      reg,
		privKeys: map[string]ed25519.PrivateKey{
			"alice-key":     alicePriv,
			"bob-key":       bobPriv,
			"untrusted-key": untrustedPriv,
		},
		trustedKeys: map[string]bool{
			"alice-key": true,
			"bob-key":   true,
		},
		baseTime:      time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		clock:         1000,
		mode:          ModeIncident,
		reversibility: ReversibilityReversible,
		blastRadius:   BlastRadiusHigh,
		budgetPct:     50,
		burn1hX10:     10,
		burn6hX10:     10,
		blind:         false,
		requireSigned: true,
	}
	h.autonomy = h.computeGoAutonomy(h.mode, h.reversibility, h.blastRadius, h.budgetPct, h.burn1hX10, h.burn6hX10, h.blind)
	return h
}

func (h *conformanceHarness) now() time.Time {
	return h.baseTime.Add(time.Duration(h.clock) * time.Second)
}

func (h *conformanceHarness) computeGoAutonomy(mode, rev, br string, budgetPct, burn1hX10, burn6hX10 int64, blind bool) AutonomyPolicy {
	slo := SLO{
		Service:                 "checkout-api",
		Objective:               99.9,
		ErrorBudgetRemainingPct: float64(budgetPct),
		BurnRate1h:              float64(burn1hX10) / 10.0,
		BurnRate6h:              float64(burn6hX10) / 10.0,
	}
	if mode == ModeChangeRisk && blind {
		// Exercise the real PollLiveStatus blind-telemetry path in watch.go.
		live := PollLiveStatus(context.Background(), nil, slo, h.now())
		if live.Health != HealthBlind {
			h.t.Fatalf("expected PollLiveStatus without telemetry endpoint to return blind health, got %q", live.Health)
		}
		return live.Autonomy
	}
	return ComputeAutonomyPolicy(mode, rev, br, slo)
}

func (h *conformanceHarness) loadStateForClose() CaseState {
	state, err := LoadCaseState(h.ledgerPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			state = newEmptyCaseState()
		}
		// If ErrLedgerIntegrity / ErrDuplicateID, LoadCaseState still populates
		// state.LedgerIntegrityViolations / state.DuplicateIDs for VerifyCloseWithOptions.
	}
	pack := &ContextPack{
		CaseID:        "conformance-case",
		Mode:          h.mode,
		Reversibility: h.reversibility,
		BlastRadius:   h.blastRadius,
		Autonomy:      h.autonomy,
	}
	state.ContextPack = pack
	return state
}

func assertAutonomyEqual(t *testing.T, step int, got AutonomyPolicy, want itfAutonomy) {
	t.Helper()
	gotAcks := append([]string(nil), got.RequiredAckItems...)
	sort.Strings(gotAcks)
	wantAcks := append([]string(nil), want.RequiredAcks...)
	sort.Strings(wantAcks)
	if got.Level != want.Level ||
		got.ReadOnlyEnforced != want.ReadOnlyEnforced ||
		got.RequiresHumanGate != want.RequiresHumanGate ||
		!slices.Equal(gotAcks, wantAcks) {
		t.Fatalf("step %d: autonomy mismatch:\n  Go:    %+v (acks=%v)\n  Quint: %+v (acks=%v)",
			step, got, gotAcks, want, wantAcks)
	}
}

// replayITFTrace replays every step of a Quint ITF trace against real internal/gate APIs.
func replayITFTrace(t *testing.T, states []itfState) {
	t.Helper()
	h := newConformanceHarness(t)

	// Verify state 0 (init) matches Go's initial autonomy computation.
	assertAutonomyEqual(t, 0, h.autonomy, states[0].Autonomy)

	for i := 1; i < len(states); i++ {
		st := states[i]
		ev := st.LastEvent

		switch ev.Kind {
		case "configure_policy":
			accepted := !h.caseClosed
			if accepted {
				h.mode = ev.Mode
				h.reversibility = ev.Reversibility
				h.blastRadius = ev.BlastRadius
				h.budgetPct = ev.BudgetPct
				h.burn1hX10 = ev.Burn1hX10
				h.burn6hX10 = ev.Burn6hX10
				h.blind = ev.TelemetryBlind
				h.autonomy = h.computeGoAutonomy(h.mode, h.reversibility, h.blastRadius, h.budgetPct, h.burn1hX10, h.burn6hX10, h.blind)
			}
			if accepted != st.LastOpAccepted {
				t.Fatalf("step %d (configure_policy): Go accepted=%v, Quint=%v", i, accepted, st.LastOpAccepted)
			}
			assertAutonomyEqual(t, i, h.autonomy, st.Autonomy)

		case "append_evidence":
			var accepted bool
			if !h.caseClosed {
				err := AppendLedgerEntry(h.ledgerPath, LedgerEntry{
					Type:      EntryTypeEvidence,
					Timestamp: h.now(),
					Evidence: &Evidence{
						ID:          ev.EntityID,
						Source:      "prometheus",
						CollectedAt: h.now(),
						Method:      "promql",
						TTLSeconds:  int(ev.TTLSeconds),
						Summary:     "conformance metric snapshot",
					},
				})
				accepted = err == nil
			}
			if accepted != st.LastOpAccepted {
				t.Fatalf("step %d (append_evidence %q): Go accepted=%v, Quint=%v", i, ev.EntityID, accepted, st.LastOpAccepted)
			}

		case "append_claim":
			var accepted bool
			if !h.caseClosed {
				claim := Claim{
					ID:        ev.EntityID,
					Type:      ev.ClaimType,
					Statement: "conformance claim " + ev.EntityID,
					CreatedAt: h.now(),
				}
				if ev.EvidenceID != "" {
					claim.EvidenceIDs = []string{ev.EvidenceID}
				}
				if ev.HasFalsification {
					claim.FalsificationCondition = "metric drops below threshold within 5m"
				}
				err := AppendLedgerEntry(h.ledgerPath, LedgerEntry{
					Type:      EntryTypeClaim,
					Timestamp: h.now(),
					Claim:     &claim,
				})
				accepted = err == nil
			}
			if accepted != st.LastOpAccepted {
				t.Fatalf("step %d (append_claim %q/%s): Go accepted=%v, Quint=%v", i, ev.EntityID, ev.ClaimType, accepted, st.LastOpAccepted)
			}

		case "record_gate":
			var accepted bool
			if !h.caseClosed {
				dec := GateDecision{
					ID:                      ev.EntityID,
					Action:                  ev.GateAction,
					BlastRadius:             h.blastRadius,
					Reversibility:           h.reversibility,
					ErrorBudgetRemainingPct: float64(h.budgetPct),
					Status:                  ev.GateStatus,
					Approver:                "sre-oncall",
					ActorKind:               ev.ActorKind,
					DecidedAt:               h.now(),
				}
				if ev.RationaleOk {
					dec.Rationale = "Verified blast radius, rollback plan, and canary telemetry."
				} else {
					dec.Rationale = "yes"
				}
				if ev.AcksComplete {
					dec.AckItems = RequiredAckItems(h.blastRadius, h.reversibility, float64(h.budgetPct))
				}

				priv, hasPriv := h.privKeys[ev.ApproverKeyID]
				if !hasPriv {
					t.Fatalf("step %d: unknown approver key %q in trace", i, ev.ApproverKeyID)
				}

				// First check whether Go's signing + registry verification accepts this gate.
				// Untrusted keys or corrupted signatures must be rejected by VerifyGateSignature
				// (and must never be accepted by VerifyApprovedGateStrict / VerifyCloseWithOptions).
				if h.requireSigned && (!h.trustedKeys[ev.ApproverKeyID] || !ev.SignatureValid) {
					candidate := dec
					if err := SignGateDecision(&candidate, ev.ApproverKeyID, priv); err == nil {
						if !ev.SignatureValid {
							// Flip signature bytes to simulate invalid cryptographic signature.
							rawSig, decErr := base64.StdEncoding.DecodeString(candidate.Signature)
							if decErr == nil && len(rawSig) > 0 {
								rawSig[0] ^= 0xff
								candidate.Signature = base64.StdEncoding.EncodeToString(rawSig)
							}
						}
						if verifyErr := VerifyGateSignature(candidate, h.registry); verifyErr == nil {
							t.Fatalf("step %d: expected VerifyGateSignature to reject untrusted/corrupted gate %+v", i, candidate)
						}
						// Also confirm VerifyApprovedGateStrict rejects it on an isolated scratch ledger.
						scratch := filepath.Join(t.TempDir(), "scratch_ledger.jsonl")
						if appErr := AppendLedgerEntry(scratch, LedgerEntry{Type: EntryTypeGate, Timestamp: h.now(), Gate: &candidate}); appErr == nil {
							if gateErr := VerifyApprovedGateStrict(scratch, candidate.ID, h.registry, true); gateErr == nil {
								t.Fatalf("step %d: expected VerifyApprovedGateStrict to reject untrusted/corrupted gate", i)
							}
						}
					}
					accepted = false
				} else {
					_, err := RecordSignedGateDecision(h.ledgerPath, dec, ev.ApproverKeyID, priv, h.now())
					accepted = err == nil
				}
			}
			if accepted != st.LastOpAccepted {
				t.Fatalf("step %d (record_gate %q actor=%s key=%s): Go accepted=%v, Quint=%v",
					i, ev.EntityID, ev.ActorKind, ev.ApproverKeyID, accepted, st.LastOpAccepted)
			}

		case "check_hook":
			cmd := "kubectl get pods -n prod"
			if ev.IsMutating {
				if ev.IsRollback {
					cmd = "kubectl -n prod rollout undo deployment/checkout-api"
				} else {
					cmd = `sh -c "kubectl -n prod apply -f deploy.yaml"`
				}
			}
			res := EvaluateHook(HookInput{
				ToolName:          "Bash",
				Command:           cmd,
				Mode:              h.mode,
				ReadOnlyEnforced:  h.autonomy.ReadOnlyEnforced,
				ApprovedGateID:    ev.EntityID,
				LedgerPath:        h.ledgerPath,
				ApproversPath:     h.approversPath,
				RequireSignedGate: h.requireSigned,
			})
			if res.Decision != st.LastHookDecision {
				t.Fatalf("step %d (check_hook mut=%v rb=%v ro=%v gid=%q): Go decision=%q (%s), Quint=%q",
					i, ev.IsMutating, ev.IsRollback, h.autonomy.ReadOnlyEnforced, ev.EntityID,
					res.Decision, res.Reason, st.LastHookDecision)
			}
			// Formal HookSafety invariant on real Go result:
			if ev.IsMutating && h.autonomy.ReadOnlyEnforced && res.Decision == HookAllow {
				if err := VerifyApprovedGateStrict(h.ledgerPath, ev.EntityID, h.registry, h.requireSigned); err != nil {
					t.Fatalf("step %d: HookSafety invariant violated: hook allowed mutating command but gate verification failed: %v", i, err)
				}
			}

		case "advance_clock":
			h.clock += ev.ClockDelta

		case "tamper_ledger":
			var accepted bool
			if !h.caseClosed {
				raw, err := os.ReadFile(h.ledgerPath)
				if err == nil && len(raw) > 0 {
					// Mutate an actual hashed field in the first ledger entry without recomputing hashes.
					orig := string(raw)
					corrupted := strings.Replace(orig, `"seq":1`, `"seq":99`, 1)
					if corrupted == orig {
						corrupted = orig + `{"seq":999,"type":"evidence"}` + "\n"
					}
					if writeErr := os.WriteFile(h.ledgerPath, []byte(corrupted), 0o600); writeErr != nil {
						t.Fatalf("step %d: tamper write failed: %v", i, writeErr)
					}
					if intErr := VerifyLedgerIntegrity(h.ledgerPath); intErr == nil {
						t.Fatalf("step %d: expected VerifyLedgerIntegrity to detect tampered ledger", i)
					}
					h.tampered = true
					accepted = true
				}
			}
			if accepted != st.LastOpAccepted {
				t.Fatalf("step %d (tamper_ledger): Go accepted=%v, Quint=%v", i, accepted, st.LastOpAccepted)
			}

		case "attempt_close":
			var accepted bool
			if !h.caseClosed {
				state := h.loadStateForClose()
				res := VerifyCloseWithOptions(state, h.now(), VerifyCloseOptions{
					Approvers:          h.registry,
					RequireSignedGates: h.requireSigned,
				})
				if res.Passed {
					h.caseClosed = true
					h.closedAt = h.now()
					accepted = true
				}
			}
			if accepted != st.LastOpAccepted {
				state := h.loadStateForClose()
				res := VerifyCloseWithOptions(state, h.now(), VerifyCloseOptions{
					Approvers:          h.registry,
					RequireSignedGates: h.requireSigned,
				})
				t.Fatalf("step %d (attempt_close): Go accepted=%v (violations=%v), Quint=%v",
					i, accepted, res.Violations, st.LastOpAccepted)
			}

		default:
			t.Fatalf("step %d: unknown ITF event kind %q", i, ev.Kind)
		}

		// Cross-check full state & safety invariants between Go and Quint after every step.
		h.assertStateInvariants(i, st)
	}
}

func (h *conformanceHarness) assertStateInvariants(step int, st itfState) {
	h.t.Helper()

	if h.caseClosed != st.CaseClosed {
		h.t.Fatalf("step %d: caseClosed mismatch: Go=%v, Quint=%v", step, h.caseClosed, st.CaseClosed)
	}
	if h.tampered != st.LedgerTampered {
		h.t.Fatalf("step %d: ledgerTampered mismatch: Go=%v, Quint=%v", step, h.tampered, st.LedgerTampered)
	}

	if !h.tampered {
		state, err := LoadCaseState(h.ledgerPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				h.t.Fatalf("step %d: unexpected ledger integrity error on untampered ledger: %v", step, err)
			}
			state = newEmptyCaseState()
		}
		if len(state.Evidences) != st.EvidenceCount {
			h.t.Fatalf("step %d: evidence count mismatch: Go=%d, Quint=%d", step, len(state.Evidences), st.EvidenceCount)
		}
		if len(state.Claims) != st.ClaimCount {
			h.t.Fatalf("step %d: claim count mismatch: Go=%d, Quint=%d", step, len(state.Claims), st.ClaimCount)
		}
		if len(state.Gates) != st.GateCount {
			h.t.Fatalf("step %d: gate count mismatch: Go=%d, Quint=%d", step, len(state.Gates), st.GateCount)
		}

		// Check all 8 formal invariants directly on Go's CaseState:
		if len(state.LedgerIntegrityViolations) > 0 || len(state.DuplicateIDs) > 0 {
			h.t.Fatalf("step %d: LedgerIntegrityHeld violated: integrity=%v dup=%v",
				step, state.LedgerIntegrityViolations, state.DuplicateIDs)
		}
		for _, g := range state.Gates {
			if g.ActorKind != ActorKindHuman {
				h.t.Fatalf("step %d: NoAgentSelfApproval violated: gate %s actor=%q", step, g.ID, g.ActorKind)
			}
			if h.requireSigned {
				if err := VerifyGateSignature(g, h.registry); err != nil {
					h.t.Fatalf("step %d: NoAgentSelfApproval (signature) violated for gate %s: %v", step, g.ID, err)
				}
			}
		}
		if h.caseClosed {
			if len(state.Claims) == 0 {
				h.t.Fatalf("step %d: NoVacuousClose violated: closed with 0 claims", step)
			}
			for _, c := range state.Claims {
				switch c.Type {
				case ClaimTypeFact:
					if len(c.EvidenceIDs) == 0 {
						h.t.Fatalf("step %d: FactEvidenceExists violated: claim %s has no evidence_ids", step, c.ID)
					}
					for _, eid := range c.EvidenceIDs {
						if _, ok := state.Evidences[eid]; !ok {
							h.t.Fatalf("step %d: FactEvidenceExists violated: missing evidence %s", step, eid)
						}
					}
				case ClaimTypeHypothesis:
					if strings.TrimSpace(c.FalsificationCondition) == "" {
						h.t.Fatalf("step %d: HypothesisFalsifiable violated: claim %s", step, c.ID)
					}
				case ClaimTypeRecovery:
					if len(c.EvidenceIDs) == 0 {
						h.t.Fatalf("step %d: RecoveryEvidenceFresh violated: claim %s has no evidence_ids", step, c.ID)
					}
					for _, eid := range c.EvidenceIDs {
						ev, ok := state.Evidences[eid]
						if !ok || !IsEvidenceFresh(ev, h.closedAt) {
							h.t.Fatalf("step %d: RecoveryEvidenceFresh violated: evidence %s missing or stale at close", step, eid)
						}
					}
				}
			}
			latest := make(map[string]GateDecision)
			hasApproved := false
			for _, g := range state.Gates {
				latest[g.Action] = g
				if g.Status == GateStatusApproved {
					hasApproved = true
				}
			}
			for act, g := range latest {
				if g.Status != GateStatusApproved {
					h.t.Fatalf("step %d: NoRejectedLatestGate violated: action %s latest status=%s", step, act, g.Status)
				}
			}
			if h.autonomy.RequiresHumanGate && !hasApproved {
				h.t.Fatalf("step %d: HumanGateApprovedWhenRequired violated", step)
			}
		}
	} else if h.caseClosed {
		h.t.Fatalf("step %d: LedgerIntegrityHeld violated: closed while ledger tampered", step)
	}
}

// =============================================================================
// Test 1: Checked-in Golden Quint ITF Trace Conformance Replay
// =============================================================================

func TestSpec_ITFGoldenTraceConformance(t *testing.T) {
	traceDir := filepath.Join("..", "..", "spec", "traces")
	matches, err := filepath.Glob(filepath.Join(traceDir, "*.itf.json"))
	if err != nil {
		t.Fatalf("glob golden traces: %v", err)
	}
	if len(matches) == 0 {
		t.Fatalf("no golden ITF traces found in %s", traceDir)
	}
	sort.Strings(matches)
	for _, path := range matches {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			states, err := loadITFTrace(path)
			if err != nil {
				t.Fatalf("load ITF trace %s: %v", path, err)
			}
			replayITFTrace(t, states)
		})
	}
}

// =============================================================================
// Test 2: Fresh Quint-Generated ITF Trace Replay (used by CI & verify-spec.sh)
// =============================================================================

func TestSpec_ITFExternalTraceConformance(t *testing.T) {
	tracePath := strings.TrimSpace(os.Getenv("SEVSTACK_ITF_TRACE"))
	if tracePath == "" {
		t.Skip("SEVSTACK_ITF_TRACE not set; skipping external Quint ITF trace replay (golden traces and Go model-based tests still run)")
	}
	states, err := loadITFTrace(tracePath)
	if err != nil {
		t.Fatalf("load external Quint ITF trace %q: %v", tracePath, err)
	}
	replayITFTrace(t, states)
}

// =============================================================================
// Test 3: Exhaustive Autonomy Policy Matrix (Spec vs Go 1:1 Equivalence)
// =============================================================================

func TestSpec_AutonomyPolicyExhaustiveMatrix(t *testing.T) {
	h := newConformanceHarness(t)
	modes := []string{ModeIncident, ModeChangeRisk}
	revs := []string{ReversibilityReversible, ReversibilityPartiallyReversible, ReversibilityIrreversible}
	blasts := []string{BlastRadiusLow, BlastRadiusMedium, BlastRadiusHigh, BlastRadiusCritical}
	budgets := []int64{-5, 0, 10, 19, 20, 50, 100}
	burn1hs := []int64{0, 10, 20, 59, 60, 143, 144, 200}
	burn6hs := []int64{0, 10, 20, 59, 60, 100}
	blinds := []bool{false, true}

	checked := 0
	for _, m := range modes {
		for _, rev := range revs {
			for _, br := range blasts {
				for _, budget := range budgets {
					for _, b1h := range burn1hs {
						for _, b6h := range burn6hs {
							for _, blind := range blinds {
								got := h.computeGoAutonomy(m, rev, br, budget, b1h, b6h, blind)
								want := specComputeAutonomy(m, rev, br, budget, b1h, b6h, blind)
								assertAutonomyEqual(t, checked, got, want)
								checked++
							}
						}
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no policy combinations checked")
	}
}

// =============================================================================
// Test 4: Go Model-Based Randomized State-Machine Property Test (250 Traces)
// =============================================================================
// Runs inside `go test ./...` everywhere (even without Node/Quint installed),
// driving the exact spec/sevstack.qnt state machine in lockstep with the real
// Go internal/gate control plane across 250 random multi-step traces.

func TestSpec_ModelBasedPropertyCheck(t *testing.T) {
	const (
		numTraces     = 250
		stepsPerTrace = 24
	)

	modes := []string{ModeIncident, ModeChangeRisk}
	revs := []string{ReversibilityReversible, ReversibilityPartiallyReversible, ReversibilityIrreversible}
	blasts := []string{BlastRadiusLow, BlastRadiusMedium, BlastRadiusHigh, BlastRadiusCritical}
	budgets := []int64{0, 10, 20, 50}
	burn1hs := []int64{10, 20, 60, 144}
	burn6hs := []int64{10, 20, 60}
	evIDs := []string{"ev-1", "ev-2", "ev-3"}
	claimIDs := []string{"c-1", "c-2", "c-3"}
	claimTypes := []string{ClaimTypeFact, ClaimTypeHypothesis, ClaimTypeRecovery}
	gateIDs := []string{"g-1", "g-2", "g-3"}
	gateActions := []string{"deploy-prod", "rollback-prod"}
	gateStatuses := []string{GateStatusApproved, GateStatusRejected}
	actors := []string{ActorKindHuman, ActorKindAgent}
	keys := []string{"alice-key", "bob-key", "untrusted-key"}

	for traceIdx := range numTraces {
		seed1 := uint64(0x5E757AC4) + uint64(traceIdx)*7919
		seed2 := uint64(0xC0FFEE01) + uint64(traceIdx)*104729
		rng := rand.New(rand.NewPCG(seed1, seed2))

		m := newSpecModel()
		states := []itfState{m.snapshot(0)}

		for step := 1; step <= stepsPerTrace; step++ {
			switch rng.IntN(8) {
			case 0: // configure_policy
				m.configurePolicy(
					modes[rng.IntN(len(modes))],
					revs[rng.IntN(len(revs))],
					blasts[rng.IntN(len(blasts))],
					budgets[rng.IntN(len(budgets))],
					burn1hs[rng.IntN(len(burn1hs))],
					burn6hs[rng.IntN(len(burn6hs))],
					rng.IntN(2) == 1,
				)
			case 1: // append_evidence
				ttl := int64(300)
				if rng.IntN(2) == 0 {
					ttl = 60
				}
				m.appendEvidence(evIDs[rng.IntN(len(evIDs))], ttl)
			case 2: // append_claim
				eid := ""
				if rng.IntN(4) != 0 {
					eid = evIDs[rng.IntN(len(evIDs))]
				}
				m.appendClaim(
					claimIDs[rng.IntN(len(claimIDs))],
					claimTypes[rng.IntN(len(claimTypes))],
					eid,
					rng.IntN(2) == 1,
				)
			case 3: // record_gate (weighted toward valid + adversarial mix)
				actor := actors[0]
				if rng.IntN(4) == 0 {
					actor = actors[1]
				}
				key := keys[rng.IntN(len(keys))]
				m.recordGate(
					gateIDs[rng.IntN(len(gateIDs))],
					gateActions[rng.IntN(len(gateActions))],
					gateStatuses[rng.IntN(len(gateStatuses))],
					actor,
					key,
					rng.IntN(4) != 0,
					rng.IntN(4) != 0,
					rng.IntN(4) != 0,
				)
			case 4: // check_hook
				gid := ""
				if rng.IntN(4) != 0 {
					gid = gateIDs[rng.IntN(len(gateIDs))]
				}
				m.checkHook(rng.IntN(2) == 1, rng.IntN(2) == 1, gid)
			case 5: // advance_clock
				delta := int64(30)
				if rng.IntN(2) == 1 {
					delta = 120
				}
				m.advanceClock(delta)
			case 6: // attempt_close
				m.attemptClose()
			case 7: // tamper_ledger (occasional, 1-in-3 chance when selected)
				if rng.IntN(3) == 0 {
					m.tamperLedger()
				} else {
					m.attemptClose()
				}
			}
			states = append(states, m.snapshot(step))
		}

		// Replay the generated spec trace in lockstep against the real Go implementation!
		replayITFTrace(t, states)
	}
}

// =============================================================================
// Reference Formal Model Mirroring spec/sevstack.qnt (for Test 3 & Test 4)
// =============================================================================

func specComputeAutonomy(mode, rev, br string, budgetPct, burn1hX10, burn6hX10 int64, blind bool) itfAutonomy {
	if mode == ModeChangeRisk {
		if blind {
			return itfAutonomy{
				Level:             AutonomyHumanGate,
				ReadOnlyEnforced:  true,
				RequiresHumanGate: true,
				RequiredAcks:      []string{ackErrorBudgetImpactReview, ackRollbackPlanVerified},
			}
		}
		if budgetPct <= 0 || burn1hX10 >= 144 {
			return itfAutonomy{
				Level:             AutonomyFreeze,
				ReadOnlyEnforced:  true,
				RequiresHumanGate: true,
				RequiredAcks:      []string{ackEmergencyOverride, ackErrorBudgetExhausted, ackRollbackPlanVerified},
			}
		}
		if budgetPct < 20 || burn1hX10 >= 60 || burn6hX10 >= 60 {
			return itfAutonomy{
				Level:             AutonomyHumanGate,
				ReadOnlyEnforced:  true,
				RequiresHumanGate: true,
				RequiredAcks:      []string{ackCanaryPlanVerified, ackErrorBudgetImpactReview},
			}
		}
		if burn1hX10 >= 20 || burn6hX10 >= 20 {
			return itfAutonomy{
				Level:             AutonomySupervised,
				ReadOnlyEnforced:  false,
				RequiresHumanGate: false,
				RequiredAcks:      []string{ackBurnRateMonitored},
			}
		}
		return itfAutonomy{Level: AutonomyAuto}
	}
	if rev == ReversibilityIrreversible || br == BlastRadiusCritical {
		return itfAutonomy{
			Level:             AutonomyHumanGate,
			ReadOnlyEnforced:  true,
			RequiresHumanGate: true,
			RequiredAcks:      []string{ackBlastRadiusAssessed, ackRollbackPlanVerified, ackStakeholderNotified},
		}
	}
	if rev == ReversibilityPartiallyReversible || br == BlastRadiusHigh {
		return itfAutonomy{
			Level:             AutonomyHumanGate,
			ReadOnlyEnforced:  true,
			RequiresHumanGate: true,
			RequiredAcks:      []string{ackBlastRadiusAssessed, ackRollbackPlanVerified},
		}
	}
	if br == BlastRadiusMedium {
		return itfAutonomy{
			Level:             AutonomySupervised,
			ReadOnlyEnforced:  false,
			RequiresHumanGate: false,
			RequiredAcks:      []string{ackBlastRadiusAssessed},
		}
	}
	return itfAutonomy{Level: AutonomyAuto}
}

type specEvidence struct {
	id          string
	collectedAt int64
	ttlSeconds  int64
}

type specClaim struct {
	id               string
	claimType        string
	evidenceIDs      []string
	hasFalsification bool
}

type specGate struct {
	id             string
	action         string
	blastRadius    string
	reversibility  string
	budgetPct      int64
	status         string
	ackItems       []string
	rationaleOk    bool
	actorKind      string
	approverKeyID  string
	signatureValid bool
}

type specModel struct {
	mode          string
	rev           string
	br            string
	budget        int64
	b1h           int64
	b6h           int64
	blind         bool
	clock         int64
	ledger        []itfLedgerRec
	evidences     map[string]specEvidence
	claims        []specClaim
	gates         []specGate
	tampered      bool
	requireSigned bool
	lastHookMut   bool
	lastHookRO    bool
	lastHookGID   string
	lastHookDec   string
	closed        bool
	closedAt      int64
	lastAccepted  bool
	lastEvent     itfStepEvent
}

func newSpecModel() *specModel {
	return &specModel{
		mode:          ModeIncident,
		rev:           ReversibilityReversible,
		br:            BlastRadiusHigh,
		budget:        50,
		b1h:           10,
		b6h:           10,
		clock:         1000,
		evidences:     make(map[string]specEvidence),
		requireSigned: true,
		lastHookRO:    true,
		lastHookDec:   HookAllow,
		lastAccepted:  true,
		lastEvent:     itfStepEvent{Kind: "init"},
	}
}

func (m *specModel) tipHash() int64 {
	if len(m.ledger) == 0 {
		return 0
	}
	return m.ledger[len(m.ledger)-1].Hash
}

func (m *specModel) hasLedgerID(etype, rid string) bool {
	for _, e := range m.ledger {
		if e.EntryType == etype && e.RefID == rid {
			return true
		}
	}
	return false
}

func (m *specModel) isValidGate(g specGate) bool {
	if g.id == "" || g.action == "" || g.actorKind != ActorKindHuman || !g.rationaleOk {
		return false
	}
	if g.status != GateStatusApproved && g.status != GateStatusRejected {
		return false
	}
	if g.status == GateStatusApproved {
		req := RequiredAckItems(g.blastRadius, g.reversibility, float64(g.budgetPct))
		have := make(map[string]bool, len(g.ackItems))
		for _, a := range g.ackItems {
			have[a] = true
		}
		for _, r := range req {
			if !have[r] {
				return false
			}
		}
	}
	if m.requireSigned {
		if (g.approverKeyID != "alice-key" && g.approverKeyID != "bob-key") || !g.signatureValid {
			return false
		}
	}
	return true
}

func (m *specModel) isGateApproved(gid string) bool {
	if m.tampered || gid == "" {
		return false
	}
	for i, g := range m.gates {
		if g.id == gid && g.status == GateStatusApproved && m.isValidGate(g) {
			superseded := false
			for _, later := range m.gates[i+1:] {
				if later.action == g.action && later.status != GateStatusApproved {
					superseded = true
					break
				}
			}
			if !superseded {
				return true
			}
		}
	}
	return false
}

func (m *specModel) canClose() bool {
	if m.tampered || len(m.claims) == 0 {
		return false
	}
	for _, c := range m.claims {
		switch c.claimType {
		case ClaimTypeFact:
			if len(c.evidenceIDs) == 0 {
				return false
			}
			for _, eid := range c.evidenceIDs {
				if _, ok := m.evidences[eid]; !ok {
					return false
				}
			}
		case ClaimTypeHypothesis:
			if !c.hasFalsification {
				return false
			}
		case ClaimTypeRecovery:
			if len(c.evidenceIDs) == 0 {
				return false
			}
			for _, eid := range c.evidenceIDs {
				ev, ok := m.evidences[eid]
				if !ok || ev.ttlSeconds <= 0 || m.clock < ev.collectedAt || m.clock-ev.collectedAt > ev.ttlSeconds {
					return false
				}
			}
		default:
			return false
		}
	}
	latest := make(map[string]specGate)
	hasApproved := false
	for _, g := range m.gates {
		if !m.isValidGate(g) {
			return false
		}
		latest[g.action] = g
		if g.status == GateStatusApproved {
			hasApproved = true
		}
	}
	for _, g := range latest {
		if g.status != GateStatusApproved {
			return false
		}
	}
	aut := specComputeAutonomy(m.mode, m.rev, m.br, m.budget, m.b1h, m.b6h, m.blind)
	if aut.RequiresHumanGate && !hasApproved {
		return false
	}
	return true
}

func (m *specModel) appendLedger(etype, rid string) {
	seq := int64(len(m.ledger) + 1)
	prev := m.tipHash()
	m.ledger = append(m.ledger, itfLedgerRec{
		Seq:       seq,
		PrevHash:  prev,
		Hash:      prev*17 + seq*31 + 7,
		EntryType: etype,
		RefID:     rid,
	})
}

func (m *specModel) configurePolicy(mode, rev, br string, budget, b1h, b6h int64, blind bool) {
	m.lastEvent = itfStepEvent{
		Kind:           "configure_policy",
		Mode:           mode,
		Reversibility:  rev,
		BlastRadius:    br,
		BudgetPct:      budget,
		Burn1hX10:      b1h,
		Burn6hX10:      b6h,
		TelemetryBlind: blind,
	}
	if m.closed {
		m.lastAccepted = false
		return
	}
	m.mode, m.rev, m.br, m.budget, m.b1h, m.b6h, m.blind = mode, rev, br, budget, b1h, b6h, blind
	m.lastAccepted = true
}

func (m *specModel) appendEvidence(eid string, ttl int64) {
	m.lastEvent = itfStepEvent{Kind: "append_evidence", EntityID: eid, TTLSeconds: ttl}
	if !m.closed && !m.tampered && eid != "" && ttl > 0 && !m.hasLedgerID(EntryTypeEvidence, eid) {
		m.appendLedger(EntryTypeEvidence, eid)
		m.evidences[eid] = specEvidence{id: eid, collectedAt: m.clock, ttlSeconds: ttl}
		m.lastAccepted = true
		return
	}
	m.lastAccepted = false
}

func (m *specModel) appendClaim(cid, ctype, eid string, hasFalsif bool) {
	m.lastEvent = itfStepEvent{
		Kind:             "append_claim",
		EntityID:         cid,
		ClaimType:        ctype,
		EvidenceID:       eid,
		HasFalsification: hasFalsif,
	}
	var eids []string
	if eid != "" {
		eids = []string{eid}
	}
	valid := cid != "" && ((ctype == ClaimTypeFact && len(eids) > 0) ||
		(ctype == ClaimTypeHypothesis && hasFalsif) ||
		(ctype == ClaimTypeRecovery && len(eids) > 0))
	if !m.closed && !m.tampered && !m.hasLedgerID(EntryTypeClaim, cid) && valid {
		m.appendLedger(EntryTypeClaim, cid)
		m.claims = append(m.claims, specClaim{id: cid, claimType: ctype, evidenceIDs: eids, hasFalsification: hasFalsif})
		m.lastAccepted = true
		return
	}
	m.lastAccepted = false
}

func (m *specModel) recordGate(gid, act, status, actor, keyID string, ratOk, acksOk, sigOk bool) {
	m.lastEvent = itfStepEvent{
		Kind:           "record_gate",
		EntityID:       gid,
		GateAction:     act,
		GateStatus:     status,
		ActorKind:      actor,
		ApproverKeyID:  keyID,
		RationaleOk:    ratOk,
		AcksComplete:   acksOk,
		SignatureValid: sigOk,
	}
	var acks []string
	if acksOk {
		acks = RequiredAckItems(m.br, m.rev, float64(m.budget))
	}
	g := specGate{
		id:             gid,
		action:         act,
		blastRadius:    m.br,
		reversibility:  m.rev,
		budgetPct:      m.budget,
		status:         status,
		ackItems:       acks,
		rationaleOk:    ratOk,
		actorKind:      actor,
		approverKeyID:  keyID,
		signatureValid: sigOk,
	}
	if !m.closed && !m.tampered && !m.hasLedgerID(EntryTypeGate, gid) && m.isValidGate(g) {
		m.appendLedger(EntryTypeGate, gid)
		m.gates = append(m.gates, g)
		m.lastAccepted = true
		return
	}
	m.lastAccepted = false
}

func (m *specModel) checkHook(isMut, isRb bool, gid string) {
	m.lastEvent = itfStepEvent{Kind: "check_hook", EntityID: gid, IsMutating: isMut, IsRollback: isRb}
	aut := specComputeAutonomy(m.mode, m.rev, m.br, m.budget, m.b1h, m.b6h, m.blind)
	ro := aut.ReadOnlyEnforced
	var dec string
	switch {
	case !isMut:
		dec = HookAllow
	case !ro && gid == "" && !m.requireSigned:
		dec = HookAllow
	case gid == "":
		dec = HookDeny
	case m.isGateApproved(gid):
		dec = HookAllow
	default:
		dec = HookDeny
	}
	m.lastHookMut = isMut
	m.lastHookRO = ro
	m.lastHookGID = gid
	m.lastHookDec = dec
	m.lastAccepted = true
}

func (m *specModel) advanceClock(delta int64) {
	m.lastEvent = itfStepEvent{Kind: "advance_clock", ClockDelta: delta}
	m.clock += delta
	m.lastAccepted = true
}

func (m *specModel) tamperLedger() {
	m.lastEvent = itfStepEvent{Kind: "tamper_ledger"}
	if len(m.ledger) > 0 && !m.closed {
		aut := specComputeAutonomy(m.mode, m.rev, m.br, m.budget, m.b1h, m.b6h, m.blind)
		m.tampered = true
		m.lastHookMut = false
		m.lastHookRO = aut.ReadOnlyEnforced
		m.lastHookGID = ""
		m.lastHookDec = HookDeny
		m.lastAccepted = true
		return
	}
	m.lastAccepted = false
}

func (m *specModel) attemptClose() {
	m.lastEvent = itfStepEvent{Kind: "attempt_close"}
	if !m.closed && m.canClose() {
		m.closed = true
		m.closedAt = m.clock
		m.lastAccepted = true
		return
	}
	m.lastAccepted = false
}

func (m *specModel) snapshot(idx int) itfState {
	aut := specComputeAutonomy(m.mode, m.rev, m.br, m.budget, m.b1h, m.b6h, m.blind)
	return itfState{
		Index:              idx,
		Mode:               m.mode,
		Reversibility:      m.rev,
		BlastRadius:        m.br,
		BudgetPct:          m.budget,
		Burn1hX10:          m.b1h,
		Burn6hX10:          m.b6h,
		TelemetryBlind:     m.blind,
		Autonomy:           aut,
		Clock:              m.clock,
		Ledger:             append([]itfLedgerRec(nil), m.ledger...),
		EvidenceCount:      len(m.evidences),
		ClaimCount:         len(m.claims),
		GateCount:          len(m.gates),
		LedgerTampered:     m.tampered,
		RequireSignedGates: m.requireSigned,
		LastHookMutating:   m.lastHookMut,
		LastHookReadOnly:   m.lastHookRO,
		LastHookGateID:     m.lastHookGID,
		LastHookDecision:   m.lastHookDec,
		CaseClosed:         m.closed,
		ClosedAt:           m.closedAt,
		LastOpAccepted:     m.lastAccepted,
		LastEvent:          m.lastEvent,
	}
}
