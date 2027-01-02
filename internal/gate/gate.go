package gate

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var trivialRationales = map[string]struct{}{
	"yes":      {},
	"y":        {},
	"ok":       {},
	"okay":     {},
	"lgtm":     {},
	"approve":  {},
	"approved": {},
	"yup":      {},
}

// RequiredAckItems returns the mandatory acknowledgement keys for a gate decision.
func RequiredAckItems(blastRadius, reversibility string, errorBudgetPct float64) []string {
	required := map[string]struct{}{}
	if reversibility == ReversibilityIrreversible || blastRadius == BlastRadiusCritical {
		required[ackBlastRadiusAssessed] = struct{}{}
		required[ackRollbackPlanVerified] = struct{}{}
		required[ackStakeholderNotified] = struct{}{}
	} else if reversibility == ReversibilityPartiallyReversible || blastRadius == BlastRadiusHigh {
		required[ackBlastRadiusAssessed] = struct{}{}
		required[ackRollbackPlanVerified] = struct{}{}
	}
	if errorBudgetPct <= ErrorBudgetFreeze {
		required[ackErrorBudgetExhausted] = struct{}{}
		required[ackEmergencyOverride] = struct{}{}
	} else if errorBudgetPct < ErrorBudgetLow {
		required[ackErrorBudgetImpactReview] = struct{}{}
	}

	items := make([]string, 0, len(required))
	for item := range required {
		items = append(items, item)
	}
	sort.Strings(items)
	return items
}

// ValidateGateDecision enforces human-only actor_kind, non-trivial rationale, and required ack_items.
func ValidateGateDecision(decision GateDecision) error {
	if strings.TrimSpace(decision.ID) == "" {
		return errors.New("gate id is required")
	}
	if strings.TrimSpace(decision.Action) == "" {
		return errors.New("gate action is required")
	}
	if strings.TrimSpace(decision.Approver) == "" {
		return errors.New("gate approver is required")
	}
	actor := strings.ToLower(strings.TrimSpace(decision.ActorKind))
	if actor != "" && actor != ActorKindHuman {
		return fmt.Errorf("gate actor_kind must be %q (got %q); agent self-approval is prohibited", ActorKindHuman, decision.ActorKind)
	}
	if strings.TrimSpace(decision.Signature) != "" && strings.TrimSpace(decision.ApproverKeyID) == "" {
		return errors.New("signed gate decision requires approver_key_id")
	}
	if decision.Status != GateStatusApproved && decision.Status != GateStatusRejected {
		return fmt.Errorf("gate status must be %q or %q", GateStatusApproved, GateStatusRejected)
	}
	if err := validateRationale(decision.Rationale); err != nil {
		return err
	}
	if decision.Status == GateStatusApproved {
		return validateAckItems(decision)
	}
	return nil
}

// RecordGateDecision validates and appends a human gate decision to the ledger.
func RecordGateDecision(ledgerPath string, decision GateDecision, now time.Time) error {
	if IsAgentProcess() {
		return fmt.Errorf("gate approval blocked: %s indicates an agent process; only humans may record gate decisions", EnvAgentGuard)
	}
	if decision.DecidedAt.IsZero() {
		decision.DecidedAt = now.UTC()
	} else {
		decision.DecidedAt = decision.DecidedAt.UTC()
	}
	if strings.TrimSpace(decision.ActorKind) == "" {
		decision.ActorKind = ActorKindHuman
	} else {
		decision.ActorKind = strings.ToLower(strings.TrimSpace(decision.ActorKind))
	}
	if err := ValidateGateDecision(decision); err != nil {
		return err
	}
	entry := LedgerEntry{
		Type:      EntryTypeGate,
		Timestamp: decision.DecidedAt,
		Gate:      &decision,
	}
	return AppendLedgerEntry(ledgerPath, entry)
}

// RecordSignedGateDecision binds the current ledger tip hash, signs the gate
// decision with the human approver's Ed25519 private key, and appends it to
// the hash-chained ledger.
func RecordSignedGateDecision(ledgerPath string, decision GateDecision, keyID string, priv ed25519.PrivateKey, now time.Time) (GateDecision, error) {
	if IsAgentProcess() {
		return GateDecision{}, fmt.Errorf("gate signing blocked: %s indicates an agent process; only humans may sign gate decisions", EnvAgentGuard)
	}
	if decision.DecidedAt.IsZero() {
		decision.DecidedAt = now.UTC()
	} else {
		decision.DecidedAt = decision.DecidedAt.UTC()
	}
	if strings.TrimSpace(decision.ActorKind) == "" {
		decision.ActorKind = ActorKindHuman
	}
	if strings.TrimSpace(decision.LedgerTipHash) == "" {
		tip, err := LedgerTipHash(ledgerPath)
		if err != nil {
			return GateDecision{}, err
		}
		decision.LedgerTipHash = tip
	}
	if err := SignGateDecision(&decision, keyID, priv); err != nil {
		return GateDecision{}, err
	}
	if err := RecordGateDecision(ledgerPath, decision, now); err != nil {
		return GateDecision{}, err
	}
	return decision, nil
}

// VerifyApprovedGate verifies ledger hash-chain integrity, locates gateID,
// ensures it is approved and not superseded by a subsequent rejection for the
// same action, enforces human-only actor_kind, and verifies Ed25519 signature
// whenever registry is non-nil or the gate carries signature metadata.
func VerifyApprovedGate(ledgerPath, gateID string, registry *ApproverRegistry) error {
	if strings.TrimSpace(ledgerPath) == "" {
		return errors.New("ledger_path is required to verify approved gate")
	}
	if strings.TrimSpace(gateID) == "" {
		return errors.New("gate_id is required")
	}

	state, err := LoadCaseState(ledgerPath)
	if err != nil {
		return err
	}
	if state.LegacyUnchained {
		return fmt.Errorf("%w: ledger is unchained (missing SHA-256 hashes)", ErrLedgerIntegrity)
	}

	foundIdx := -1
	for i, decision := range state.Gates {
		if decision.ID == gateID {
			foundIdx = i
		}
	}
	if foundIdx < 0 {
		return fmt.Errorf("approved gate %s not found in ledger", gateID)
	}

	decision := state.Gates[foundIdx]
	if decision.Status != GateStatusApproved {
		return fmt.Errorf("gate %s status is %s, not approved", gateID, decision.Status)
	}

	for _, later := range state.Gates[foundIdx+1:] {
		if later.Action == decision.Action && later.Status != GateStatusApproved {
			return fmt.Errorf("gate %s for action %q was superseded by subsequent %s gate %s",
				gateID, decision.Action, later.Status, later.ID)
		}
	}

	if strings.ToLower(strings.TrimSpace(decision.ActorKind)) != ActorKindHuman {
		return fmt.Errorf("gate %s actor_kind is %q; human-only approval (%q) is required",
			gateID, decision.ActorKind, ActorKindHuman)
	}

	if err := ValidateGateDecision(decision); err != nil {
		return fmt.Errorf("gate %s invalid: %w", gateID, err)
	}

	hasSigMeta := strings.TrimSpace(decision.Signature) != "" || strings.TrimSpace(decision.ApproverKeyID) != ""
	if registry != nil {
		if err := VerifyGateSignature(decision, registry); err != nil {
			return err
		}
	} else if hasSigMeta {
		return fmt.Errorf("gate %s carries cryptographic signature metadata but no approver registry was provided to verify it", gateID)
	}

	return nil
}

// VerifyApprovedGateStrict behaves like VerifyApprovedGate and additionally
// requires a non-nil ApproverRegistry when requireSigned is true.
func VerifyApprovedGateStrict(ledgerPath, gateID string, registry *ApproverRegistry, requireSigned bool) error {
	if requireSigned && registry == nil {
		return errors.New("signed human gate is required but no approver registry was provided")
	}
	return VerifyApprovedGate(ledgerPath, gateID, registry)
}

func validateRationale(rationale string) error {
	trimmed := strings.TrimSpace(rationale)
	if trimmed == "" {
		return errors.New("gate rationale is required")
	}
	if _, isTrivial := trivialRationales[strings.ToLower(trimmed)]; isTrivial {
		return errors.New("simple yes/ok approval is prohibited; provide substantive rationale")
	}
	if len([]rune(trimmed)) < MinRationaleLen {
		return fmt.Errorf("gate rationale must be at least %d characters", MinRationaleLen)
	}
	return nil
}

func validateAckItems(decision GateDecision) error {
	required := RequiredAckItems(decision.BlastRadius, decision.Reversibility, decision.ErrorBudgetRemainingPct)
	provided := make(map[string]struct{}, len(decision.AckItems))
	for _, item := range decision.AckItems {
		provided[strings.TrimSpace(item)] = struct{}{}
	}
	var missing []string
	for _, req := range required {
		if _, ok := provided[req]; !ok {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required ack_items: %s", strings.Join(missing, ", "))
	}
	return nil
}
