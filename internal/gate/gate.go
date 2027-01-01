package gate

import (
	"errors"
	"fmt"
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
	return items
}

// ValidateGateDecision enforces non-trivial rationale and required ack_items.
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
	if decision.DecidedAt.IsZero() {
		decision.DecidedAt = now.UTC()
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
