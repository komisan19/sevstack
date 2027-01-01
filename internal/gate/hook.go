package gate

import (
	"fmt"
	"strings"
)

var writeTools = map[string]struct{}{
	"write":        {},
	"edit":         {},
	"multiedit":    {},
	"notebookedit": {},
}

var mutatingCommandPatterns = []string{
	"kubectl apply",
	"kubectl delete",
	"kubectl patch",
	"kubectl edit",
	"kubectl rollout",
	"kubectl scale",
	"terraform apply",
	"terraform destroy",
	"helm upgrade",
	"helm install",
	"helm uninstall",
	"git push",
	"git reset --hard",
	"rm ",
	"sed -i",
	"systemctl restart",
	"systemctl stop",
	"docker rm",
	"docker stop",
	"-x post",
	"-x put",
	"-x delete",
	"-x patch",
}

// EvaluateHook enforces read-only mode and blocks unapproved mutating operations.
func EvaluateHook(input HookInput) HookResult {
	if !isMutatingOperation(input.ToolName, input.Command) {
		return HookResult{
			Decision: HookAllow,
			Reason:   "read-only operation allowed",
		}
	}
	if !input.ReadOnlyEnforced && input.ApprovedGateID == "" {
		return HookResult{
			Decision: HookAllow,
			Reason:   "mutating operation allowed under autonomous policy",
		}
	}
	if strings.TrimSpace(input.ApprovedGateID) == "" {
		return HookResult{
			Decision: HookDeny,
			Reason:   "mutating operation blocked: read-only mode requires an approved human gate",
		}
	}
	if strings.TrimSpace(input.LedgerPath) == "" {
		return HookResult{
			Decision: HookDeny,
			Reason:   "mutating operation blocked: ledger_path is required to verify approved_gate_id",
		}
	}
	if err := verifyApprovedGateInLedger(input.LedgerPath, input.ApprovedGateID); err != nil {
		return HookResult{
			Decision: HookDeny,
			Reason:   fmt.Sprintf("mutating operation blocked: %v", err),
		}
	}
	return HookResult{
		Decision: HookAllow,
		Reason:   fmt.Sprintf("mutating operation allowed by approved gate %s", input.ApprovedGateID),
	}
}

func isMutatingOperation(toolName, command string) bool {
	if _, isWrite := writeTools[strings.ToLower(strings.TrimSpace(toolName))]; isWrite {
		return true
	}
	lowerCmd := strings.ToLower(strings.TrimSpace(command))
	if lowerCmd == "" {
		return false
	}
	for _, pattern := range mutatingCommandPatterns {
		if strings.Contains(lowerCmd, pattern) {
			return true
		}
	}
	return strings.Contains(lowerCmd, " > ") || strings.Contains(lowerCmd, " >> ")
}

func verifyApprovedGateInLedger(ledgerPath, gateID string) error {
	state, err := LoadCaseState(ledgerPath)
	if err != nil {
		return err
	}
	for _, decision := range state.Gates {
		if decision.ID == gateID {
			if decision.Status == GateStatusApproved {
				return nil
			}
			return fmt.Errorf("gate %s status is %s, not approved", gateID, decision.Status)
		}
	}
	return fmt.Errorf("approved gate %s not found in ledger", gateID)
}
