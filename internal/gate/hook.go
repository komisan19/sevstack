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

// EvaluateHook checks read-only mode and blocks unapproved mutating or opaque operations.
func EvaluateHook(input HookInput) HookResult {
	isWrite := isWriteTool(input.ToolName)
	analysis := AnalyzeCommand(input.Command)
	if !isWrite && !analysis.IsMutating() {
		return HookResult{
			Decision: HookAllow,
			Reason:   "read-only operation allowed",
		}
	}
	if !input.ReadOnlyEnforced && strings.TrimSpace(input.ApprovedGateID) == "" && !input.RequireSignedGate {
		return HookResult{
			Decision: HookAllow,
			Reason:   "mutating operation allowed under autonomous policy",
		}
	}
	if strings.TrimSpace(input.ApprovedGateID) == "" {
		detail := ""
		if len(analysis.Reasons) > 0 {
			detail = fmt.Sprintf(" [matched: %s]", strings.Join(analysis.Reasons, ", "))
		}
		return HookResult{
			Decision: HookDeny,
			Reason:   fmt.Sprintf("mutating operation blocked: read-only mode requires an approved human gate%s", detail),
		}
	}
	if strings.TrimSpace(input.LedgerPath) == "" {
		return HookResult{
			Decision: HookDeny,
			Reason:   "mutating operation blocked: ledger_path is required to verify approved_gate_id",
		}
	}
	if err := verifyApprovedGateInLedger(input.LedgerPath, input.ApprovedGateID, input.ApproversPath, input.RequireSignedGate); err != nil {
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

func isWriteTool(toolName string) bool {
	_, isWrite := writeTools[strings.ToLower(strings.TrimSpace(toolName))]
	return isWrite
}

func isMutatingOperation(toolName, command string) bool {
	if isWriteTool(toolName) {
		return true
	}
	return AnalyzeCommand(command).IsMutating()
}

func verifyApprovedGateInLedger(ledgerPath, gateID, approversPath string, requireSigned bool) error {
	var registry *ApproverRegistry
	if strings.TrimSpace(approversPath) != "" {
		reg, err := LoadApproverRegistry(approversPath)
		if err != nil {
			return fmt.Errorf("load approver registry: %w", err)
		}
		registry = reg
	}
	return VerifyApprovedGateStrict(ledgerPath, gateID, registry, requireSigned)
}
