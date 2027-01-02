package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const hookHTTPTimeout = 2 * time.Second

type lifecyclePayload struct {
	// Antigravity camelCase fields
	HookEventName         string       `json:"hookEventName"`
	ConversationID        string       `json:"conversationId"`
	WorkspacePaths        []string     `json:"workspacePaths"`
	ArtifactDirectoryPath string       `json:"artifactDirectoryPath"`
	LastUserInput         string       `json:"lastUserInput"`
	Cwd                   string       `json:"cwd"`
	InvocationNum         int          `json:"invocationNum"`
	ToolCall              *agyToolCall `json:"toolCall,omitempty"`

	// Claude Code snake_case fallback fields
	ClaudeEventName string         `json:"hook_event_name"`
	ClaudeToolName  string         `json:"tool_name"`
	ClaudeToolInput map[string]any `json:"tool_input,omitempty"`
}

type agyToolCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

type hookDebounceState struct {
	ConversationID string `json:"conversation_id"`
	LastHealth     string `json:"last_health"`
}

// EvaluateLifecycleHook processes Antigravity (hooks.json) and Claude Code lifecycle hook JSON
// from r and returns strict harness-compatible JSON bytes for stdout.
func EvaluateLifecycleHook(ctx context.Context, client *http.Client, r io.Reader, now time.Time) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxTelemetryBytes))
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return []byte("{}"), nil
	}
	var payload lifecyclePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return []byte("{}"), nil
	}

	isClaude := payload.HookEventName == "" && payload.ClaudeEventName != ""
	event := payload.HookEventName
	if isClaude {
		event = payload.ClaudeEventName
	}

	if client == nil {
		client = &http.Client{Timeout: hookHTTPTimeout}
	}
	workspaceDir := resolveHookWorkspace(payload)

	switch event {
	case "PreInvocation", "UserPromptSubmit":
		return handlePromptLifecycleHook(ctx, client, payload, workspaceDir, isClaude, now), nil
	case "PreToolUse":
		return handlePreToolLifecycleHook(ctx, client, payload, workspaceDir, isClaude, now), nil
	default:
		return []byte("{}"), nil
	}
}

func handlePromptLifecycleHook(ctx context.Context, client *http.Client, p lifecyclePayload, workspaceDir string, isClaude bool, now time.Time) []byte {
	// In Antigravity, PreInvocation fires before every model call in a turn; only run at turn start (invocationNum == 0).
	if !isClaude && p.InvocationNum > 0 {
		return []byte("{}")
	}
	if workspaceDir == "" {
		return []byte("{}")
	}
	sloPath := filepath.Join(workspaceDir, "slo.json")
	spec, err := LoadSLOFile(sloPath)
	if err != nil {
		return []byte("{}")
	}

	live := PollLiveStatus(ctx, client, spec, now)
	ledgerPath := filepath.Join(workspaceDir, "ledger.jsonl")
	prevHealth := readHookDebounceHealth(p.ArtifactDirectoryPath, p.ConversationID)

	if live.NeedsAgent {
		if prevHealth == live.Health && !promptAsksAboutOps(p.LastUserInput) {
			return []byte("{}")
		}
		writeHookDebounceHealth(p.ArtifactDirectoryPath, p.ConversationID, live.Health)
		if fileExists(ledgerPath) {
			_ = appendLiveEvidence(ledgerPath, live)
		}
		msg := fmt.Sprintf(
			"[sevstack live telemetry alert] service=%s health=%s budget_remaining=%.2f%% burn_1h=%.2fx burn_6h=%.2fx gate=%s recommended_skill=%s reason=%q. Treat this as a fresh primary Fact from slo.json (%s) and enforce read-only default + explicit human approval before any write.",
			live.Service,
			live.Health,
			live.SLO.ErrorBudgetRemainingPct,
			live.SLO.BurnRate1h,
			live.SLO.BurnRate6h,
			live.Autonomy.Level,
			live.RecommendedSkill,
			live.Reason,
			sloPath,
		)
		return formatInjectedSystemMessage(msg, isClaude)
	}

	// Healthy state: only notify on recovery transition from a previously unhealthy state.
	if live.Health == HealthHealthy && prevHealth != "" && prevHealth != HealthHealthy {
		writeHookDebounceHealth(p.ArtifactDirectoryPath, p.ConversationID, HealthHealthy)
		if fileExists(ledgerPath) {
			_ = appendLiveEvidence(ledgerPath, live)
		}
		msg := fmt.Sprintf(
			"[sevstack live telemetry recovered] service=%s health=healthy (was %s) budget_remaining=%.2f%% burn_1h=%.2fx burn_6h=%.2fx.",
			live.Service,
			prevHealth,
			live.SLO.ErrorBudgetRemainingPct,
			live.SLO.BurnRate1h,
			live.SLO.BurnRate6h,
		)
		return formatInjectedSystemMessage(msg, isClaude)
	}
	return []byte("{}")
}

func handlePreToolLifecycleHook(ctx context.Context, client *http.Client, p lifecyclePayload, workspaceDir string, isClaude bool, now time.Time) []byte {
	cmd := extractHookCommand(p)
	analysis := AnalyzeCommand(cmd)
	if !analysis.RequiresInfraGate() {
		return []byte("{}")
	}
	failClosed := isLifecycleFailClosed()
	if workspaceDir == "" {
		if failClosed {
			reason := formatFailClosedReason(cmd, analysis, "workspace directory could not be resolved and slo.json is unavailable")
			return formatPreToolAsk(reason, isClaude)
		}
		return []byte("{}")
	}
	sloPath := filepath.Join(workspaceDir, "slo.json")
	spec, err := LoadSLOFile(sloPath)
	if err != nil {
		if failClosed {
			reason := formatFailClosedReason(cmd, analysis, fmt.Sprintf("slo.json is missing or unreadable at %s", sloPath))
			return formatPreToolAsk(reason, isClaude)
		}
		return []byte("{}")
	}

	live := PollLiveStatus(ctx, client, spec, now)
	if analysis.Rollback && !analysis.InfraMutating && !analysis.Opaque {
		reason := fmt.Sprintf(
			"[sevstack-gate] Mitigation/rollback command detected (%s). Live state: health=%s burn_1h=%.2fx budget_remaining=%.2f%%. Error budget does NOT block incident mitigation, but confirm blast radius and rollback target.",
			strings.TrimSpace(cmd),
			live.Health,
			live.SLO.BurnRate1h,
			live.SLO.ErrorBudgetRemainingPct,
		)
		return formatPreToolAsk(reason, isClaude)
	}

	if live.Autonomy.RequiresHumanGate || live.Health == HealthBlind {
		detail := ""
		if len(analysis.Reasons) > 0 {
			detail = fmt.Sprintf(" [matched: %s]", strings.Join(analysis.Reasons, ", "))
		}
		reason := fmt.Sprintf(
			"[sevstack-gate] Live SLO gate (%s) requires explicit human approval before running %q%s: health=%s budget_remaining=%.2f%% burn_1h=%.2fx burn_6h=%.2fx (%s).",
			live.Autonomy.Level,
			strings.TrimSpace(cmd),
			detail,
			live.Health,
			live.SLO.ErrorBudgetRemainingPct,
			live.SLO.BurnRate1h,
			live.SLO.BurnRate6h,
			live.Reason,
		)
		return formatPreToolAsk(reason, isClaude)
	}

	if analysis.Rollback {
		reason := fmt.Sprintf(
			"[sevstack-gate] Mitigation/rollback command detected (%s). Live state: health=%s burn_1h=%.2fx budget_remaining=%.2f%%. Error budget does NOT block incident mitigation, but confirm blast radius and rollback target.",
			strings.TrimSpace(cmd),
			live.Health,
			live.SLO.BurnRate1h,
			live.SLO.ErrorBudgetRemainingPct,
		)
		return formatPreToolAsk(reason, isClaude)
	}

	return []byte("{}")
}

func formatFailClosedReason(cmd string, analysis CommandAnalysis, cause string) string {
	detail := ""
	if len(analysis.Reasons) > 0 {
		detail = fmt.Sprintf(" [matched: %s]", strings.Join(analysis.Reasons, ", "))
	}
	return fmt.Sprintf(
		"[sevstack-gate] SEVSTACK_FAIL_CLOSED is enabled and %s; explicit human confirmation is required before running %q%s.",
		cause,
		strings.TrimSpace(cmd),
		detail,
	)
}

func isLifecycleFailClosed() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("SEVSTACK_FAIL_CLOSED")))
	return v == "1" || v == "true"
}

func formatInjectedSystemMessage(msg string, isClaude bool) []byte {
	if isClaude {
		out := map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":     "UserPromptSubmit",
				"additionalContext": msg,
			},
		}
		b, _ := json.Marshal(out)
		return b
	}
	// Strict Antigravity PreInvocationHookResult protojson schema.
	out := map[string]any{
		"injectSteps": []map[string]any{
			{
				"systemMessage": map[string]any{
					"systemMessage": msg,
				},
			},
		},
	}
	b, _ := json.Marshal(out)
	return b
}

func formatPreToolAsk(reason string, isClaude bool) []byte {
	if isClaude {
		out := map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "ask",
				"permissionDecisionReason": reason,
			},
		}
		b, _ := json.Marshal(out)
		return b
	}
	// Strict Antigravity PreToolUse protojson schema.
	out := map[string]any{
		"decision": "force_ask",
		"reason":   reason,
	}
	b, _ := json.Marshal(out)
	return b
}

func resolveHookWorkspace(p lifecyclePayload) string {
	if strings.TrimSpace(p.Cwd) != "" {
		if fileExists(filepath.Join(p.Cwd, "slo.json")) {
			return p.Cwd
		}
	}
	for _, wp := range p.WorkspacePaths {
		if strings.TrimSpace(wp) != "" && fileExists(filepath.Join(wp, "slo.json")) {
			return wp
		}
	}
	if strings.TrimSpace(p.Cwd) != "" {
		return p.Cwd
	}
	if len(p.WorkspacePaths) > 0 {
		return p.WorkspacePaths[0]
	}
	return ""
}

func extractHookCommand(p lifecyclePayload) string {
	if p.ToolCall != nil && p.ToolCall.Args != nil {
		for _, k := range []string{"CommandLine", "command", "cmd"} {
			if v, ok := p.ToolCall.Args[k].(string); ok && strings.TrimSpace(v) != "" {
				return v
			}
		}
	}
	if p.ClaudeToolInput != nil {
		for _, k := range []string{"command", "CommandLine", "cmd"} {
			if v, ok := p.ClaudeToolInput[k].(string); ok && strings.TrimSpace(v) != "" {
				return v
			}
		}
	}
	return ""
}

func isInfraMutatingCommand(command string) bool {
	a := AnalyzeCommand(command)
	return a.InfraMutating || a.Opaque
}

func isRollbackCommand(command string) bool {
	return AnalyzeCommand(command).Rollback
}

func promptAsksAboutOps(input string) bool {
	lower := strings.ToLower(input)
	keywords := []string{
		"deploy", "release", "rollout", "rollback", "slo", "sli", "incident", "watch", "status",
		"デプロイ", "リリース", "ロールバック", "監視", "障害", "エラー", "状態",
	}
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func readHookDebounceHealth(artifactDir, convID string) string {
	path := hookStateFilePath(artifactDir)
	if path == "" {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var st hookDebounceState
	if err := json.Unmarshal(raw, &st); err != nil {
		return ""
	}
	if convID != "" && st.ConversationID != convID {
		return ""
	}
	return st.LastHealth
}

func writeHookDebounceHealth(artifactDir, convID, health string) {
	path := hookStateFilePath(artifactDir)
	if path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	b, err := json.Marshal(hookDebounceState{
		ConversationID: convID,
		LastHealth:     health,
	})
	if err != nil {
		return
	}
	_ = os.WriteFile(path, b, 0o600)
}

func hookStateFilePath(artifactDir string) string {
	trimmed := strings.TrimSpace(artifactDir)
	if trimmed == "" {
		return ""
	}
	return filepath.Join(trimmed, "scratch", ".sevstack_hook_state.json")
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
