package gate

import "time"

const (
	ModeIncident   = "incident"
	ModeChangeRisk = "change-risk"

	ReversibilityReversible          = "reversible"
	ReversibilityPartiallyReversible = "partially-reversible"
	ReversibilityIrreversible        = "irreversible"

	BlastRadiusLow      = "low"
	BlastRadiusMedium   = "medium"
	BlastRadiusHigh     = "high"
	BlastRadiusCritical = "critical"

	AutonomyAuto       = "auto"
	AutonomySupervised = "supervised"
	AutonomyHumanGate  = "human-gate"
	AutonomyFreeze     = "freeze"

	ClaimTypeFact       = "fact"
	ClaimTypeHypothesis = "hypothesis"
	ClaimTypeRecovery   = "recovery"

	GateStatusApproved = "approved"
	GateStatusRejected = "rejected"
	GateStatusPending  = "pending"

	EntryTypeEvidence = "evidence"
	EntryTypeClaim    = "claim"
	EntryTypeGate     = "gate"

	HookAllow = "allow"
	HookDeny  = "deny"

	BurnRateCritical  = 14.4
	BurnRateHigh      = 6.0
	BurnRateElevated  = 2.0
	ErrorBudgetFreeze = 0.0
	ErrorBudgetLow    = 20.0
	DefaultTTLSeconds = 300
	MinRationaleLen   = 10
	RedactedValue     = "[REDACTED]"
)

// SLO represents service level objective telemetry for autonomy decisions.
type SLO struct {
	Service                 string  `json:"service"`
	Objective               float64 `json:"objective"`
	ErrorBudgetRemainingPct float64 `json:"error_budget_remaining_pct"`
	BurnRate1h              float64 `json:"burn_rate_1h"`
	BurnRate6h              float64 `json:"burn_rate_6h"`
}

// AutonomyPolicy defines the computed operational boundaries for a case.
type AutonomyPolicy struct {
	Mode              string   `json:"mode"`
	Level             string   `json:"level"`
	ReadOnlyEnforced  bool     `json:"read_only_enforced"`
	RequiresHumanGate bool     `json:"requires_human_gate"`
	RequiredAckItems  []string `json:"required_ack_items"`
	Reason            string   `json:"reason"`
}

// ContextPack is the sanitized, policy-annotated context snapshot for a case.
type ContextPack struct {
	CaseID        string         `json:"case_id"`
	Mode          string         `json:"mode"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Service       string         `json:"service"`
	Severity      string         `json:"severity"`
	Reversibility string         `json:"reversibility"`
	BlastRadius   string         `json:"blast_radius"`
	SLO           SLO            `json:"slo"`
	Autonomy      AutonomyPolicy `json:"autonomy"`
	Signals       map[string]any `json:"signals"`
	MissingFields []string       `json:"missing_fields"`
	RedactedKeys  []string       `json:"redacted_keys"`
}

// Evidence records an observable fact source with provenance and TTL.
type Evidence struct {
	ID          string    `json:"id"`
	Source      string    `json:"source"`
	CollectedAt time.Time `json:"collected_at"`
	Method      string    `json:"method"`
	TTLSeconds  int       `json:"ttl_seconds"`
	Summary     string    `json:"summary"`
	RawRef      string    `json:"raw_ref,omitempty"`
}

// Claim represents a fact, hypothesis, or recovery assertion.
type Claim struct {
	ID                     string    `json:"id"`
	Type                   string    `json:"type"`
	Statement              string    `json:"statement"`
	EvidenceIDs            []string  `json:"evidence_ids,omitempty"`
	FalsificationCondition string    `json:"falsification_condition,omitempty"`
	CreatedAt              time.Time `json:"created_at"`
}

// GateDecision records a human approval or rejection with explicit rationale.
type GateDecision struct {
	ID                      string    `json:"id"`
	Action                  string    `json:"action"`
	BlastRadius             string    `json:"blast_radius"`
	Reversibility           string    `json:"reversibility"`
	ErrorBudgetRemainingPct float64   `json:"error_budget_remaining_pct"`
	Status                  string    `json:"status"`
	AckItems                []string  `json:"ack_items"`
	Rationale               string    `json:"rationale"`
	Approver                string    `json:"approver"`
	DecidedAt               time.Time `json:"decided_at"`
}

// LedgerEntry is a single append-only record in ledger.jsonl.
type LedgerEntry struct {
	Seq       int           `json:"seq"`
	Type      string        `json:"type"`
	Timestamp time.Time     `json:"timestamp"`
	Evidence  *Evidence     `json:"evidence,omitempty"`
	Claim     *Claim        `json:"claim,omitempty"`
	Gate      *GateDecision `json:"gate,omitempty"`
}

// CaseState aggregates all ledger entries for deterministic verification.
type CaseState struct {
	CaseID      string
	ContextPack *ContextPack
	Evidences   map[string]Evidence
	Claims      []Claim
	Gates       []GateDecision
}

// CloseVerificationResult reports whether a case satisfies all close invariants.
type CloseVerificationResult struct {
	Passed     bool     `json:"passed"`
	Violations []string `json:"violations"`
}

// HookInput describes a tool or shell invocation checked by a pre-tool hook.
type HookInput struct {
	ToolName         string `json:"tool_name"`
	Command          string `json:"command"`
	Mode             string `json:"mode"`
	ReadOnlyEnforced bool   `json:"read_only_enforced"`
	ApprovedGateID   string `json:"approved_gate_id,omitempty"`
	LedgerPath       string `json:"ledger_path,omitempty"`
}

// HookResult is the allow/deny decision returned to the hook caller.
type HookResult struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}
