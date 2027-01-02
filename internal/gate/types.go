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
	DefaultPollSec    = 15
	MinRationaleLen   = 10
	RedactedValue     = "[REDACTED]"

	HealthHealthy  = "healthy"
	HealthDegraded = "degraded"
	HealthCritical = "critical"
	HealthBlind    = "blind"

	ProviderPrometheus = "prometheus"
	ProviderHTTPJSON   = "http-json"

	ActorKindHuman   = "human"
	ActorKindAgent   = "agent"
	ActorKindSystem  = "system"
	ActorKindUnknown = "unknown"

	EnvAgentGuard = "SEVSTACK_AGENT"
)

// SLIDefinition documents the normative CUJ SLI specification derived from ./docs.
type SLIDefinition struct {
	GoodEvents  string `json:"good_events,omitempty"`
	ValidEvents string `json:"valid_events,omitempty"`
}

// ErrorBudgetPolicy defines release gating thresholds in slo.json.
type ErrorBudgetPolicy struct {
	GuardrailsBelowPct float64 `json:"guardrails_below_pct,omitempty"`
	FreezeAtPct        float64 `json:"freeze_at_pct,omitempty"`
}

// TelemetryQueries maps live SLI/burn-rate metrics to PromQL expressions or JSON keys.
type TelemetryQueries struct {
	BurnRate1h              string `json:"burn_rate_1h,omitempty"`
	BurnRate6h              string `json:"burn_rate_6h,omitempty"`
	ErrorBudgetRemainingPct string `json:"error_budget_remaining_pct,omitempty"`
	GoodRatio1h             string `json:"good_ratio_1h,omitempty"`
	GoodRatio6h             string `json:"good_ratio_6h,omitempty"`
	GoodRatioWindow         string `json:"good_ratio_window,omitempty"`
	ValidEventsRate         string `json:"valid_events_rate,omitempty"`
}

// TelemetryConfig configures zero-LLM live metric polling in sevstack-gate.
type TelemetryConfig struct {
	Provider            string           `json:"provider,omitempty"`
	Endpoint            string           `json:"endpoint,omitempty"`
	PollIntervalSeconds int              `json:"poll_interval_seconds,omitempty"`
	TTLSeconds          int              `json:"ttl_seconds,omitempty"`
	Queries             TelemetryQueries `json:"queries,omitempty"`
}

// SLO represents service level objective specification and telemetry for autonomy decisions.
type SLO struct {
	Service                 string             `json:"service"`
	Objective               float64            `json:"objective"`
	ErrorBudgetRemainingPct float64            `json:"error_budget_remaining_pct"`
	BurnRate1h              float64            `json:"burn_rate_1h"`
	BurnRate6h              float64            `json:"burn_rate_6h"`
	Window                  string             `json:"window,omitempty"`
	CUJ                     string             `json:"cuj,omitempty"`
	SpecRef                 string             `json:"spec_ref,omitempty"`
	SLI                     *SLIDefinition     `json:"sli,omitempty"`
	ErrorBudgetPolicy       *ErrorBudgetPolicy `json:"error_budget_policy,omitempty"`
	Telemetry               *TelemetryConfig   `json:"telemetry,omitempty"`
}

// LiveStatus captures a deterministic real-time telemetry evaluation from sevstack-gate.
type LiveStatus struct {
	Service          string             `json:"service"`
	SpecRef          string             `json:"spec_ref,omitempty"`
	CUJ              string             `json:"cuj,omitempty"`
	Window           string             `json:"window,omitempty"`
	SLI              *SLIDefinition     `json:"sli,omitempty"`
	ObservedAt       time.Time          `json:"observed_at"`
	TTLSeconds       int                `json:"ttl_seconds"`
	Fresh            bool               `json:"fresh"`
	Source           string             `json:"source"`
	Provider         string             `json:"provider"`
	Health           string             `json:"health"`
	Reason           string             `json:"reason"`
	SLO              SLO                `json:"slo"`
	ValidEventsRate  *float64           `json:"valid_events_rate,omitempty"`
	Autonomy         AutonomyPolicy     `json:"autonomy"`
	NeedsAgent       bool               `json:"needs_agent"`
	RecommendedSkill string             `json:"recommended_skill,omitempty"`
	MissingSignals   []string           `json:"missing_signals,omitempty"`
	Measurements     map[string]float64 `json:"measurements,omitempty"`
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
	SupersedesID           string    `json:"supersedes_id,omitempty"`
	CreatedAt              time.Time `json:"created_at"`
}

// GateDecision records a human approval or rejection with explicit rationale
// and optional Ed25519 cryptographic attestation.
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
	ActorID                 string    `json:"actor_id,omitempty"`
	ActorKind               string    `json:"actor_kind,omitempty"`
	ApproverKeyID           string    `json:"approver_key_id,omitempty"`
	Signature               string    `json:"signature,omitempty"`
	LedgerTipHash           string    `json:"ledger_tip_hash,omitempty"`
	DecidedAt               time.Time `json:"decided_at"`
}

// TrustedApprover describes a registered human approver and their Ed25519 public key.
type TrustedApprover struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Role      string `json:"role"`
	PublicKey string `json:"public_key"`
}

// ApproverRegistry holds trusted human approvers loaded from approvers.json.
type ApproverRegistry struct {
	Approvers []TrustedApprover `json:"approvers"`
}

// ApproverKeypair holds a generated Ed25519 keypair encoded as base64 strings.
type ApproverKeypair struct {
	KeyID      string `json:"key_id"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

// LedgerEntry is a single append-only, hash-chained record in ledger.jsonl.
type LedgerEntry struct {
	Seq       int           `json:"seq"`
	PrevHash  string        `json:"prev_hash,omitempty"`
	Hash      string        `json:"hash,omitempty"`
	Type      string        `json:"type"`
	Timestamp time.Time     `json:"timestamp"`
	ActorID   string        `json:"actor_id,omitempty"`
	ActorKind string        `json:"actor_kind,omitempty"`
	Evidence  *Evidence     `json:"evidence,omitempty"`
	Claim     *Claim        `json:"claim,omitempty"`
	Gate      *GateDecision `json:"gate,omitempty"`
}

// LedgerVerificationResult summarizes hash-chain and gate-signature checks for a ledger.
type LedgerVerificationResult struct {
	Valid           bool     `json:"valid"`
	EntryCount      int      `json:"entry_count"`
	TipHash         string   `json:"tip_hash,omitempty"`
	SignedGateCount int      `json:"signed_gate_count"`
	Violations      []string `json:"violations,omitempty"`
}

// CaseState aggregates all ledger entries for deterministic verification.
type CaseState struct {
	CaseID                    string
	ContextPack               *ContextPack
	Evidences                 map[string]Evidence
	Claims                    []Claim
	Gates                     []GateDecision
	Entries                   []LedgerEntry
	TipHash                   string
	LegacyUnchained           bool
	DuplicateIDs              []string
	LedgerIntegrityViolations []string

	lastSeq      int
	seenClaimIDs map[string]struct{}
	seenGateIDs  map[string]struct{}
}

// VerifyCloseOptions configures optional cryptographic verification during close checks.
type VerifyCloseOptions struct {
	Approvers          *ApproverRegistry
	RequireSignedGates bool
}

// CloseVerificationResult reports whether a case satisfies all close invariants.
type CloseVerificationResult struct {
	Passed     bool     `json:"passed"`
	Violations []string `json:"violations"`
}

// HookInput describes a tool or shell invocation checked by a pre-tool hook.
type HookInput struct {
	ToolName          string `json:"tool_name"`
	Command           string `json:"command"`
	Mode              string `json:"mode"`
	ReadOnlyEnforced  bool   `json:"read_only_enforced"`
	ApprovedGateID    string `json:"approved_gate_id,omitempty"`
	LedgerPath        string `json:"ledger_path,omitempty"`
	ApproversPath     string `json:"approvers_path,omitempty"`
	RequireSignedGate bool   `json:"require_signed_gate,omitempty"`
}

// HookResult is the allow/deny decision returned to the hook caller.
type HookResult struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}
