package gate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	ledgerHashDomainPrefix = "sevstack-ledger-v1\n"
	gateSignDomainPrefix   = "sevstack-gate-v1\n"
)

// IsAgentProcess returns true when the current process environment indicates an
// automated agent execution context (SEVSTACK_AGENT=1|true|yes).
func IsAgentProcess() bool {
	val := strings.ToLower(strings.TrimSpace(os.Getenv(EnvAgentGuard)))
	return val == "1" || val == "true" || val == "yes"
}

type canonicalEvidence struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	CollectedAt string `json:"collected_at"`
	Method      string `json:"method"`
	TTLSeconds  int    `json:"ttl_seconds"`
	Summary     string `json:"summary"`
	RawRef      string `json:"raw_ref,omitempty"`
}

type canonicalClaim struct {
	ID                     string   `json:"id"`
	Type                   string   `json:"type"`
	Statement              string   `json:"statement"`
	EvidenceIDs            []string `json:"evidence_ids,omitempty"`
	FalsificationCondition string   `json:"falsification_condition,omitempty"`
	SupersedesID           string   `json:"supersedes_id,omitempty"`
	CreatedAt              string   `json:"created_at"`
}

type canonicalGate struct {
	ID                      string   `json:"id"`
	Action                  string   `json:"action"`
	BlastRadius             string   `json:"blast_radius"`
	Reversibility           string   `json:"reversibility"`
	ErrorBudgetRemainingPct float64  `json:"error_budget_remaining_pct"`
	Status                  string   `json:"status"`
	AckItems                []string `json:"ack_items,omitempty"`
	Rationale               string   `json:"rationale"`
	Approver                string   `json:"approver"`
	ActorID                 string   `json:"actor_id,omitempty"`
	ActorKind               string   `json:"actor_kind,omitempty"`
	ApproverKeyID           string   `json:"approver_key_id,omitempty"`
	Signature               string   `json:"signature,omitempty"`
	LedgerTipHash           string   `json:"ledger_tip_hash,omitempty"`
	DecidedAt               string   `json:"decided_at"`
}

type canonicalLedgerEntry struct {
	Seq       int                `json:"seq"`
	PrevHash  string             `json:"prev_hash"`
	Type      string             `json:"type"`
	Timestamp string             `json:"timestamp"`
	ActorID   string             `json:"actor_id,omitempty"`
	ActorKind string             `json:"actor_kind,omitempty"`
	Evidence  *canonicalEvidence `json:"evidence,omitempty"`
	Claim     *canonicalClaim    `json:"claim,omitempty"`
	Gate      *canonicalGate     `json:"gate,omitempty"`
}

type canonicalGateSigning struct {
	ID                      string   `json:"id"`
	Action                  string   `json:"action"`
	BlastRadius             string   `json:"blast_radius"`
	Reversibility           string   `json:"reversibility"`
	ErrorBudgetRemainingPct float64  `json:"error_budget_remaining_pct"`
	Status                  string   `json:"status"`
	AckItems                []string `json:"ack_items,omitempty"`
	Rationale               string   `json:"rationale"`
	Approver                string   `json:"approver"`
	ActorID                 string   `json:"actor_id,omitempty"`
	ActorKind               string   `json:"actor_kind"`
	ApproverKeyID           string   `json:"approver_key_id"`
	LedgerTipHash           string   `json:"ledger_tip_hash,omitempty"`
	DecidedAt               string   `json:"decided_at"`
}

func formatCanonicalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func normalizeStringSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	cp := make([]string, len(items))
	copy(cp, items)
	return cp
}

func normalizeSortedTrimmedSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	cp := make([]string, 0, len(items))
	for _, item := range items {
		cp = append(cp, strings.TrimSpace(item))
	}
	sort.Strings(cp)
	return cp
}

// ComputeEntryHash computes the canonical SHA-256 hex digest over all ledger
// entry fields except Hash itself.
func ComputeEntryHash(entry LedgerEntry) (string, error) {
	canon := canonicalLedgerEntry{
		Seq:       entry.Seq,
		PrevHash:  entry.PrevHash,
		Type:      entry.Type,
		Timestamp: formatCanonicalTime(entry.Timestamp),
		ActorID:   entry.ActorID,
		ActorKind: entry.ActorKind,
	}
	if entry.Evidence != nil {
		ev := entry.Evidence
		canon.Evidence = &canonicalEvidence{
			ID:          ev.ID,
			Source:      ev.Source,
			CollectedAt: formatCanonicalTime(ev.CollectedAt),
			Method:      ev.Method,
			TTLSeconds:  ev.TTLSeconds,
			Summary:     ev.Summary,
			RawRef:      ev.RawRef,
		}
	}
	if entry.Claim != nil {
		c := entry.Claim
		canon.Claim = &canonicalClaim{
			ID:                     c.ID,
			Type:                   c.Type,
			Statement:              c.Statement,
			EvidenceIDs:            normalizeStringSlice(c.EvidenceIDs),
			FalsificationCondition: c.FalsificationCondition,
			SupersedesID:           c.SupersedesID,
			CreatedAt:              formatCanonicalTime(c.CreatedAt),
		}
	}
	if entry.Gate != nil {
		g := entry.Gate
		canon.Gate = &canonicalGate{
			ID:                      g.ID,
			Action:                  g.Action,
			BlastRadius:             g.BlastRadius,
			Reversibility:           g.Reversibility,
			ErrorBudgetRemainingPct: g.ErrorBudgetRemainingPct,
			Status:                  g.Status,
			AckItems:                normalizeStringSlice(g.AckItems),
			Rationale:               g.Rationale,
			Approver:                g.Approver,
			ActorID:                 g.ActorID,
			ActorKind:               g.ActorKind,
			ApproverKeyID:           g.ApproverKeyID,
			Signature:               g.Signature,
			LedgerTipHash:           g.LedgerTipHash,
			DecidedAt:               formatCanonicalTime(g.DecidedAt),
		}
	}

	raw, err := json.Marshal(canon)
	if err != nil {
		return "", fmt.Errorf("marshal canonical ledger entry: %w", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(ledgerHashDomainPrefix))
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// GateDecisionSigningPayload builds the canonical, domain-separated bytes signed
// by a human approver's Ed25519 private key.
func GateDecisionSigningPayload(decision GateDecision) ([]byte, error) {
	payload := canonicalGateSigning{
		ID:                      decision.ID,
		Action:                  decision.Action,
		BlastRadius:             decision.BlastRadius,
		Reversibility:           decision.Reversibility,
		ErrorBudgetRemainingPct: decision.ErrorBudgetRemainingPct,
		Status:                  decision.Status,
		AckItems:                normalizeSortedTrimmedSlice(decision.AckItems),
		Rationale:               decision.Rationale,
		Approver:                decision.Approver,
		ActorID:                 decision.ActorID,
		ActorKind:               decision.ActorKind,
		ApproverKeyID:           decision.ApproverKeyID,
		LedgerTipHash:           decision.LedgerTipHash,
		DecidedAt:               formatCanonicalTime(decision.DecidedAt),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical gate signing payload: %w", err)
	}
	out := make([]byte, 0, len(gateSignDomainPrefix)+len(raw))
	out = append(out, gateSignDomainPrefix...)
	out = append(out, raw...)
	return out, nil
}

// GenerateApproverKeypair creates a new Ed25519 keypair for a human approver.
func GenerateApproverKeypair(keyID string) (ApproverKeypair, ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return ApproverKeypair{}, nil, nil, fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	id := strings.TrimSpace(keyID)
	if id == "" {
		sum := sha256.Sum256(pub)
		id = "key-" + hex.EncodeToString(sum[:8])
	}
	kp := ApproverKeypair{
		KeyID:      id,
		PublicKey:  EncodePublicKey(pub),
		PrivateKey: EncodePrivateKey(priv),
	}
	return kp, pub, priv, nil
}

// EncodePublicKey encodes an Ed25519 public key using standard base64.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// DecodePublicKey decodes a base64-encoded Ed25519 public key.
func DecodePublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("decode public key base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length %d (want %d)", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// EncodePrivateKey encodes an Ed25519 private key using standard base64.
func EncodePrivateKey(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv)
}

// DecodePrivateKey decodes a base64-encoded Ed25519 private key (either 64-byte
// full key or 32-byte seed).
func DecodePrivateKey(encoded string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("decode private key base64: %w", err)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	default:
		return nil, fmt.Errorf("invalid ed25519 private key length %d (want %d or %d)", len(raw), ed25519.PrivateKeySize, ed25519.SeedSize)
	}
}

// LoadPrivateKeyFile loads an Ed25519 private key from either a JSON
// ApproverKeypair file or a plain base64-encoded key file.
func LoadPrivateKeyFile(path string) (ed25519.PrivateKey, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read private key %q: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, "", fmt.Errorf("private key file %q is empty", path)
	}
	if strings.HasPrefix(trimmed, "{") {
		var kp ApproverKeypair
		if err := json.Unmarshal([]byte(trimmed), &kp); err != nil {
			return nil, "", fmt.Errorf("parse private key JSON %q: %w", path, err)
		}
		priv, err := DecodePrivateKey(kp.PrivateKey)
		if err != nil {
			return nil, "", fmt.Errorf("parse private_key in %q: %w", path, err)
		}
		return priv, strings.TrimSpace(kp.KeyID), nil
	}
	priv, err := DecodePrivateKey(trimmed)
	if err != nil {
		return nil, "", fmt.Errorf("parse private key %q: %w", path, err)
	}
	return priv, "", nil
}

// ValidateApproverRegistry ensures every registered approver has a unique ID,
// role == "human", and a valid Ed25519 public key.
func ValidateApproverRegistry(reg *ApproverRegistry) error {
	if reg == nil {
		return errors.New("approver registry is nil")
	}
	if len(reg.Approvers) == 0 {
		return errors.New("approver registry must contain at least one trusted human approver")
	}
	seen := make(map[string]struct{}, len(reg.Approvers))
	for i, approver := range reg.Approvers {
		id := strings.TrimSpace(approver.ID)
		if id == "" {
			return fmt.Errorf("approver[%d] id is required", i)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("duplicate approver id %q in registry", id)
		}
		seen[id] = struct{}{}

		if strings.TrimSpace(approver.Name) == "" {
			return fmt.Errorf("approver %q name is required", id)
		}
		role := strings.ToLower(strings.TrimSpace(approver.Role))
		if role != ActorKindHuman {
			return fmt.Errorf("approver %q role must be %q (got %q); non-human approvers are prohibited", id, ActorKindHuman, approver.Role)
		}
		if _, err := DecodePublicKey(approver.PublicKey); err != nil {
			return fmt.Errorf("approver %q invalid public_key: %w", id, err)
		}
	}
	return nil
}

// LoadApproverRegistry reads and validates an approvers.json file.
func LoadApproverRegistry(path string) (*ApproverRegistry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read approver registry %q: %w", path, err)
	}
	var reg ApproverRegistry
	if err := json.Unmarshal(raw, &reg); err != nil {
		return nil, fmt.Errorf("parse approver registry %q: %w", path, err)
	}
	if err := ValidateApproverRegistry(&reg); err != nil {
		return nil, fmt.Errorf("invalid approver registry %q: %w", path, err)
	}
	return &reg, nil
}

// SaveApproverRegistry validates and writes an approvers.json file with 0600 permissions.
func SaveApproverRegistry(path string, reg *ApproverRegistry) error {
	if err := ValidateApproverRegistry(reg); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal approver registry: %w", err)
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

// FindByID looks up a TrustedApprover by its key ID.
func (r *ApproverRegistry) FindByID(keyID string) (TrustedApprover, bool) {
	if r == nil {
		return TrustedApprover{}, false
	}
	target := strings.TrimSpace(keyID)
	for _, a := range r.Approvers {
		if strings.TrimSpace(a.ID) == target {
			return a, true
		}
	}
	return TrustedApprover{}, false
}

// SignGateDecision cryptographically signs a human gate decision using Ed25519.
// It refuses to sign when SEVSTACK_AGENT indicates an automated agent process
// or when ActorKind is not "human".
func SignGateDecision(decision *GateDecision, keyID string, priv ed25519.PrivateKey) error {
	if IsAgentProcess() {
		return fmt.Errorf("gate signing blocked: %s indicates an agent process; only humans may sign gate decisions", EnvAgentGuard)
	}
	if decision == nil {
		return errors.New("gate decision is nil")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid ed25519 private key length %d (want %d)", len(priv), ed25519.PrivateKeySize)
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return errors.New("approver key_id is required for signing")
	}

	actor := strings.ToLower(strings.TrimSpace(decision.ActorKind))
	if actor == "" {
		decision.ActorKind = ActorKindHuman
	} else if actor != ActorKindHuman {
		return fmt.Errorf("cannot sign gate with actor_kind %q; only %q is allowed", decision.ActorKind, ActorKindHuman)
	} else {
		decision.ActorKind = ActorKindHuman
	}

	decision.ApproverKeyID = keyID
	if err := ValidateGateDecision(*decision); err != nil {
		return err
	}

	payload, err := GateDecisionSigningPayload(*decision)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, payload)
	decision.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifyGateSignature verifies that a gate decision has ActorKind == "human" and
// a valid Ed25519 signature from a trusted human approver in registry.
func VerifyGateSignature(decision GateDecision, registry *ApproverRegistry) error {
	if strings.ToLower(strings.TrimSpace(decision.ActorKind)) != ActorKindHuman {
		return fmt.Errorf("gate %s actor_kind is %q; must be %q", decision.ID, decision.ActorKind, ActorKindHuman)
	}
	if registry == nil {
		return errors.New("approver registry is required to verify gate signature")
	}
	if err := ValidateApproverRegistry(registry); err != nil {
		return err
	}
	keyID := strings.TrimSpace(decision.ApproverKeyID)
	if keyID == "" {
		return fmt.Errorf("gate %s is missing approver_key_id", decision.ID)
	}
	sigEncoded := strings.TrimSpace(decision.Signature)
	if sigEncoded == "" {
		return fmt.Errorf("gate %s is missing Ed25519 signature", decision.ID)
	}

	approver, ok := registry.FindByID(keyID)
	if !ok {
		return fmt.Errorf("gate %s signed by untrusted approver key_id %q", decision.ID, keyID)
	}
	if strings.ToLower(strings.TrimSpace(approver.Role)) != ActorKindHuman {
		return fmt.Errorf("approver %q has role %q; only %q approvers may sign gates", approver.ID, approver.Role, ActorKindHuman)
	}

	pub, err := DecodePublicKey(approver.PublicKey)
	if err != nil {
		return fmt.Errorf("approver %q invalid public key: %w", approver.ID, err)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigEncoded)
	if err != nil {
		return fmt.Errorf("gate %s invalid base64 signature: %w", decision.ID, err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("gate %s invalid Ed25519 signature length %d (want %d)", decision.ID, len(sigBytes), ed25519.SignatureSize)
	}

	payload, err := GateDecisionSigningPayload(decision)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sigBytes) {
		return fmt.Errorf("gate %s has invalid Ed25519 signature for approver key_id %q", decision.ID, keyID)
	}
	return nil
}
