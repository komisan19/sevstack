package gate

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	ledgerFilePerm    = 0o600
	maxLedgerLineSize = 4 * 1024 * 1024 // 4 MiB
)

var (
	// ErrLedgerIntegrity indicates hash-chain tampering, sequence gaps, missing hashes, or tip mismatch.
	ErrLedgerIntegrity = errors.New("ledger integrity violation")
	// ErrDuplicateID indicates a duplicate evidence, claim, or gate identifier in the ledger.
	ErrDuplicateID = errors.New("duplicate ledger entry id")

	ledgerAppendMu sync.Mutex
)

// ValidateActorKind validates optional actor_kind metadata on ledger entries.
// When present, only "human", "agent", and "system" are accepted.
func ValidateActorKind(kind string) error {
	trimmed := strings.ToLower(strings.TrimSpace(kind))
	if trimmed == "" {
		return nil
	}
	switch trimmed {
	case ActorKindHuman, ActorKindAgent, ActorKindSystem:
		return nil
	default:
		return fmt.Errorf("invalid actor_kind %q: must be one of %q, %q, %q", kind, ActorKindHuman, ActorKindAgent, ActorKindSystem)
	}
}

// ValidateEvidence ensures an evidence record has provenance, method, timestamp, and TTL.
func ValidateEvidence(ev Evidence) error {
	if strings.TrimSpace(ev.ID) == "" {
		return errors.New("evidence id is required")
	}
	if strings.TrimSpace(ev.Source) == "" {
		return errors.New("evidence source is required")
	}
	if strings.TrimSpace(ev.Method) == "" {
		return errors.New("evidence method is required")
	}
	if ev.CollectedAt.IsZero() {
		return errors.New("evidence collected_at is required")
	}
	if ev.TTLSeconds <= 0 {
		return errors.New("evidence ttl_seconds must be positive")
	}
	if strings.TrimSpace(ev.Summary) == "" {
		return errors.New("evidence summary is required")
	}
	return nil
}

// ValidateClaim ensures claims satisfy type-specific invariants and cannot self-supersede.
func ValidateClaim(claim Claim) error {
	id := strings.TrimSpace(claim.ID)
	if id == "" {
		return errors.New("claim id is required")
	}
	if strings.TrimSpace(claim.Statement) == "" {
		return errors.New("claim statement is required")
	}
	if sup := strings.TrimSpace(claim.SupersedesID); sup != "" && sup == id {
		return fmt.Errorf("claim %s cannot supersede itself", id)
	}
	switch claim.Type {
	case ClaimTypeFact:
		if len(claim.EvidenceIDs) == 0 {
			return errors.New("fact claim requires at least one evidence_id")
		}
	case ClaimTypeHypothesis:
		if strings.TrimSpace(claim.FalsificationCondition) == "" {
			return errors.New("hypothesis claim requires falsification_condition")
		}
	case ClaimTypeRecovery:
		if len(claim.EvidenceIDs) == 0 {
			return errors.New("recovery claim requires at least one evidence_id")
		}
	default:
		return fmt.Errorf("unsupported claim type %q", claim.Type)
	}
	return nil
}

// IsEvidenceFresh returns true when evidence has not exceeded its TTL at now.
func IsEvidenceFresh(ev Evidence, now time.Time) bool {
	if ev.CollectedAt.IsZero() || ev.TTLSeconds <= 0 {
		return false
	}
	age := now.Sub(ev.CollectedAt)
	if age < 0 {
		return false
	}
	return age <= time.Duration(ev.TTLSeconds)*time.Second
}

// LedgerTipHash verifies the existing ledger at path and returns its current
// tip hash (or "" if the ledger does not yet exist or is empty).
func LedgerTipHash(path string) (string, error) {
	entries, err := readLedgerEntriesAllowMissing(path)
	if err != nil {
		return "", err
	}
	if len(entries) == 0 {
		return "", nil
	}
	if violations := VerifyLedgerEntries(entries); len(violations) > 0 {
		return "", fmt.Errorf("%w: %s", ErrLedgerIntegrity, strings.Join(violations, "; "))
	}
	return entries[len(entries)-1].Hash, nil
}

// AppendLedgerEntry validates, rejects duplicate IDs, chains SHA-256 hashes
// with monotonic sequence numbers, and appends a single entry to ledger.jsonl.
func AppendLedgerEntry(path string, entry LedgerEntry) error {
	ledgerAppendMu.Lock()
	defer ledgerAppendMu.Unlock()

	if entry.Type == EntryTypeGate {
		if IsAgentProcess() {
			return fmt.Errorf("gate ledger append blocked: %s indicates an agent process; agents cannot append human gate decisions", EnvAgentGuard)
		}
		if entry.Gate != nil {
			g := *entry.Gate
			if strings.TrimSpace(g.ActorKind) == "" {
				g.ActorKind = ActorKindHuman
			}
			entry.Gate = &g
		}
	}
	if strings.TrimSpace(entry.ActorKind) != "" {
		entry.ActorKind = strings.ToLower(strings.TrimSpace(entry.ActorKind))
	}
	if err := validateLedgerEntry(entry); err != nil {
		return err
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}

	existing, err := readLedgerEntriesAllowMissing(path)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		if violations := VerifyLedgerEntries(existing); len(violations) > 0 {
			return fmt.Errorf("%w: refusing to append to tampered ledger: %s", ErrLedgerIntegrity, strings.Join(violations, "; "))
		}
	}

	if err := checkDuplicateAgainstExisting(existing, entry); err != nil {
		return err
	}

	entry.Seq = len(existing) + 1
	if len(existing) == 0 {
		entry.PrevHash = ""
	} else {
		entry.PrevHash = existing[len(existing)-1].Hash
	}

	if entry.Type == EntryTypeGate && entry.Gate != nil && strings.TrimSpace(entry.Gate.LedgerTipHash) != "" {
		if entry.Gate.LedgerTipHash != entry.PrevHash {
			return fmt.Errorf("%w: gate %s ledger_tip_hash %q does not match current ledger tip %q",
				ErrLedgerIntegrity, entry.Gate.ID, entry.Gate.LedgerTipHash, entry.PrevHash)
		}
	}

	hash, err := ComputeEntryHash(entry)
	if err != nil {
		return err
	}
	entry.Hash = hash

	encoded, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal ledger entry: %w", err)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, ledgerFilePerm)
	if err != nil {
		return fmt.Errorf("open ledger %q: %w", path, err)
	}
	defer file.Close()

	if _, err := file.Write(append(encoded, '\n')); err != nil {
		return fmt.Errorf("write ledger entry: %w", err)
	}
	return nil
}

// VerifyLedgerEntries strictly validates monotonic sequence numbers, SHA-256
// hash chain continuity, unique Evidence/Claim/Gate IDs, gate tip-hash binding,
// and human-only gate actor_kind across a slice of ledger entries.
func VerifyLedgerEntries(entries []LedgerEntry) []string {
	state := newEmptyCaseState()
	for _, entry := range entries {
		applyLedgerEntry(&state, entry)
	}
	var violations []string
	violations = append(violations, state.LedgerIntegrityViolations...)
	violations = append(violations, state.DuplicateIDs...)
	for _, g := range state.Gates {
		if strings.ToLower(strings.TrimSpace(g.ActorKind)) != ActorKindHuman {
			violations = append(violations, fmt.Sprintf("gate %s has non-human actor_kind %q", g.ID, g.ActorKind))
		}
	}
	return violations
}

// VerifyLedgerIntegrity strictly verifies hash-chain continuity, monotonic
// sequence numbers, and ID uniqueness for ledger.jsonl at path.
func VerifyLedgerIntegrity(path string) error {
	entries, err := readLedgerEntries(path)
	if err != nil {
		return err
	}
	if violations := VerifyLedgerEntries(entries); len(violations) > 0 {
		return fmt.Errorf("%w: %s", ErrLedgerIntegrity, strings.Join(violations, "; "))
	}
	return nil
}

// VerifyLedger strictly verifies the hash chain, ID uniqueness, human-only gate
// rules, and Ed25519 gate signatures (when registry is provided, a gate carries
// a signature, or requireSignedGates is true).
func VerifyLedger(path string, registry *ApproverRegistry, requireSignedGates bool) (LedgerVerificationResult, error) {
	entries, err := readLedgerEntries(path)
	if err != nil {
		return LedgerVerificationResult{}, err
	}

	state := newEmptyCaseState()
	for _, entry := range entries {
		applyLedgerEntry(&state, entry)
	}

	var violations []string
	violations = append(violations, state.LedgerIntegrityViolations...)
	violations = append(violations, state.DuplicateIDs...)

	if requireSignedGates && registry == nil {
		violations = append(violations, "signed gates are required but no approver registry was provided")
	}

	signedCount := 0
	for _, entry := range entries {
		if entry.Type != EntryTypeGate || entry.Gate == nil {
			continue
		}
		decision := *entry.Gate
		if strings.ToLower(strings.TrimSpace(decision.ActorKind)) != ActorKindHuman {
			violations = append(violations, fmt.Sprintf("gate %s actor_kind is %q; must be %q", decision.ID, decision.ActorKind, ActorKindHuman))
		}
		if err := ValidateGateDecision(decision); err != nil {
			violations = append(violations, fmt.Sprintf("gate %s invalid: %v", decision.ID, err))
		}
		hasSig := strings.TrimSpace(decision.Signature) != "" || strings.TrimSpace(decision.ApproverKeyID) != ""
		if strings.TrimSpace(decision.Signature) != "" {
			signedCount++
		}
		if registry != nil {
			if err := VerifyGateSignature(decision, registry); err != nil {
				violations = append(violations, fmt.Sprintf("gate %s signature verification failed: %v", decision.ID, err))
			}
		} else if hasSig {
			violations = append(violations, fmt.Sprintf("gate %s carries cryptographic signature metadata but no approver registry was provided to verify it", decision.ID))
		}
	}

	return LedgerVerificationResult{
		Valid:           len(violations) == 0,
		EntryCount:      len(entries),
		TipHash:         state.TipHash,
		SignedGateCount: signedCount,
		Violations:      violations,
	}, nil
}

// LoadCaseState reads all entries from ledger.jsonl into a CaseState.
// Pure legacy unchained ledgers (where no entry carries hash or prev_hash) are
// loaded with LegacyUnchained=true for backward compatibility while still
// detecting duplicate IDs. Any ledger with hash-chain metadata enforces strict
// SHA-256 hash-chain integrity across every entry.
func LoadCaseState(path string) (CaseState, error) {
	state := newEmptyCaseState()
	entries, err := readLedgerEntries(path)
	if err != nil {
		return state, err
	}
	state.LegacyUnchained = isPureLegacyUnchained(entries)
	for _, entry := range entries {
		applyLedgerEntry(&state, entry)
	}
	if len(state.LedgerIntegrityViolations) > 0 {
		return state, fmt.Errorf("%w: %s", ErrLedgerIntegrity, strings.Join(state.LedgerIntegrityViolations, "; "))
	}
	if len(state.DuplicateIDs) > 0 {
		return state, fmt.Errorf("%w: %s", ErrDuplicateID, strings.Join(state.DuplicateIDs, "; "))
	}
	return state, nil
}

func isPureLegacyUnchained(entries []LedgerEntry) bool {
	if len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if strings.TrimSpace(e.Hash) != "" || strings.TrimSpace(e.PrevHash) != "" {
			return false
		}
	}
	return true
}

func newEmptyCaseState() CaseState {
	return CaseState{
		Evidences:    make(map[string]Evidence),
		seenClaimIDs: make(map[string]struct{}),
		seenGateIDs:  make(map[string]struct{}),
	}
}

func readLedgerEntriesAllowMissing(path string) ([]LedgerEntry, error) {
	entries, err := readLedgerEntries(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return entries, err
}

func readLedgerEntries(path string) ([]LedgerEntry, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open ledger %q: %w", path, err)
	}
	defer file.Close()

	var entries []LedgerEntry
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLedgerLineSize)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry LedgerEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("parse ledger line %d: %w", lineNum, err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan ledger %q: %w", path, err)
	}
	return entries, nil
}

func checkDuplicateAgainstExisting(existing []LedgerEntry, entry LedgerEntry) error {
	switch entry.Type {
	case EntryTypeEvidence:
		if entry.Evidence == nil {
			return nil
		}
		for _, prev := range existing {
			if prev.Type == EntryTypeEvidence && prev.Evidence != nil && prev.Evidence.ID == entry.Evidence.ID {
				return fmt.Errorf("%w: evidence id %q already exists in ledger", ErrDuplicateID, entry.Evidence.ID)
			}
		}
	case EntryTypeClaim:
		if entry.Claim == nil {
			return nil
		}
		for _, prev := range existing {
			if prev.Type == EntryTypeClaim && prev.Claim != nil && prev.Claim.ID == entry.Claim.ID {
				return fmt.Errorf("%w: claim id %q already exists in ledger", ErrDuplicateID, entry.Claim.ID)
			}
		}
	case EntryTypeGate:
		if entry.Gate == nil {
			return nil
		}
		for _, prev := range existing {
			if prev.Type == EntryTypeGate && prev.Gate != nil && prev.Gate.ID == entry.Gate.ID {
				return fmt.Errorf("%w: gate id %q already exists in ledger", ErrDuplicateID, entry.Gate.ID)
			}
		}
	}
	return nil
}

func validateLedgerEntry(entry LedgerEntry) error {
	if err := ValidateActorKind(entry.ActorKind); err != nil {
		return err
	}
	switch entry.Type {
	case EntryTypeEvidence:
		if entry.Evidence == nil {
			return errors.New("evidence payload is required")
		}
		return ValidateEvidence(*entry.Evidence)
	case EntryTypeClaim:
		if entry.Claim == nil {
			return errors.New("claim payload is required")
		}
		return ValidateClaim(*entry.Claim)
	case EntryTypeGate:
		if entry.Gate == nil {
			return errors.New("gate payload is required")
		}
		if k := strings.ToLower(strings.TrimSpace(entry.ActorKind)); k != "" && k != ActorKindHuman {
			return fmt.Errorf("gate ledger entry actor_kind must be %q (got %q)", ActorKindHuman, entry.ActorKind)
		}
		return ValidateGateDecision(*entry.Gate)
	default:
		return fmt.Errorf("unsupported ledger entry type %q", entry.Type)
	}
}

func applyLedgerEntry(state *CaseState, entry LedgerEntry) {
	if state.Evidences == nil {
		state.Evidences = make(map[string]Evidence)
	}
	if state.seenClaimIDs == nil {
		state.seenClaimIDs = make(map[string]struct{})
	}
	if state.seenGateIDs == nil {
		state.seenGateIDs = make(map[string]struct{})
	}

	state.Entries = append(state.Entries, entry)

	expectedSeq := state.lastSeq + 1
	if !state.LegacyUnchained {
		if entry.Seq != expectedSeq {
			state.LedgerIntegrityViolations = append(state.LedgerIntegrityViolations,
				fmt.Sprintf("ledger seq mismatch at position %d: got seq=%d, want %d", expectedSeq, entry.Seq, expectedSeq))
		}
		if entry.PrevHash != state.TipHash {
			state.LedgerIntegrityViolations = append(state.LedgerIntegrityViolations,
				fmt.Sprintf("ledger prev_hash mismatch at seq=%d: got %q, want %q", entry.Seq, entry.PrevHash, state.TipHash))
		}
		if strings.TrimSpace(entry.Hash) == "" {
			state.LedgerIntegrityViolations = append(state.LedgerIntegrityViolations,
				fmt.Sprintf("ledger entry at position %d (seq=%d) is missing hash", expectedSeq, entry.Seq))
		} else {
			computed, err := ComputeEntryHash(entry)
			if err != nil {
				state.LedgerIntegrityViolations = append(state.LedgerIntegrityViolations,
					fmt.Sprintf("ledger entry seq=%d hash computation error: %v", entry.Seq, err))
			} else if entry.Hash != computed {
				state.LedgerIntegrityViolations = append(state.LedgerIntegrityViolations,
					fmt.Sprintf("ledger entry seq=%d hash mismatch (tampered entry)", entry.Seq))
			}
		}
		state.TipHash = entry.Hash
	}
	state.lastSeq = expectedSeq

	switch entry.Type {
	case EntryTypeEvidence:
		if entry.Evidence != nil {
			if _, exists := state.Evidences[entry.Evidence.ID]; exists {
				state.DuplicateIDs = append(state.DuplicateIDs,
					fmt.Sprintf("duplicate evidence id %q at seq=%d", entry.Evidence.ID, entry.Seq))
				return
			}
			state.Evidences[entry.Evidence.ID] = *entry.Evidence
		}
	case EntryTypeClaim:
		if entry.Claim != nil {
			if _, exists := state.seenClaimIDs[entry.Claim.ID]; exists {
				state.DuplicateIDs = append(state.DuplicateIDs,
					fmt.Sprintf("duplicate claim id %q at seq=%d", entry.Claim.ID, entry.Seq))
				return
			}
			state.seenClaimIDs[entry.Claim.ID] = struct{}{}
			state.Claims = append(state.Claims, *entry.Claim)
		}
	case EntryTypeGate:
		if entry.Gate != nil {
			if !state.LegacyUnchained && strings.TrimSpace(entry.Gate.LedgerTipHash) != "" && entry.Gate.LedgerTipHash != entry.PrevHash {
				state.LedgerIntegrityViolations = append(state.LedgerIntegrityViolations,
					fmt.Sprintf("gate %s ledger_tip_hash %q does not match prev_hash %q", entry.Gate.ID, entry.Gate.LedgerTipHash, entry.PrevHash))
			}
			if _, exists := state.seenGateIDs[entry.Gate.ID]; exists {
				state.DuplicateIDs = append(state.DuplicateIDs,
					fmt.Sprintf("duplicate gate id %q at seq=%d", entry.Gate.ID, entry.Seq))
				return
			}
			state.seenGateIDs[entry.Gate.ID] = struct{}{}
			state.Gates = append(state.Gates, *entry.Gate)
		}
	}
}
