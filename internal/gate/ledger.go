package gate

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const ledgerFilePerm = 0o600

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

// ValidateClaim ensures claims satisfy type-specific invariants.
func ValidateClaim(claim Claim) error {
	if strings.TrimSpace(claim.ID) == "" {
		return errors.New("claim id is required")
	}
	if strings.TrimSpace(claim.Statement) == "" {
		return errors.New("claim statement is required")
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

// AppendLedgerEntry validates and appends a single entry to ledger.jsonl.
func AppendLedgerEntry(path string, entry LedgerEntry) error {
	if err := validateLedgerEntry(entry); err != nil {
		return err
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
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

// LoadCaseState reads all entries from ledger.jsonl into a CaseState.
func LoadCaseState(path string) (CaseState, error) {
	state := CaseState{
		Evidences: make(map[string]Evidence),
	}
	file, err := os.Open(path)
	if err != nil {
		return state, fmt.Errorf("open ledger %q: %w", path, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry LedgerEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return state, fmt.Errorf("parse ledger line %d: %w", lineNum, err)
		}
		applyLedgerEntry(&state, entry)
	}
	if err := scanner.Err(); err != nil {
		return state, fmt.Errorf("scan ledger %q: %w", path, err)
	}
	return state, nil
}

func validateLedgerEntry(entry LedgerEntry) error {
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
		return ValidateGateDecision(*entry.Gate)
	default:
		return fmt.Errorf("unsupported ledger entry type %q", entry.Type)
	}
}

func applyLedgerEntry(state *CaseState, entry LedgerEntry) {
	switch entry.Type {
	case EntryTypeEvidence:
		if entry.Evidence != nil {
			state.Evidences[entry.Evidence.ID] = *entry.Evidence
		}
	case EntryTypeClaim:
		if entry.Claim != nil {
			state.Claims = append(state.Claims, *entry.Claim)
		}
	case EntryTypeGate:
		if entry.Gate != nil {
			state.Gates = append(state.Gates, *entry.Gate)
		}
	}
}
