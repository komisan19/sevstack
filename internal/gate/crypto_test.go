package gate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeValidHumanGate(id, action string, now time.Time) GateDecision {
	return GateDecision{
		ID:                      id,
		Action:                  action,
		BlastRadius:             BlastRadiusHigh,
		Reversibility:           ReversibilityPartiallyReversible,
		ErrorBudgetRemainingPct: 30,
		Status:                  GateStatusApproved,
		AckItems:                []string{"blast_radius_assessed", "rollback_plan_verified"},
		Rationale:               "Verified canary rollback path and replica lag is zero.",
		Approver:                "alice",
		ActorKind:               ActorKindHuman,
		DecidedAt:               now,
	}
}

func makeValidRegistryAndKey(t *testing.T, keyID, name string) (*ApproverRegistry, ApproverKeypair, []byte) {
	t.Helper()
	kp, _, priv, err := GenerateApproverKeypair(keyID)
	if err != nil {
		t.Fatalf("GenerateApproverKeypair: %v", err)
	}
	reg := &ApproverRegistry{
		Approvers: []TrustedApprover{
			{
				ID:        kp.KeyID,
				Name:      name,
				Role:      ActorKindHuman,
				PublicKey: kp.PublicKey,
			},
		},
	}
	return reg, kp, priv
}

func TestHashChain_AppendVerifyAndTamperDetection(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")

	ev := Evidence{
		ID:          "ev-1",
		Source:      "prometheus",
		CollectedAt: now.Add(-30 * time.Second),
		Method:      "promql",
		TTLSeconds:  300,
		Summary:     "error_rate=0.05%",
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev}); err != nil {
		t.Fatalf("append evidence: %v", err)
	}
	claim := Claim{
		ID:          "c-1",
		Type:        ClaimTypeFact,
		Statement:   "Error rate is elevated",
		EvidenceIDs: []string{"ev-1"},
		CreatedAt:   now,
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: now, Claim: &claim}); err != nil {
		t.Fatalf("append claim: %v", err)
	}
	g := makeValidHumanGate("gate-1", "kubectl rollout undo deploy/api", now)
	if err := RecordGateDecision(ledgerPath, g, now); err != nil {
		t.Fatalf("record gate: %v", err)
	}

	if err := VerifyLedgerIntegrity(ledgerPath); err != nil {
		t.Fatalf("expected valid ledger integrity, got: %v", err)
	}

	entries, err := readLedgerEntries(ledgerPath)
	if err != nil {
		t.Fatalf("readLedgerEntries: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}
	if entries[0].Seq != 1 || entries[1].Seq != 2 || entries[2].Seq != 3 {
		t.Fatalf("expected monotonic seq 1,2,3, got %d,%d,%d", entries[0].Seq, entries[1].Seq, entries[2].Seq)
	}
	if entries[0].PrevHash != "" || entries[1].PrevHash != entries[0].Hash || entries[2].PrevHash != entries[1].Hash {
		t.Fatalf("hash chain pointers invalid: %+v", entries)
	}

	rawLines := readRawLines(t, ledgerPath)

	t.Run("tampered_payload_rejected", func(t *testing.T) {
		tamperedPath := filepath.Join(t.TempDir(), "tampered.jsonl")
		modified := make([]string, len(rawLines))
		copy(modified, rawLines)
		modified[0] = strings.Replace(modified[0], "error_rate=0.05%", "error_rate=0.00%", 1)
		writeRawLines(t, tamperedPath, modified)

		if err := VerifyLedgerIntegrity(tamperedPath); !errors.Is(err, ErrLedgerIntegrity) {
			t.Fatalf("expected ErrLedgerIntegrity on tampered payload, got %v", err)
		}
		state, err := LoadCaseState(tamperedPath)
		if !errors.Is(err, ErrLedgerIntegrity) {
			t.Fatalf("expected LoadCaseState ErrLedgerIntegrity, got %v", err)
		}
		if len(state.LedgerIntegrityViolations) == 0 {
			t.Fatal("expected LedgerIntegrityViolations populated on tampered ledger")
		}
		if res := VerifyClose(state, now); res.Passed {
			t.Fatal("expected VerifyClose to fail on tampered state")
		}
		if err := VerifyApprovedGate(tamperedPath, "gate-1", nil); err == nil {
			t.Fatal("expected VerifyApprovedGate to reject tampered ledger")
		}
		// Appending onto a tampered ledger must also be rejected.
		ev2 := Evidence{ID: "ev-2", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 60, Summary: "more"}
		if err := AppendLedgerEntry(tamperedPath, LedgerEntry{Type: EntryTypeEvidence, Evidence: &ev2}); !errors.Is(err, ErrLedgerIntegrity) {
			t.Fatalf("expected AppendLedgerEntry to refuse tampered ledger, got %v", err)
		}
	})

	t.Run("deleted_line_rejected", func(t *testing.T) {
		deletedPath := filepath.Join(t.TempDir(), "deleted.jsonl")
		writeRawLines(t, deletedPath, []string{rawLines[0], rawLines[2]})
		if err := VerifyLedgerIntegrity(deletedPath); !errors.Is(err, ErrLedgerIntegrity) {
			t.Fatalf("expected ErrLedgerIntegrity on deleted middle line, got %v", err)
		}

		deletedFirst := filepath.Join(t.TempDir(), "deleted-first.jsonl")
		writeRawLines(t, deletedFirst, []string{rawLines[1], rawLines[2]})
		if err := VerifyLedgerIntegrity(deletedFirst); !errors.Is(err, ErrLedgerIntegrity) {
			t.Fatalf("expected ErrLedgerIntegrity on deleted first line, got %v", err)
		}
	})

	t.Run("reordered_lines_rejected", func(t *testing.T) {
		reorderedPath := filepath.Join(t.TempDir(), "reordered.jsonl")
		writeRawLines(t, reorderedPath, []string{rawLines[1], rawLines[0], rawLines[2]})
		if err := VerifyLedgerIntegrity(reorderedPath); !errors.Is(err, ErrLedgerIntegrity) {
			t.Fatalf("expected ErrLedgerIntegrity on reordered lines, got %v", err)
		}
	})

	t.Run("missing_hash_rejected", func(t *testing.T) {
		unhashedPath := filepath.Join(t.TempDir(), "unhashed.jsonl")
		var e LedgerEntry
		if err := json.Unmarshal([]byte(rawLines[0]), &e); err != nil {
			t.Fatal(err)
		}
		e.Hash = ""
		b, _ := json.Marshal(e)
		writeRawLines(t, unhashedPath, []string{string(b)})
		if err := VerifyLedgerIntegrity(unhashedPath); !errors.Is(err, ErrLedgerIntegrity) {
			t.Fatalf("expected ErrLedgerIntegrity on missing hash, got %v", err)
		}
	})
}

func TestEd25519SigningAndApproverRegistry(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	reg, kp, priv := makeValidRegistryAndKey(t, "alice-key-1", "Alice SRE")
	approversPath := filepath.Join(dir, "approvers.json")
	if err := SaveApproverRegistry(approversPath, reg); err != nil {
		t.Fatalf("SaveApproverRegistry: %v", err)
	}
	loadedReg, err := LoadApproverRegistry(approversPath)
	if err != nil {
		t.Fatalf("LoadApproverRegistry: %v", err)
	}

	// Private key file loading (both JSON keypair and raw base64).
	privJSONPath := filepath.Join(dir, "alice.key.json")
	rawKP, _ := json.Marshal(kp)
	if err := os.WriteFile(privJSONPath, rawKP, 0o600); err != nil {
		t.Fatal(err)
	}
	loadedPriv, loadedKeyID, err := LoadPrivateKeyFile(privJSONPath)
	if err != nil || loadedKeyID != "alice-key-1" || len(loadedPriv) != len(priv) {
		t.Fatalf("LoadPrivateKeyFile JSON failed: keyID=%q err=%v", loadedKeyID, err)
	}

	privRawPath := filepath.Join(dir, "alice.key")
	if err := os.WriteFile(privRawPath, []byte(kp.PrivateKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedPrivRaw, rawKeyID, err := LoadPrivateKeyFile(privRawPath)
	if err != nil || rawKeyID != "" || len(loadedPrivRaw) != len(priv) {
		t.Fatalf("LoadPrivateKeyFile raw failed: keyID=%q err=%v", rawKeyID, err)
	}

	// Registry rejects role != "human".
	badRegPath := filepath.Join(dir, "bad-approvers.json")
	badReg := ApproverRegistry{
		Approvers: []TrustedApprover{
			{ID: "bot-1", Name: "AutoBot", Role: ActorKindAgent, PublicKey: kp.PublicKey},
		},
	}
	badBytes, _ := json.Marshal(badReg)
	_ = os.WriteFile(badRegPath, badBytes, 0o600)
	if _, err := LoadApproverRegistry(badRegPath); err == nil {
		t.Fatal("expected LoadApproverRegistry to reject role=agent")
	}

	// Sign and verify a gate decision.
	ledgerPath := filepath.Join(dir, "ledger.jsonl")
	ev := Evidence{ID: "ev-1", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 300, Summary: "5xx spike"}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev}); err != nil {
		t.Fatal(err)
	}
	claim := Claim{ID: "c-1", Type: ClaimTypeFact, Statement: "5xx elevated", EvidenceIDs: []string{"ev-1"}, CreatedAt: now}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: now, Claim: &claim}); err != nil {
		t.Fatal(err)
	}

	decision := makeValidHumanGate("gate-signed-1", "kubectl rollout undo deploy/api", now)
	signed, err := RecordSignedGateDecision(ledgerPath, decision, kp.KeyID, priv, now)
	if err != nil {
		t.Fatalf("RecordSignedGateDecision: %v", err)
	}
	if signed.Signature == "" || signed.ApproverKeyID != kp.KeyID || signed.LedgerTipHash == "" {
		t.Fatalf("expected signed metadata populated, got %+v", signed)
	}
	if err := VerifyGateSignature(signed, loadedReg); err != nil {
		t.Fatalf("VerifyGateSignature failed: %v", err)
	}
	if err := VerifyApprovedGate(ledgerPath, "gate-signed-1", loadedReg); err != nil {
		t.Fatalf("VerifyApprovedGate failed: %v", err)
	}

	// Signed gate must NOT pass when registry is nil (prevents unverified signature metadata).
	if err := VerifyApprovedGate(ledgerPath, "gate-signed-1", nil); err == nil {
		t.Fatal("expected VerifyApprovedGate to reject signed gate when registry is nil")
	}

	// Modifying any signed field invalidates signature.
	tamperedDecision := signed
	tamperedDecision.Action = "kubectl delete namespace prod"
	if err := VerifyGateSignature(tamperedDecision, loadedReg); err == nil {
		t.Fatal("expected VerifyGateSignature to reject modified action")
	}

	// Wrong key fails verification.
	otherReg, _, _ := makeValidRegistryAndKey(t, "alice-key-1", "Impostor")
	if err := VerifyGateSignature(signed, otherReg); err == nil {
		t.Fatal("expected VerifyGateSignature to fail with mismatched public key")
	}

	// VerifyLedger with approver registry succeeds.
	verifyRes, err := VerifyLedger(ledgerPath, loadedReg, true)
	if err != nil {
		t.Fatalf("VerifyLedger error: %v", err)
	}
	if !verifyRes.Valid || verifyRes.EntryCount != 3 || verifyRes.SignedGateCount != 1 {
		t.Fatalf("expected valid ledger verification result, got %+v", verifyRes)
	}
}

func TestIdentitySeparation_RejectAgentAndEnvGuard(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "ledger.jsonl")
	reg, kp, priv := makeValidRegistryAndKey(t, "alice-1", "Alice")

	// 1. actor_kind: "agent" rejected on ValidateGateDecision, RecordGateDecision, SignGateDecision.
	agentGate := makeValidHumanGate("gate-agent", "kubectl apply -f prod.yaml", now)
	agentGate.ActorKind = ActorKindAgent
	if err := ValidateGateDecision(agentGate); err == nil {
		t.Fatal("expected ValidateGateDecision to reject actor_kind=agent")
	}
	if err := RecordGateDecision(ledgerPath, agentGate, now); err == nil {
		t.Fatal("expected RecordGateDecision to reject actor_kind=agent")
	}
	if err := SignGateDecision(&agentGate, kp.KeyID, priv); err == nil {
		t.Fatal("expected SignGateDecision to reject actor_kind=agent")
	}

	// 2. SEVSTACK_AGENT=1 blocks SignGateDecision, RecordSignedGateDecision, RecordGateDecision,
	// and AppendLedgerEntry(EntryTypeGate), while still permitting Evidence and Claim appends.
	t.Setenv(EnvAgentGuard, "1")
	if !IsAgentProcess() {
		t.Fatal("expected IsAgentProcess() == true when SEVSTACK_AGENT=1")
	}
	agentEv := Evidence{
		ID:          "ev-agent-allowed",
		Source:      "prometheus",
		CollectedAt: now,
		Method:      "promql",
		TTLSeconds:  300,
		Summary:     "agent collected metric",
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeEvidence, Timestamp: now, Evidence: &agentEv}); err != nil {
		t.Fatalf("expected Evidence append allowed under SEVSTACK_AGENT=1, got %v", err)
	}
	agentClaim := Claim{
		ID:          "c-agent-allowed",
		Type:        ClaimTypeFact,
		Statement:   "agent recorded fact claim",
		EvidenceIDs: []string{"ev-agent-allowed"},
		CreatedAt:   now,
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: now, Claim: &agentClaim}); err != nil {
		t.Fatalf("expected Claim append allowed under SEVSTACK_AGENT=1, got %v", err)
	}
	humanGate := makeValidHumanGate("gate-human", "kubectl apply -f prod.yaml", now)
	if err := SignGateDecision(&humanGate, kp.KeyID, priv); err == nil {
		t.Fatal("expected SignGateDecision blocked when SEVSTACK_AGENT=1")
	}
	if _, err := RecordSignedGateDecision(ledgerPath, humanGate, kp.KeyID, priv, now); err == nil {
		t.Fatal("expected RecordSignedGateDecision blocked when SEVSTACK_AGENT=1")
	}
	if err := RecordGateDecision(ledgerPath, humanGate, now); err == nil {
		t.Fatal("expected RecordGateDecision blocked when SEVSTACK_AGENT=1")
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeGate, Timestamp: now, Gate: &humanGate}); err == nil {
		t.Fatal("expected AppendLedgerEntry(EntryTypeGate) blocked when SEVSTACK_AGENT=1")
	}

	// 3. Forged unsigned gate ("approver": "alice") fails when trusted registry or strict mode is active.
	t.Setenv(EnvAgentGuard, "")
	forged := makeValidHumanGate("gate-forged", "kubectl apply -f prod.yaml", now)
	if err := RecordGateDecision(ledgerPath, forged, now); err != nil {
		t.Fatalf("record unsigned gate: %v", err)
	}
	if err := VerifyApprovedGate(ledgerPath, "gate-forged", reg); err == nil {
		t.Fatal("expected forged unsigned gate to fail when ApproverRegistry is configured")
	}
	if err := VerifyApprovedGateStrict(ledgerPath, "gate-forged", nil, true); err == nil {
		t.Fatal("expected VerifyApprovedGateStrict to fail when requireSigned=true and registry=nil")
	}

	// 4. Approved gate superseded by a subsequent rejection for the same action must fail.
	rejected := makeValidHumanGate("gate-reject", "kubectl apply -f prod.yaml", now.Add(time.Minute))
	rejected.Status = GateStatusRejected
	rejected.Rationale = "Found regression in staging metrics; aborting rollout."
	if err := RecordGateDecision(ledgerPath, rejected, now.Add(time.Minute)); err != nil {
		t.Fatalf("record rejection: %v", err)
	}
	if err := VerifyApprovedGate(ledgerPath, "gate-forged", nil); err == nil {
		t.Fatal("expected approved gate superseded by later rejection to fail VerifyApprovedGate")
	}
}

func TestLedgerTipHashMismatchRejected(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")

	ev := Evidence{ID: "ev-1", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 300, Summary: "ok"}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev}); err != nil {
		t.Fatal(err)
	}

	g := makeValidHumanGate("gate-bad-tip", "kubectl apply -f x.yaml", now)
	g.LedgerTipHash = "deadbeef00000000000000000000000000000000000000000000000000000000"
	if err := RecordGateDecision(ledgerPath, g, now); !errors.Is(err, ErrLedgerIntegrity) {
		t.Fatalf("expected ErrLedgerIntegrity on stale ledger_tip_hash, got %v", err)
	}
}

func TestHashAndSignature_CoverOptionalFieldsTampering(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "ledger.jsonl")
	reg, kp, priv := makeValidRegistryAndKey(t, "alice-opt", "Alice")

	ev := Evidence{ID: "ev-1", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 300, Summary: "ok"}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{
		Type:      EntryTypeEvidence,
		Timestamp: now,
		ActorID:   "prom-watcher",
		ActorKind: ActorKindSystem,
		Evidence:  &ev,
	}); err != nil {
		t.Fatal(err)
	}
	c1 := Claim{ID: "c-1", Type: ClaimTypeFact, Statement: "initial fact", EvidenceIDs: []string{"ev-1"}, CreatedAt: now}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: now, Claim: &c1}); err != nil {
		t.Fatal(err)
	}
	c2 := Claim{ID: "c-2", Type: ClaimTypeFact, Statement: "updated fact", EvidenceIDs: []string{"ev-1"}, SupersedesID: "c-1", CreatedAt: now}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: now, Claim: &c2}); err != nil {
		t.Fatal(err)
	}

	g := makeValidHumanGate("gate-opt", "kubectl rollout undo deploy/api", now)
	g.ActorID = "alice@example.com"
	signed, err := RecordSignedGateDecision(ledgerPath, g, kp.KeyID, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyLedgerIntegrity(ledgerPath); err != nil {
		t.Fatalf("expected clean ledger integrity, got %v", err)
	}

	rawLines := readRawLines(t, ledgerPath)

	// 1. Tampering with LedgerEntry.ActorID or ActorKind breaks hash chain.
	tamperActor := filepath.Join(dir, "tamper-actor.jsonl")
	m1 := append([]string(nil), rawLines...)
	m1[0] = strings.Replace(m1[0], `"prom-watcher"`, `"spoofed-actor"`, 1)
	writeRawLines(t, tamperActor, m1)
	if err := VerifyLedgerIntegrity(tamperActor); !errors.Is(err, ErrLedgerIntegrity) {
		t.Fatalf("expected ErrLedgerIntegrity when LedgerEntry.ActorID tampered, got %v", err)
	}

	tamperActorKind := filepath.Join(dir, "tamper-actor-kind.jsonl")
	m1b := append([]string(nil), rawLines...)
	m1b[0] = strings.Replace(m1b[0], `"system"`, `"human"`, 1)
	writeRawLines(t, tamperActorKind, m1b)
	if err := VerifyLedgerIntegrity(tamperActorKind); !errors.Is(err, ErrLedgerIntegrity) {
		t.Fatalf("expected ErrLedgerIntegrity when LedgerEntry.ActorKind tampered, got %v", err)
	}

	// 2. Tampering with Claim.SupersedesID breaks hash chain.
	tamperSup := filepath.Join(dir, "tamper-supersedes.jsonl")
	m2 := append([]string(nil), rawLines...)
	m2[2] = strings.Replace(m2[2], `"supersedes_id":"c-1"`, `"supersedes_id":"c-999"`, 1)
	writeRawLines(t, tamperSup, m2)
	if err := VerifyLedgerIntegrity(tamperSup); !errors.Is(err, ErrLedgerIntegrity) {
		t.Fatalf("expected ErrLedgerIntegrity when Claim.SupersedesID tampered, got %v", err)
	}

	// 3. Tampering with GateDecision.ActorID breaks both hash chain and Ed25519 signature.
	tamperGateActor := filepath.Join(dir, "tamper-gate-actor.jsonl")
	m3 := append([]string(nil), rawLines...)
	m3[3] = strings.Replace(m3[3], `"alice@example.com"`, `"mallory@example.com"`, 1)
	writeRawLines(t, tamperGateActor, m3)
	if err := VerifyLedgerIntegrity(tamperGateActor); !errors.Is(err, ErrLedgerIntegrity) {
		t.Fatalf("expected ErrLedgerIntegrity when GateDecision.ActorID tampered, got %v", err)
	}

	tamperedSigGate := signed
	tamperedSigGate.ActorID = "mallory@example.com"
	if err := VerifyGateSignature(tamperedSigGate, reg); err == nil {
		t.Fatal("expected VerifyGateSignature to reject modified GateDecision.ActorID")
	}
}

func readRawLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func writeRawLines(t *testing.T, path string, lines []string) {
	t.Helper()
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
