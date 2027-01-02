package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProjectGraph_NormalDerivationAndByteDeterminism(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")
	reg, kp, priv := makeValidRegistryAndKey(t, "alice-key", "Alice SRE")

	ev1 := Evidence{
		ID:          "ev-1",
		Source:      "prometheus",
		CollectedAt: now.Add(-60 * time.Second),
		Method:      "promql",
		TTLSeconds:  300,
		Summary:     "5xx rate spiked to 8%",
	}
	ev2 := Evidence{
		ID:          "ev-2",
		Source:      "prometheus",
		CollectedAt: now.Add(-20 * time.Second),
		Method:      "promql",
		TTLSeconds:  300,
		Summary:     "5xx rate returned to 0.02%",
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{
		Type:      EntryTypeEvidence,
		Timestamp: now.Add(-60 * time.Second),
		ActorID:   "prom-watcher",
		ActorKind: ActorKindSystem,
		Evidence:  &ev1,
	}); err != nil {
		t.Fatalf("append ev1: %v", err)
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{
		Type:      EntryTypeEvidence,
		Timestamp: now.Add(-20 * time.Second),
		ActorID:   "oncall-agent",
		ActorKind: ActorKindAgent,
		Evidence:  &ev2,
	}); err != nil {
		t.Fatalf("append ev2: %v", err)
	}

	c1 := Claim{
		ID:          "c-1",
		Type:        ClaimTypeFact,
		Statement:   "Deploy v2.1 triggered 5xx spike",
		EvidenceIDs: []string{"ev-1"},
		CreatedAt:   now.Add(-50 * time.Second),
	}
	c2 := Claim{
		ID:          "c-2",
		Type:        ClaimTypeRecovery,
		Statement:   "Rollback restored 5xx below 0.1%",
		EvidenceIDs: []string{"ev-2"},
		CreatedAt:   now.Add(-10 * time.Second),
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: c1.CreatedAt, Claim: &c1}); err != nil {
		t.Fatalf("append c1: %v", err)
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Timestamp: c2.CreatedAt, Claim: &c2}); err != nil {
		t.Fatalf("append c2: %v", err)
	}

	gDec := makeValidHumanGate("gate-1", "kubectl rollout undo deploy/checkout", now.Add(-30*time.Second))
	gDec.ActorID = "alice@example.com"
	if _, err := RecordSignedGateDecision(ledgerPath, gDec, kp.KeyID, priv, now.Add(-30*time.Second)); err != nil {
		t.Fatalf("RecordSignedGateDecision: %v", err)
	}

	state, err := LoadCaseState(ledgerPath)
	if err != nil {
		t.Fatalf("LoadCaseState: %v", err)
	}
	state.ContextPack = &ContextPack{
		CaseID:  "inc-42",
		Mode:    ModeIncident,
		Service: "checkout-api",
		SLO: SLO{
			Service:                 "checkout-api",
			Objective:               99.9,
			ErrorBudgetRemainingPct: 45,
			BurnRate1h:              3.2,
		},
		Autonomy: AutonomyPolicy{RequiresHumanGate: true},
	}

	opts := VerifyCloseOptions{Approvers: reg, RequireSignedGates: true}
	g1 := ProjectGraphWithOptions(state, nil, now, opts)
	g2 := ProjectGraphWithOptions(state, nil, now, opts)

	if g1.GraphVersion != GraphSchemaVersion {
		t.Fatalf("graph_version = %d, want %d", g1.GraphVersion, GraphSchemaVersion)
	}
	if g1.Summary.Status != GraphStatusHealthy {
		t.Fatalf("expected healthy graph summary, got status=%q findings=%v", g1.Summary.Status, g1.Summary.UnresolvedFindings)
	}

	// Deterministic byte-identical JSON & NDJSON across runs.
	raw1, err := json.Marshal(g1)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := json.Marshal(g2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("expected byte-identical JSON across runs:\n%s\nvs\n%s", raw1, raw2)
	}

	nd1, err := EncodeGraphNDJSON(g1)
	if err != nil {
		t.Fatal(err)
	}
	nd2, err := EncodeGraphNDJSON(g2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(nd1, nd2) {
		t.Fatal("expected byte-identical NDJSON across runs")
	}

	// Verify expected namespaced nodes exist.
	nodes := indexGraphNodes(g1)
	for _, wantID := range []string{
		"claim:c-1",
		"claim:c-2",
		"evidence:ev-1",
		"evidence:ev-2",
		"gate:gate-1",
		"action:kubectl rollout undo deploy/checkout",
		"actor:alice@example.com",
		"actor:prom-watcher",
		"actor:oncall-agent",
		"service:checkout-api",
		"slo:checkout-api",
	} {
		if _, ok := nodes[wantID]; !ok {
			t.Errorf("missing expected node %q", wantID)
		}
	}

	// Verified signed human approver has identity_verified=true, self_reported=false.
	aliceNode := nodes["actor:alice@example.com"]
	if !boolAttr(aliceNode.Attrs, "identity_verified") || boolAttr(aliceNode.Attrs, "self_reported") {
		t.Fatalf("expected verified actor alice@example.com, got attrs=%v", aliceNode.Attrs)
	}
	// Self-reported entry actor has self_reported=true, identity_verified=false.
	agentNode := nodes["actor:oncall-agent"]
	if !boolAttr(agentNode.Attrs, "self_reported") || boolAttr(agentNode.Attrs, "identity_verified") {
		t.Fatalf("expected self-reported actor oncall-agent, got attrs=%v", agentNode.Attrs)
	}

	// Verify fixed edge directions.
	wantEdges := []GraphEdge{
		{Type: EdgeTypeSupports, From: "evidence:ev-1", To: "claim:c-1"},
		{Type: EdgeTypeSupports, From: "evidence:ev-2", To: "claim:c-2"},
		{Type: EdgeTypeDecidedBy, From: "gate:gate-1", To: "actor:alice@example.com"},
		{Type: EdgeTypeApproves, From: "gate:gate-1", To: "action:kubectl rollout undo deploy/checkout"},
		{Type: EdgeTypeAbout, From: "claim:c-1", To: "service:checkout-api"},
		{Type: EdgeTypeAffects, From: "action:kubectl rollout undo deploy/checkout", To: "service:checkout-api"},
		{Type: EdgeTypeCollectedFrom, From: "evidence:ev-1", To: "service:checkout-api"},
	}
	for _, want := range wantEdges {
		if !hasEdge(g1.Edges, want.Type, want.From, want.To) {
			t.Errorf("missing expected edge %s: %s -> %s", want.Type, want.From, want.To)
		}
	}

	// VerifyClose passes cleanly.
	closeRes := VerifyCloseWithOptions(state, now, opts)
	if !closeRes.Passed {
		t.Fatalf("expected VerifyCloseWithOptions passed, violations=%v", closeRes.Violations)
	}
}

func TestProjectGraph_DanglingReferencesPreservedAndFailVerifyClose(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	state := CaseState{
		Evidences: map[string]Evidence{},
		Claims: []Claim{
			{
				ID:           "c-1",
				Type:         ClaimTypeFact,
				Statement:    "Error spike confirmed",
				EvidenceIDs:  []string{"ev-missing"},
				SupersedesID: "c-missing",
			},
		},
	}

	g := ProjectGraph(state, nil, now)
	nodes := indexGraphNodes(g)

	evNode, ok := nodes["evidence:ev-missing"]
	if !ok || !boolAttr(evNode.Attrs, "missing") {
		t.Fatalf("expected dangling evidence node with missing=true, got %+v", evNode)
	}
	supNode, ok := nodes["claim:c-missing"]
	if !ok || !boolAttr(supNode.Attrs, "missing") {
		t.Fatalf("expected dangling claim node with missing=true, got %+v", supNode)
	}
	if !hasEdge(g.Edges, EdgeTypeSupports, "evidence:ev-missing", "claim:c-1") {
		t.Fatal("expected supports edge from dangling evidence to claim")
	}
	if !hasEdge(g.Edges, EdgeTypeSupersedes, "claim:c-1", "claim:c-missing") {
		t.Fatal("expected supersedes edge from claim to dangling superseded claim")
	}
	if len(g.Summary.DanglingRefs) != 2 {
		t.Fatalf("expected 2 dangling refs in summary, got %v", g.Summary.DanglingRefs)
	}
	if g.Summary.Status != GraphStatusViolations {
		t.Fatalf("expected violations status, got %q", g.Summary.Status)
	}

	closeRes := VerifyClose(state, now)
	if closeRes.Passed {
		t.Fatal("expected VerifyClose to fail on dangling references")
	}
	joined := strings.Join(closeRes.Violations, "\n")
	if !strings.Contains(joined, "ev-missing") || !strings.Contains(joined, "c-missing") {
		t.Fatalf("expected violations mentioning ev-missing and c-missing, got %v", closeRes.Violations)
	}
}

func TestProjectGraph_DuplicateIDsPreservedAsConflicts(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ledgerPath := filepath.Join(t.TempDir(), "dup-ledger.jsonl")

	ev1 := Evidence{ID: "ev-1", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 300, Summary: "original-ev"}
	ev1Dup := Evidence{ID: "ev-1", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 300, Summary: "overwritten-ev"}
	c1 := Claim{ID: "c-1", Type: ClaimTypeFact, Statement: "original-claim", EvidenceIDs: []string{"ev-1"}}
	c1Dup := Claim{ID: "c-1", Type: ClaimTypeFact, Statement: "overwritten-claim", EvidenceIDs: []string{"ev-1"}}
	g1 := makeValidHumanGate("g-1", "deploy-api", now)
	g1Dup := makeValidHumanGate("g-1", "deploy-api", now)
	g1Dup.Rationale = "second duplicate gate decision with different rationale"

	entries := []LedgerEntry{
		{Seq: 1, Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev1},
		{Seq: 2, Type: EntryTypeEvidence, Timestamp: now, Evidence: &ev1Dup},
		{Seq: 3, Type: EntryTypeClaim, Timestamp: now, Claim: &c1},
		{Seq: 4, Type: EntryTypeClaim, Timestamp: now, Claim: &c1Dup},
		{Seq: 5, Type: EntryTypeGate, Timestamp: now, Gate: &g1},
		{Seq: 6, Type: EntryTypeGate, Timestamp: now, Gate: &g1Dup},
	}
	var lines []string
	prev := ""
	for i := range entries {
		entries[i].PrevHash = prev
		h, err := ComputeEntryHash(entries[i])
		if err != nil {
			t.Fatal(err)
		}
		entries[i].Hash = h
		prev = h
		b, _ := json.Marshal(entries[i])
		lines = append(lines, string(b))
	}
	writeRawLines(t, ledgerPath, lines)

	state, err := LoadCaseState(ledgerPath)
	if !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("expected ErrDuplicateID, got %v", err)
	}
	if state.Evidences["ev-1"].Summary != "original-ev" {
		t.Fatalf("expected original evidence preserved, got %q", state.Evidences["ev-1"].Summary)
	}

	g := ProjectGraph(state, nil, now)
	if len(g.Conflicts) != 3 {
		t.Fatalf("expected 3 duplicate-ID conflicts (evidence, claim, gate), got %+v", g.Conflicts)
	}
	nodes := indexGraphNodes(g)
	for _, nid := range []string{"evidence:ev-1", "claim:c-1", "gate:g-1"} {
		if !boolAttr(nodes[nid].Attrs, "conflicted") {
			t.Errorf("expected node %q conflicted=true, got attrs=%v", nid, nodes[nid].Attrs)
		}
	}
	if nodes["evidence:ev-1"].Label != "original-ev" {
		t.Fatalf("expected original evidence label preserved in graph, got %q", nodes["evidence:ev-1"].Label)
	}
	if g.Summary.Status != GraphStatusViolations || len(g.Summary.DuplicateIDs) != 3 {
		t.Fatalf("expected duplicate IDs in summary, got %+v", g.Summary)
	}

	closeRes := VerifyClose(state, now)
	if closeRes.Passed {
		t.Fatal("expected VerifyClose to fail on duplicate IDs")
	}
}

func TestProjectGraph_SupersedesChainCyclesAndSupersededDependencies(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("valid_linear_chain_passes", func(t *testing.T) {
		state := CaseState{
			Evidences: map[string]Evidence{
				"ev-stale": {ID: "ev-stale", Source: "prom", CollectedAt: now.Add(-15 * time.Minute), Method: "promql", TTLSeconds: 60, Summary: "old recovery"},
				"ev-fresh": {ID: "ev-fresh", Source: "prom", CollectedAt: now.Add(-10 * time.Second), Method: "promql", TTLSeconds: 300, Summary: "fresh recovery"},
			},
			Claims: []Claim{
				{ID: "c-1", Type: ClaimTypeRecovery, Statement: "initial recovery check", EvidenceIDs: []string{"ev-stale"}},
				{ID: "c-2", Type: ClaimTypeRecovery, Statement: "updated recovery check", EvidenceIDs: []string{"ev-fresh"}, SupersedesID: "c-1"},
			},
		}

		g := ProjectGraph(state, nil, now)
		nodes := indexGraphNodes(g)
		if !boolAttr(nodes["claim:c-1"].Attrs, "superseded") {
			t.Fatal("expected c-1 marked superseded=true")
		}
		if boolAttr(nodes["claim:c-2"].Attrs, "superseded") {
			t.Fatal("expected c-2 marked superseded=false")
		}
		if !hasEdge(g.Edges, EdgeTypeSupersedes, "claim:c-2", "claim:c-1") {
			t.Fatal("expected supersedes edge claim:c-2 -> claim:c-1")
		}
		if g.Summary.Status != GraphStatusHealthy {
			t.Fatalf("expected healthy summary for valid linear supersession, got %+v", g.Summary)
		}
		res := VerifyClose(state, now)
		if !res.Passed {
			t.Fatalf("expected VerifyClose pass on valid linear supersession, violations=%v", res.Violations)
		}
	})

	t.Run("supersedes_cycle_fails", func(t *testing.T) {
		state := CaseState{
			Evidences: map[string]Evidence{
				"ev-1": {ID: "ev-1", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 300, Summary: "ok"},
			},
			Claims: []Claim{
				{ID: "c-1", Type: ClaimTypeFact, Statement: "claim 1", EvidenceIDs: []string{"ev-1"}, SupersedesID: "c-2"},
				{ID: "c-2", Type: ClaimTypeFact, Statement: "claim 2", EvidenceIDs: []string{"ev-1"}, SupersedesID: "c-1"},
			},
		}
		g := ProjectGraph(state, nil, now)
		if len(g.Cycles) != 1 {
			t.Fatalf("expected 1 supersedes cycle, got %+v", g.Cycles)
		}
		if len(g.Summary.SupersedesCycles) != 1 {
			t.Fatalf("expected summary supersedes cycle, got %+v", g.Summary)
		}
		res := VerifyClose(state, now)
		if res.Passed {
			t.Fatal("expected VerifyClose to fail on supersedes cycle")
		}
	})

	t.Run("forked_superseded_claim_dependency_fails", func(t *testing.T) {
		state := CaseState{
			Evidences: map[string]Evidence{
				"ev-1": {ID: "ev-1", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 300, Summary: "ok"},
			},
			Claims: []Claim{
				{ID: "c-1", Type: ClaimTypeFact, Statement: "initial", EvidenceIDs: []string{"ev-1"}},
				{ID: "c-2", Type: ClaimTypeFact, Statement: "branch A", EvidenceIDs: []string{"ev-1"}, SupersedesID: "c-1"},
				{ID: "c-3", Type: ClaimTypeFact, Statement: "branch B also superseding c-1", EvidenceIDs: []string{"ev-1"}, SupersedesID: "c-1"},
			},
		}
		g := ProjectGraph(state, nil, now)
		if len(g.Summary.SupersededClaimIssues) == 0 {
			t.Fatalf("expected superseded claim issue for forked supersession, got %+v", g.Summary)
		}
		res := VerifyClose(state, now)
		if res.Passed {
			t.Fatal("expected VerifyClose to fail when multiple claims supersede the same claim")
		}
	})
}

func TestVerifyClose_RecoveryFreshVsStaleAndZeroClaims(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Zero claims -> fails.
	if res := VerifyClose(CaseState{Evidences: map[string]Evidence{}}, now); res.Passed {
		t.Fatal("expected VerifyClose to fail with zero claims")
	}

	// Recovery with only stale evidence -> fails.
	staleState := CaseState{
		Evidences: map[string]Evidence{
			"ev-old": {ID: "ev-old", Source: "prom", CollectedAt: now.Add(-10 * time.Minute), Method: "promql", TTLSeconds: 60, Summary: "old"},
		},
		Claims: []Claim{
			{ID: "c-rec", Type: ClaimTypeRecovery, Statement: "recovered", EvidenceIDs: []string{"ev-old"}},
		},
	}
	if res := VerifyClose(staleState, now); res.Passed {
		t.Fatal("expected VerifyClose to fail when recovery claim only has stale evidence")
	}

	// Recovery with fresh evidence -> passes.
	freshState := CaseState{
		Evidences: map[string]Evidence{
			"ev-new": {ID: "ev-new", Source: "prom", CollectedAt: now.Add(-20 * time.Second), Method: "promql", TTLSeconds: 300, Summary: "fresh"},
		},
		Claims: []Claim{
			{ID: "c-rec", Type: ClaimTypeRecovery, Statement: "recovered", EvidenceIDs: []string{"ev-new"}},
		},
	}
	if res := VerifyClose(freshState, now); !res.Passed {
		t.Fatalf("expected VerifyClose to pass with fresh recovery evidence, got violations=%v", res.Violations)
	}
}

func TestBackwardCompatibility_LegacyUnchainedLedger(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	legacyPath := filepath.Join(t.TempDir(), "legacy-ledger.jsonl")

	// Pure legacy JSONL: no hash, no prev_hash, no actor_id, no actor_kind, no supersedes_id.
	legacyLines := []string{
		`{"seq":1,"type":"evidence","timestamp":"2026-04-01T11:58:00Z","evidence":{"id":"ev-1","source":"prometheus","collected_at":"2026-04-01T11:58:00Z","method":"promql","ttl_seconds":300,"summary":"5xx normal"}}`,
		`{"seq":2,"type":"claim","timestamp":"2026-04-01T11:59:00Z","claim":{"id":"c-1","type":"recovery","statement":"Service recovered","evidence_ids":["ev-1"],"created_at":"2026-04-01T11:59:00Z"}}`,
		`{"seq":3,"type":"gate","timestamp":"2026-04-01T11:59:30Z","gate":{"id":"g-1","action":"kubectl rollout undo deploy/api","blast_radius":"low","reversibility":"reversible","error_budget_remaining_pct":80,"status":"approved","ack_items":[],"rationale":"Verified healthy canary metrics in staging before rollback.","approver":"legacy-sre","decided_at":"2026-04-01T11:59:30Z"}}`,
	}
	writeRawLines(t, legacyPath, legacyLines)

	// LoadCaseState succeeds cleanly in legacy-unchained mode.
	state, err := LoadCaseState(legacyPath)
	if err != nil {
		t.Fatalf("expected legacy ledger to load cleanly, got: %v", err)
	}
	if !state.LegacyUnchained {
		t.Fatal("expected state.LegacyUnchained == true")
	}

	// Graph projection succeeds and explicitly marks self-reported actor unverified.
	g := ProjectGraph(state, nil, now)
	if g.Summary.Status != GraphStatusHealthy || !g.Summary.LegacyUnchained {
		t.Fatalf("expected healthy legacy graph, got %+v", g.Summary)
	}
	nodes := indexGraphNodes(g)
	actorNode := nodes["actor:legacy-sre"]
	if actorNode.Attrs["kind"] != ActorKindUnknown || !boolAttr(actorNode.Attrs, "self_reported") || boolAttr(actorNode.Attrs, "identity_verified") {
		t.Fatalf("expected legacy actor kind=unknown self_reported=true identity_verified=false, got %+v", actorNode.Attrs)
	}

	// VerifyClose passes on valid legacy ledger.
	closeRes := VerifyClose(state, now)
	if !closeRes.Passed {
		t.Fatalf("expected VerifyClose to pass on valid legacy ledger, violations=%v", closeRes.Violations)
	}

	// Strict integrity check & hook gate verification still reject unchained ledgers.
	if err := VerifyLedgerIntegrity(legacyPath); !errors.Is(err, ErrLedgerIntegrity) {
		t.Fatalf("expected VerifyLedgerIntegrity to reject unchained ledger, got %v", err)
	}
	if err := VerifyApprovedGate(legacyPath, "g-1", nil); !errors.Is(err, ErrLedgerIntegrity) {
		t.Fatalf("expected VerifyApprovedGate to reject unchained ledger, got %v", err)
	}
}

func TestValidation_OptionalActorKindAndSelfSupersede(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ledgerPath := filepath.Join(t.TempDir(), "val-ledger.jsonl")

	// Valid optional actor_kind values on LedgerEntry.
	for _, kind := range []string{"", ActorKindHuman, ActorKindAgent, ActorKindSystem} {
		if err := ValidateActorKind(kind); err != nil {
			t.Errorf("expected actor_kind %q valid, got %v", kind, err)
		}
	}
	// Invalid actor_kind values rejected.
	for _, bad := range []string{"unknown", "bot", "robot", "admin"} {
		if err := ValidateActorKind(bad); err == nil {
			t.Errorf("expected actor_kind %q rejected", bad)
		}
		ev := Evidence{ID: "ev-" + bad, Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 60, Summary: "ok"}
		if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeEvidence, ActorKind: bad, Evidence: &ev}); err == nil {
			t.Errorf("expected AppendLedgerEntry to reject invalid actor_kind %q", bad)
		}
	}

	// Non-human actor_kind ("agent", "system") rejected on GateDecision.
	for _, nonHuman := range []string{ActorKindAgent, ActorKindSystem} {
		g := makeValidHumanGate("g-"+nonHuman, "deploy", now)
		g.ActorKind = nonHuman
		if err := ValidateGateDecision(g); err == nil {
			t.Errorf("expected ValidateGateDecision to reject actor_kind=%q", nonHuman)
		}
	}

	// Self-supersede rejected in ValidateClaim and AppendLedgerEntry.
	selfClaim := Claim{
		ID:                     "c-self",
		Type:                   ClaimTypeHypothesis,
		Statement:              "self loop",
		FalsificationCondition: "if latency drops",
		SupersedesID:           "c-self",
	}
	if err := ValidateClaim(selfClaim); err == nil {
		t.Fatal("expected ValidateClaim to reject self-supersede")
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Type: EntryTypeClaim, Claim: &selfClaim}); err == nil {
		t.Fatal("expected AppendLedgerEntry to reject self-supersede")
	}
}

func TestQuerySubgraph_BoundedBFSAndTruncation(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	state := CaseState{
		Evidences: map[string]Evidence{
			"ev-1": {ID: "ev-1", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 300, Summary: "e1"},
			"ev-2": {ID: "ev-2", Source: "prom", CollectedAt: now, Method: "promql", TTLSeconds: 300, Summary: "e2"},
		},
		Claims: []Claim{
			{ID: "c-1", Type: ClaimTypeFact, Statement: "s1", EvidenceIDs: []string{"ev-1"}},
			{ID: "c-2", Type: ClaimTypeFact, Statement: "s2", EvidenceIDs: []string{"ev-2"}, SupersedesID: "c-1"},
		},
		Gates: []GateDecision{
			makeValidHumanGate("g-1", "rollback", now),
		},
	}

	g := ProjectGraph(state, nil, now)

	// Depth 1 from claim:c-2 reaches claim:c-1 and evidence:ev-2 (not evidence:ev-1 which is depth 2).
	sub1, err := QuerySubgraph(g, "claim:c-2", 1, 50, 100)
	if err != nil {
		t.Fatalf("QuerySubgraph depth=1: %v", err)
	}
	if sub1.Truncated {
		t.Fatal("expected non-truncated subgraph for depth=1")
	}
	if len(sub1.Nodes) != 3 {
		t.Fatalf("expected 3 nodes at depth=1 (claim:c-2, claim:c-1, evidence:ev-2), got %+v", sub1.Nodes)
	}

	// Depth 2 from claim:c-2 reaches evidence:ev-1 too.
	sub2, err := QuerySubgraph(g, "claim:c-2", 2, 50, 100)
	if err != nil {
		t.Fatalf("QuerySubgraph depth=2: %v", err)
	}
	if len(sub2.Nodes) != 4 {
		t.Fatalf("expected 4 nodes at depth=2, got %+v", sub2.Nodes)
	}

	// Truncation cap enforced when maxNodes=2.
	subCap, err := QuerySubgraph(g, "claim:c-2", 2, 2, 100)
	if err != nil {
		t.Fatalf("QuerySubgraph capped: %v", err)
	}
	if !subCap.Truncated || len(subCap.Nodes) != 2 {
		t.Fatalf("expected truncated=true and 2 nodes, got truncated=%v len=%d", subCap.Truncated, len(subCap.Nodes))
	}

	// Unknown node returns error.
	if _, err := QuerySubgraph(g, "claim:does-not-exist", 2, 50, 100); err == nil {
		t.Fatal("expected error for unknown query node")
	}

	// FormatGraphSummary includes status & counts.
	summaryText := FormatGraphSummary(g)
	if !strings.Contains(summaryText, "STATUS=HEALTHY") || !strings.Contains(summaryText, "Findings: none") {
		t.Fatalf("unexpected summary text:\n%s", summaryText)
	}
}

func indexGraphNodes(g Graph) map[string]GraphNode {
	out := make(map[string]GraphNode, len(g.Nodes))
	for _, n := range g.Nodes {
		out[n.ID] = n
	}
	return out
}

func hasEdge(edges []GraphEdge, typ, from, to string) bool {
	for _, e := range edges {
		if e.Type == typ && e.From == from && e.To == to {
			return true
		}
	}
	return false
}
