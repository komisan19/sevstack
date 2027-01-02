package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/komisan19/sevstack/internal/gate"
)

func buildTestBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "sevstack-gate")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build sevstack-gate binary: %v\n%s", err, out)
	}
	return bin
}

func runCLI(t *testing.T, bin string, env []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("exec %v failed unexpectedly: %v", args, err)
		}
	}
	return stdout.String(), stderr.String(), exitCode
}

func TestCLIGraph_JSONNDJSONSummaryQueryAndLegacyCompat(t *testing.T) {
	bin := buildTestBinary(t)
	dir := t.TempDir()
	now := time.Now().UTC()

	ledgerPath := filepath.Join(dir, "ledger.jsonl")
	ev1 := gate.Evidence{ID: "ev-1", Source: "prometheus", CollectedAt: now.Add(-30 * time.Second), Method: "promql", TTLSeconds: 300, Summary: "5xx 0.01%"}
	ev2 := gate.Evidence{ID: "ev-2", Source: "prometheus", CollectedAt: now.Add(-15 * time.Second), Method: "promql", TTLSeconds: 300, Summary: "p99 120ms"}
	if err := gate.AppendLedgerEntry(ledgerPath, gate.LedgerEntry{Type: gate.EntryTypeEvidence, Timestamp: now, Evidence: &ev1}); err != nil {
		t.Fatal(err)
	}
	if err := gate.AppendLedgerEntry(ledgerPath, gate.LedgerEntry{Type: gate.EntryTypeEvidence, Timestamp: now, Evidence: &ev2}); err != nil {
		t.Fatal(err)
	}
	c1 := gate.Claim{ID: "c-1", Type: gate.ClaimTypeFact, Statement: "5xx nominal", EvidenceIDs: []string{"ev-1"}, CreatedAt: now}
	c2 := gate.Claim{ID: "c-2", Type: gate.ClaimTypeRecovery, Statement: "latency nominal", EvidenceIDs: []string{"ev-2"}, SupersedesID: "c-1", CreatedAt: now}
	if err := gate.AppendLedgerEntry(ledgerPath, gate.LedgerEntry{Type: gate.EntryTypeClaim, Timestamp: now, Claim: &c1}); err != nil {
		t.Fatal(err)
	}
	if err := gate.AppendLedgerEntry(ledgerPath, gate.LedgerEntry{Type: gate.EntryTypeClaim, Timestamp: now, Claim: &c2}); err != nil {
		t.Fatal(err)
	}

	sloPath := filepath.Join(dir, "slo.json")
	sloJSON := `{"service":"checkout-api","objective":99.9,"error_budget_remaining_pct":80,"burn_rate_1h":0.5,"burn_rate_6h":0.4}`
	if err := os.WriteFile(sloPath, []byte(sloJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. -format json (deterministic across two invocations)
	jsonOut1, stderr1, code1 := runCLI(t, bin, nil, "graph", "-ledger", ledgerPath, "-slo", sloPath, "-format", "json")
	if code1 != 0 {
		t.Fatalf("graph -format json failed (code %d): %s", code1, stderr1)
	}
	jsonOut2, _, code2 := runCLI(t, bin, nil, "graph", "-ledger", ledgerPath, "-slo", sloPath, "-format", "json")
	if code2 != 0 || jsonOut1 != jsonOut2 {
		t.Fatalf("expected deterministic identical JSON output across runs")
	}
	var parsed gate.Graph
	if err := json.Unmarshal([]byte(jsonOut1), &parsed); err != nil {
		t.Fatalf("unmarshal graph JSON: %v", err)
	}
	if parsed.GraphVersion != gate.GraphSchemaVersion || parsed.Summary.Status != gate.GraphStatusHealthy {
		t.Fatalf("unexpected graph JSON: version=%d summary=%+v", parsed.GraphVersion, parsed.Summary)
	}

	// 2. -format ndjson
	ndOut, stderrND, codeND := runCLI(t, bin, nil, "graph", "-ledger", ledgerPath, "-slo", sloPath, "-format", "ndjson")
	if codeND != 0 {
		t.Fatalf("graph -format ndjson failed (code %d): %s", codeND, stderrND)
	}
	lines := strings.Split(strings.TrimSpace(ndOut), "\n")
	if len(lines) < 5 {
		t.Fatalf("expected multiple NDJSON records, got %d", len(lines))
	}
	var metaRec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &metaRec); err != nil {
		t.Fatalf("parse NDJSON first line: %v", err)
	}
	if metaRec["record_type"] != "meta" {
		t.Fatalf("expected first NDJSON record_type=meta, got %v", metaRec["record_type"])
	}

	// 3. -summary
	sumOut, stderrSum, codeSum := runCLI(t, bin, nil, "graph", "-ledger", ledgerPath, "-slo", sloPath, "-summary")
	if codeSum != 0 {
		t.Fatalf("graph -summary failed (code %d): %s", codeSum, stderrSum)
	}
	if !strings.Contains(sumOut, "STATUS=HEALTHY") || !strings.Contains(sumOut, "claims=2") {
		t.Fatalf("unexpected summary output:\n%s", sumOut)
	}

	// 4. -query claim:c-2 -depth 2 and truncation cap
	qOut, stderrQ, codeQ := runCLI(t, bin, nil, "graph", "-ledger", ledgerPath, "-query", "claim:c-2", "-depth", "2")
	if codeQ != 0 {
		t.Fatalf("graph -query failed (code %d): %s", codeQ, stderrQ)
	}
	var sub gate.SubgraphResult
	if err := json.Unmarshal([]byte(qOut), &sub); err != nil {
		t.Fatalf("unmarshal subgraph: %v", err)
	}
	if sub.StartNode != "claim:c-2" || sub.Depth != 2 || len(sub.Nodes) != 4 {
		t.Fatalf("unexpected subgraph: %+v", sub)
	}

	qCapOut, _, codeCap := runCLI(t, bin, nil, "graph", "-ledger", ledgerPath, "-query", "claim:c-2", "-depth", "2", "-max-nodes", "2")
	if codeCap != 0 {
		t.Fatalf("graph -query capped failed (code %d)", codeCap)
	}
	var subCap gate.SubgraphResult
	if err := json.Unmarshal([]byte(qCapOut), &subCap); err != nil {
		t.Fatal(err)
	}
	if !subCap.Truncated || len(subCap.Nodes) != 2 {
		t.Fatalf("expected truncated subgraph with 2 nodes, got %+v", subCap)
	}

	// 5. Unknown query node -> exit code 1; invalid format -> exit code 1
	_, _, codeMissing := runCLI(t, bin, nil, "graph", "-ledger", ledgerPath, "-query", "claim:nonexistent")
	if codeMissing != 1 {
		t.Fatalf("expected exit code 1 for unknown node, got %d", codeMissing)
	}
	_, _, codeBadFmt := runCLI(t, bin, nil, "graph", "-ledger", ledgerPath, "-format", "yaml")
	if codeBadFmt != 1 {
		t.Fatalf("expected exit code 1 for invalid format, got %d", codeBadFmt)
	}

	// 6. Legacy unchained ledger backward compatibility via CLI graph & verify-close
	legacyPath := filepath.Join(dir, "legacy.jsonl")
	ts := now.Add(-30 * time.Second).Format(time.RFC3339)
	legacyContent := strings.Join([]string{
		`{"seq":1,"type":"evidence","timestamp":"` + ts + `","evidence":{"id":"ev-leg","source":"prometheus","collected_at":"` + ts + `","method":"promql","ttl_seconds":300,"summary":"legacy ok"}}`,
		`{"seq":2,"type":"claim","timestamp":"` + ts + `","claim":{"id":"c-leg","type":"recovery","statement":"legacy recovered","evidence_ids":["ev-leg"],"created_at":"` + ts + `"}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(legacyPath, []byte(legacyContent), 0o600); err != nil {
		t.Fatal(err)
	}

	legGraphOut, legErr, legCode := runCLI(t, bin, nil, "graph", "-ledger", legacyPath, "-summary")
	if legCode != 0 || !strings.Contains(legGraphOut, "STATUS=HEALTHY") || !strings.Contains(legGraphOut, "legacy-unchained") {
		t.Fatalf("expected legacy CLI graph summary to succeed: code=%d stderr=%s out=%s", legCode, legErr, legGraphOut)
	}
	legCloseOut, legCloseErr, legCloseCode := runCLI(t, bin, nil, "verify-close", "-ledger", legacyPath)
	if legCloseCode != 0 || !strings.Contains(legCloseOut, `"passed": true`) {
		t.Fatalf("expected legacy CLI verify-close to pass: code=%d stderr=%s out=%s", legCloseCode, legCloseErr, legCloseOut)
	}
}
