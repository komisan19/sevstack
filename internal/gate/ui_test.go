package gate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditHandler_GETAndRejectPOST(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "ledger.jsonl")
	packPath := filepath.Join(dir, "pack.json")

	ev := Evidence{
		ID:          "ev-ui-1",
		Source:      "prometheus",
		CollectedAt: now.Add(-30 * time.Second),
		Method:      "promql",
		TTLSeconds:  300,
		Summary:     "error rate 0.01%",
	}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Seq: 1, Type: EntryTypeEvidence, Evidence: &ev}); err != nil {
		t.Fatalf("append evidence: %v", err)
	}
	claim := Claim{ID: "c-ui-1", Type: ClaimTypeFact, Statement: "error rate nominal", EvidenceIDs: []string{"ev-ui-1"}}
	if err := AppendLedgerEntry(ledgerPath, LedgerEntry{Seq: 2, Type: EntryTypeClaim, Claim: &claim}); err != nil {
		t.Fatalf("append claim: %v", err)
	}

	pack := ContextPack{
		CaseID:  "ui-case-1",
		Mode:    ModeIncident,
		Service: "checkout-api",
		SLO:     SLO{Service: "checkout-api", Objective: 99.9, ErrorBudgetRemainingPct: 80},
		Autonomy: AutonomyPolicy{
			Mode:  ModeIncident,
			Level: AutonomyAuto,
		},
	}
	packBytes, err := json.Marshal(pack)
	if err != nil {
		t.Fatalf("marshal pack: %v", err)
	}
	if err := os.WriteFile(packPath, packBytes, 0o600); err != nil {
		t.Fatalf("write pack: %v", err)
	}

	handler := NewAuditHandler(ledgerPath, packPath)

	// 1. GET / returns HTML
	reqHTML := httptest.NewRequest(http.MethodGet, "/", nil)
	recHTML := httptest.NewRecorder()
	handler.ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", recHTML.Code)
	}
	if !strings.Contains(recHTML.Body.String(), "sevstack-gate Audit Timeline") {
		t.Fatalf("GET / body missing expected title")
	}

	// 2. GET /api/audit returns JSON snapshot
	reqAPI := httptest.NewRequest(http.MethodGet, "/api/audit", nil)
	recAPI := httptest.NewRecorder()
	handler.ServeHTTP(recAPI, reqAPI)
	if recAPI.Code != http.StatusOK {
		t.Fatalf("GET /api/audit status = %d, want 200", recAPI.Code)
	}
	var snapshot AuditSnapshot
	if err := json.Unmarshal(recAPI.Body.Bytes(), &snapshot); err != nil {
		t.Fatalf("unmarshal audit snapshot: %v", err)
	}
	if !snapshot.CloseResult.Passed {
		t.Fatalf("expected close_result.passed=true, got violations=%v", snapshot.CloseResult.Violations)
	}
	if len(snapshot.Entries) != 2 {
		t.Fatalf("expected 2 timeline entries, got %d", len(snapshot.Entries))
	}
	if snapshot.ContextPack == nil || snapshot.ContextPack.Service != "checkout-api" {
		t.Fatalf("expected context_pack.service=checkout-api, got %+v", snapshot.ContextPack)
	}

	// 3. POST is rejected with 405 Method Not Allowed
	for _, target := range []string{"/", "/api/audit"} {
		reqPost := httptest.NewRequest(http.MethodPost, target, nil)
		recPost := httptest.NewRecorder()
		handler.ServeHTTP(recPost, reqPost)
		if recPost.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s status = %d, want 405", target, recPost.Code)
		}
	}
}
