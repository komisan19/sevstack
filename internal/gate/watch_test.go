package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPollLiveStatus_PrometheusHealthyAndCriticalBurn(t *testing.T) {
	now := time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC)
	var fastBurn atomic.Bool

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query().Get("query")
		val := "0"
		switch q {
		case "q_good_1h":
			if fastBurn.Load() {
				val = "0.980" // 2% error vs 0.1% budget => 20x burn
			} else {
				val = "0.9998" // 0.02% error => 0.2x burn
			}
		case "q_good_6h":
			val = "0.9997" // 0.3x burn
		case "q_good_28d":
			val = "0.9998" // 0.02% error vs 0.1% budget => 80% budget remaining
		case "q_valid_rate":
			val = "52.4"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1735718400,%q]}]}}`, val)
	}))
	defer promSrv.Close()

	u, _ := url.Parse(promSrv.URL)
	u.User = url.UserPassword("prom-user", "super-secret-pass")

	spec := SLO{
		Service:   "checkout-api",
		SpecRef:   "docs/checkout.md",
		CUJ:       "checkout submit",
		Objective: 99.9,
		Window:    "28d",
		Telemetry: &TelemetryConfig{
			Provider:   ProviderPrometheus,
			Endpoint:   u.String(),
			TTLSeconds: 180,
			Queries: TelemetryQueries{
				GoodRatio1h:     "q_good_1h",
				GoodRatio6h:     "q_good_6h",
				GoodRatioWindow: "q_good_28d",
				ValidEventsRate: "q_valid_rate",
			},
		},
	}

	healthy := PollLiveStatus(context.Background(), promSrv.Client(), spec, now)
	if healthy.Health != HealthHealthy || !healthy.Fresh || healthy.NeedsAgent {
		t.Fatalf("expected healthy live status without agent wake, got %+v", healthy)
	}
	if healthy.Autonomy.Level != AutonomyAuto {
		t.Fatalf("expected auto autonomy when healthy, got %+v", healthy.Autonomy)
	}
	if strings.Contains(healthy.Source, "super-secret-pass") || strings.Contains(healthy.Source, "prom-user") {
		t.Fatalf("expected credentials stripped from source URL, got %q", healthy.Source)
	}
	if healthy.SLO.ErrorBudgetRemainingPct < 79.9 || healthy.SLO.ErrorBudgetRemainingPct > 80.1 {
		t.Fatalf("expected ~80%% error budget remaining, got %v", healthy.SLO.ErrorBudgetRemainingPct)
	}

	fastBurn.Store(true)
	critical := PollLiveStatus(context.Background(), promSrv.Client(), spec, now)
	if critical.Health != HealthCritical || !critical.NeedsAgent {
		t.Fatalf("expected critical fast-burn status waking agent, got %+v", critical)
	}
	if critical.RecommendedSkill != "/sevstack:incident" {
		t.Fatalf("expected /sevstack:incident recommendation on fast burn, got %q", critical.RecommendedSkill)
	}
	if critical.Autonomy.Level != AutonomyFreeze {
		t.Fatalf("expected freeze autonomy on critical burn, got %+v", critical.Autonomy)
	}
}

func TestPollLiveStatus_AbsentAndZeroValidEventsAreBlind(t *testing.T) {
	now := time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC)
	var zeroTraffic atomic.Bool

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !zeroTraffic.Load() {
			// Empty vector = absent() series
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
			return
		}
		q := r.URL.Query().Get("query")
		val := "0.9999"
		if q == "q_valid" {
			val = "0"
		}
		_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1735718400,%q]}]}}`, val)
	}))
	defer promSrv.Close()

	spec := SLO{
		Service:   "auth-api",
		Objective: 99.95,
		Telemetry: &TelemetryConfig{
			Provider: ProviderPrometheus,
			Endpoint: promSrv.URL,
			Queries: TelemetryQueries{
				GoodRatio1h:     "q_1h",
				GoodRatioWindow: "q_win",
				ValidEventsRate: "q_valid",
			},
		},
	}

	absentStatus := PollLiveStatus(context.Background(), promSrv.Client(), spec, now)
	if absentStatus.Health != HealthBlind || !absentStatus.NeedsAgent {
		t.Fatalf("expected absent series to be blind and wake agent, got %+v", absentStatus)
	}
	if absentStatus.Autonomy.Level != AutonomyHumanGate || !absentStatus.Autonomy.ReadOnlyEnforced {
		t.Fatalf("expected human-gate with read-only on blind telemetry, got %+v", absentStatus.Autonomy)
	}
	if absentStatus.RecommendedSkill != "/sevstack:otel" {
		t.Fatalf("expected /sevstack:otel recommendation on absent metrics, got %q", absentStatus.RecommendedSkill)
	}

	zeroTraffic.Store(true)
	zeroStatus := PollLiveStatus(context.Background(), promSrv.Client(), spec, now)
	if zeroStatus.Health != HealthBlind || !zeroStatus.NeedsAgent {
		t.Fatalf("expected zero valid_events to be blind, got %+v", zeroStatus)
	}
}

func TestSynthesizeLiveContextPack_OverridesStaleSLOAndBlocksBlindRollout(t *testing.T) {
	now := time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC)

	jsonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"burn_rate_1h": 16.2, "burn_rate_6h": 4.0, "error_budget_remaining_pct": 12.5, "valid_events_rate": 100}`))
	}))
	defer jsonSrv.Close()

	// Stale pack input claims 99% budget remaining and 0.1x burn rate.
	rawInput := []byte(`{
		"case_id": "cr-live-1",
		"mode": "change-risk",
		"service": "payments",
		"slo": {"service": "payments", "objective": 99.9, "error_budget_remaining_pct": 99.0, "burn_rate_1h": 0.1},
		"signals": {"diff": "deploy v2.3.0"}
	}`)

	spec := SLO{
		Service:   "payments",
		Objective: 99.9,
		Telemetry: &TelemetryConfig{
			Provider: ProviderHTTPJSON,
			Endpoint: jsonSrv.URL,
		},
	}

	pack, live, err := SynthesizeLiveContextPack(context.Background(), jsonSrv.Client(), rawInput, spec, now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if live.Health != HealthCritical || pack.Autonomy.Level != AutonomyFreeze {
		t.Fatalf("expected live critical burn to enforce freeze, got live=%s autonomy=%+v", live.Health, pack.Autonomy)
	}

	// Unconfigured telemetry -> blind -> change-risk must require human-gate instead of auto.
	blindSpec := SLO{Service: "payments", Objective: 99.9}
	blindPack, blindLive, err := SynthesizeLiveContextPack(context.Background(), nil, rawInput, blindSpec, now)
	if err != nil {
		t.Fatalf("unexpected error on blind pack: %v", err)
	}
	if blindLive.Health != HealthBlind || blindPack.Autonomy.Level != AutonomyHumanGate || !blindPack.Autonomy.RequiresHumanGate {
		t.Fatalf("expected blind live pack to enforce human-gate, got live=%s autonomy=%+v", blindLive.Health, blindPack.Autonomy)
	}
}

func TestLiveMonitorAndWebUI_TransitionLedgerAndLiveEndpoint(t *testing.T) {
	now := time.Now().UTC()
	var degraded atomic.Bool

	jsonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if degraded.Load() {
			_, _ = w.Write([]byte(`{"burn_rate_1h": 8.0, "burn_rate_6h": 6.5, "error_budget_remaining_pct": 15.0, "valid_events_rate": 30}`))
			return
		}
		_, _ = w.Write([]byte(`{"burn_rate_1h": 0.4, "burn_rate_6h": 0.5, "error_budget_remaining_pct": 92.0, "valid_events_rate": 30}`))
	}))
	defer jsonSrv.Close()

	dir := t.TempDir()
	sloPath := filepath.Join(dir, "slo.json")
	ledgerPath := filepath.Join(dir, "ledger.jsonl")

	sloSpec := SLO{
		Service:   "search-api",
		SpecRef:   "docs/search-slo.md",
		CUJ:       "keyword search",
		Objective: 99.9,
		Window:    "28d",
		Telemetry: &TelemetryConfig{
			Provider: ProviderHTTPJSON,
			Endpoint: jsonSrv.URL,
		},
	}
	sloBytes, _ := json.Marshal(sloSpec)
	if err := os.WriteFile(sloPath, sloBytes, 0o600); err != nil {
		t.Fatalf("write slo.json: %v", err)
	}

	monitor := NewLiveMonitor(sloPath, "", ledgerPath, false, jsonSrv.Client())
	// Poll twice while healthy -> only 1 ledger entry should be written.
	s1 := monitor.PollOnce(context.Background(), now)
	s2 := monitor.PollOnce(context.Background(), now.Add(15*time.Second))
	if s1.Health != HealthHealthy || s2.Health != HealthHealthy {
		t.Fatalf("expected healthy polls, got %s and %s", s1.Health, s2.Health)
	}
	state, err := LoadCaseState(ledgerPath)
	if err != nil {
		t.Fatalf("load ledger: %v", err)
	}
	if len(state.Evidences) != 1 {
		t.Fatalf("expected 1 evidence entry without health transition, got %d", len(state.Evidences))
	}

	// Transition to degraded -> 2nd ledger entry recorded automatically.
	degraded.Store(true)
	s3 := monitor.PollOnce(context.Background(), now.Add(30*time.Second))
	if s3.Health != HealthDegraded || !s3.NeedsAgent {
		t.Fatalf("expected degraded health with needs_agent=true, got %+v", s3)
	}
	state2, err := LoadCaseState(ledgerPath)
	if err != nil {
		t.Fatalf("reload ledger: %v", err)
	}
	if len(state2.Evidences) != 2 {
		t.Fatalf("expected 2 evidence entries after health transition, got %d", len(state2.Evidences))
	}

	// Verify WebUI /api/live and /api/audit include live_status and reject POST.
	handler := NewAuditHandlerWithMonitor(ledgerPath, "", monitor)
	reqLive := httptest.NewRequest(http.MethodGet, "/api/live", nil)
	recLive := httptest.NewRecorder()
	handler.ServeHTTP(recLive, reqLive)
	if recLive.Code != http.StatusOK {
		t.Fatalf("GET /api/live status = %d, want 200", recLive.Code)
	}

	reqAudit := httptest.NewRequest(http.MethodGet, "/api/audit", nil)
	recAudit := httptest.NewRecorder()
	handler.ServeHTTP(recAudit, reqAudit)
	if recAudit.Code != http.StatusOK {
		t.Fatalf("GET /api/audit status = %d, want 200", recAudit.Code)
	}
	var snap AuditSnapshot
	if err := json.Unmarshal(recAudit.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode audit snapshot: %v", err)
	}
	if snap.LiveStatus == nil || snap.LiveStatus.Health != HealthDegraded || snap.LiveStatus.SpecRef != "docs/search-slo.md" {
		t.Fatalf("expected live_status in audit snapshot, got %+v", snap.LiveStatus)
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/api/live", nil)
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/live status = %d, want 405", recPost.Code)
	}
}
