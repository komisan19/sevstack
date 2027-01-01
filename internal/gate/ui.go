package gate

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const uiReadHeaderTimeout = 5 * time.Second

//go:embed ui.html
var uiHTML []byte

// AuditSnapshot is the read-only JSON payload served at GET /api/audit.
type AuditSnapshot struct {
	GeneratedAt time.Time               `json:"generated_at"`
	LiveStatus  *LiveStatus             `json:"live_status,omitempty"`
	ContextPack *ContextPack            `json:"context_pack,omitempty"`
	CloseResult CloseVerificationResult `json:"close_result"`
	Entries     []LedgerEntry           `json:"entries"`
}

// UIOptions configures the read-only real-time monitor and audit viewer server.
type UIOptions struct {
	Addr         string
	LedgerPath   string
	PackPath     string
	SLOPath      string
	PromOverride string
	PollInterval time.Duration
	HTTPClient   *http.Client
}

// LiveMonitor polls live telemetry in Go without LLM involvement and records
// health transitions to ledger.jsonl.
type LiveMonitor struct {
	sloPath      string
	promOverride string
	ledgerPath   string
	recordAll    bool
	client       *http.Client

	mu                 sync.RWMutex
	latest             *LiveStatus
	lastRecordedHealth string
}

// NewLiveMonitor creates a stateful Go poller for slo.json telemetry.
func NewLiveMonitor(sloPath, promOverride, ledgerPath string, recordAll bool, client *http.Client) *LiveMonitor {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &LiveMonitor{
		sloPath:      sloPath,
		promOverride: promOverride,
		ledgerPath:   ledgerPath,
		recordAll:    recordAll,
		client:       client,
	}
}

// PollOnce reloads slo.json, queries live telemetry, and records transitions to ledger.jsonl.
func (m *LiveMonitor) PollOnce(ctx context.Context, now time.Time) LiveStatus {
	spec, err := LoadSLOFile(m.sloPath)
	var status LiveStatus
	if err != nil {
		status = markBlindStatus(LiveStatus{
			Service:    "unknown",
			ObservedAt: now.UTC(),
			TTLSeconds: DefaultTTLSeconds,
			Source:     m.sloPath,
			Provider:   ProviderPrometheus,
		}, fmt.Sprintf("failed to load slo.json: %v", err), []string{"slo.json"})
	} else {
		if strings.TrimSpace(m.promOverride) != "" {
			if spec.Telemetry == nil {
				spec.Telemetry = &TelemetryConfig{}
			}
			spec.Telemetry.Endpoint = m.promOverride
		}
		status = PollLiveStatus(ctx, m.client, spec, now)
	}

	m.mu.Lock()
	cp := status
	m.latest = &cp
	shouldRecord := strings.TrimSpace(m.ledgerPath) != "" && (m.recordAll || status.Health != m.lastRecordedHealth)
	if shouldRecord {
		m.lastRecordedHealth = status.Health
	}
	m.mu.Unlock()

	if shouldRecord {
		_ = appendLiveEvidence(m.ledgerPath, status)
	}
	return status
}

// Latest returns the most recent cached LiveStatus, polling once if none exists yet.
func (m *LiveMonitor) Latest(ctx context.Context, now time.Time) LiveStatus {
	m.mu.RLock()
	cached := m.latest
	m.mu.RUnlock()
	if cached != nil {
		return *cached
	}
	return m.PollOnce(ctx, now)
}

// RunLoop polls continuously at interval until ctx is canceled.
func (m *LiveMonitor) RunLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Duration(DefaultPollSec) * time.Second
	}
	m.PollOnce(ctx, time.Now().UTC())
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case t := <-ticker.C:
			m.PollOnce(ctx, t.UTC())
		}
	}
}

func appendLiveEvidence(ledgerPath string, status LiveStatus) error {
	entries, err := loadLedgerEntriesAllowMissing(ledgerPath)
	if err != nil {
		return err
	}
	seq := len(entries) + 1
	ev := LiveStatusToEvidence(status)
	return AppendLedgerEntry(ledgerPath, LedgerEntry{
		Seq:       seq,
		Type:      EntryTypeEvidence,
		Timestamp: status.ObservedAt.UTC(),
		Evidence:  &ev,
	})
}

// NewAuditHandler returns a read-only HTTP handler for the audit viewer.
func NewAuditHandler(ledgerPath, packPath string) http.Handler {
	return NewAuditHandlerWithMonitor(ledgerPath, packPath, nil)
}

// NewAuditHandlerWithMonitor returns a read-only HTTP handler serving both audit ledger and live SLO telemetry.
func NewAuditHandlerWithMonitor(ledgerPath, packPath string, monitor *LiveMonitor) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(uiHTML)
	})
	mux.HandleFunc("/api/audit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		now := time.Now().UTC()
		snapshot, err := buildAuditSnapshot(r.Context(), ledgerPath, packPath, monitor, now)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeHTTPJSON(w, snapshot)
	})
	mux.HandleFunc("/api/live", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if monitor == nil {
			http.NotFound(w, r)
			return
		}
		now := time.Now().UTC()
		if r.URL.Query().Get("refresh") == "1" {
			writeHTTPJSON(w, monitor.PollOnce(r.Context(), now))
			return
		}
		writeHTTPJSON(w, monitor.Latest(r.Context(), now))
	})
	return mux
}

// ServeUI starts the read-only audit viewer HTTP server on addr.
func ServeUI(addr, ledgerPath, packPath string) error {
	return ServeUIWithOptions(context.Background(), UIOptions{
		Addr:       addr,
		LedgerPath: ledgerPath,
		PackPath:   packPath,
	})
}

// ServeUIWithOptions starts the read-only real-time monitor and audit viewer HTTP server.
func ServeUIWithOptions(ctx context.Context, opts UIOptions) error {
	var monitor *LiveMonitor
	if strings.TrimSpace(opts.SLOPath) != "" {
		interval := opts.PollInterval
		if interval <= 0 {
			interval = resolvePollIntervalFromSLO(opts.SLOPath)
		}
		monitor = NewLiveMonitor(opts.SLOPath, opts.PromOverride, opts.LedgerPath, false, opts.HTTPClient)
		go monitor.RunLoop(ctx, interval)
	}
	server := &http.Server{
		Addr:              opts.Addr,
		Handler:           NewAuditHandlerWithMonitor(opts.LedgerPath, opts.PackPath, monitor),
		ReadHeaderTimeout: uiReadHeaderTimeout,
	}
	return server.ListenAndServe()
}

func resolvePollIntervalFromSLO(sloPath string) time.Duration {
	if spec, err := LoadSLOFile(sloPath); err == nil && spec.Telemetry != nil && spec.Telemetry.PollIntervalSeconds > 0 {
		return time.Duration(spec.Telemetry.PollIntervalSeconds) * time.Second
	}
	return time.Duration(DefaultPollSec) * time.Second
}

func writeHTTPJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func buildAuditSnapshot(ctx context.Context, ledgerPath, packPath string, monitor *LiveMonitor, now time.Time) (AuditSnapshot, error) {
	var livePtr *LiveStatus
	if monitor != nil {
		live := monitor.Latest(ctx, now)
		livePtr = &live
	}

	var (
		entries []LedgerEntry
		err     error
	)
	if monitor != nil {
		entries, err = loadLedgerEntriesAllowMissing(ledgerPath)
	} else {
		entries, err = loadLedgerEntries(ledgerPath)
	}
	if err != nil {
		return AuditSnapshot{}, err
	}

	state := CaseState{Evidences: make(map[string]Evidence)}
	for _, entry := range entries {
		applyLedgerEntry(&state, entry)
	}
	if strings.TrimSpace(packPath) != "" {
		pack, err := loadContextPackFile(packPath)
		if err != nil {
			return AuditSnapshot{}, err
		}
		state.ContextPack = &pack
	}
	return AuditSnapshot{
		GeneratedAt: now,
		LiveStatus:  livePtr,
		ContextPack: state.ContextPack,
		CloseResult: VerifyClose(state, now),
		Entries:     entries,
	}, nil
}

func loadLedgerEntriesAllowMissing(path string) ([]LedgerEntry, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	entries, err := loadLedgerEntries(path)
	if errors.Is(err, os.ErrNotExist) {
		return []LedgerEntry{}, nil
	}
	return entries, err
}

func loadLedgerEntries(path string) ([]LedgerEntry, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open ledger %q: %w", path, err)
	}
	defer file.Close()

	var entries []LedgerEntry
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
			return nil, fmt.Errorf("parse ledger line %d: %w", lineNum, err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan ledger %q: %w", path, err)
	}
	return entries, nil
}

func loadContextPackFile(path string) (ContextPack, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ContextPack{}, fmt.Errorf("read context pack %q: %w", path, err)
	}
	var pack ContextPack
	if err := json.Unmarshal(raw, &pack); err != nil {
		return ContextPack{}, fmt.Errorf("parse context pack %q: %w", path, err)
	}
	return pack, nil
}
