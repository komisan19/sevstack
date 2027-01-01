package gate

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

const uiReadHeaderTimeout = 5 * time.Second

//go:embed ui.html
var uiHTML []byte

// AuditSnapshot is the read-only JSON payload served at GET /api/audit.
type AuditSnapshot struct {
	GeneratedAt time.Time               `json:"generated_at"`
	ContextPack *ContextPack            `json:"context_pack,omitempty"`
	CloseResult CloseVerificationResult `json:"close_result"`
	Entries     []LedgerEntry           `json:"entries"`
}

// NewAuditHandler returns a read-only HTTP handler for the audit viewer.
func NewAuditHandler(ledgerPath, packPath string) http.Handler {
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
		snapshot, err := buildAuditSnapshot(ledgerPath, packPath, time.Now().UTC())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(snapshot)
	})
	return mux
}

// ServeUI starts the read-only audit viewer HTTP server on addr.
func ServeUI(addr, ledgerPath, packPath string) error {
	server := &http.Server{
		Addr:              addr,
		Handler:           NewAuditHandler(ledgerPath, packPath),
		ReadHeaderTimeout: uiReadHeaderTimeout,
	}
	return server.ListenAndServe()
}

func buildAuditSnapshot(ledgerPath, packPath string, now time.Time) (AuditSnapshot, error) {
	entries, err := loadLedgerEntries(ledgerPath)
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
		ContextPack: state.ContextPack,
		CloseResult: VerifyClose(state, now),
		Entries:     entries,
	}, nil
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
