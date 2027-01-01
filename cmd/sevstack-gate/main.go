package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/komisan19/sevstack/internal/gate"
)

const (
	exitOK    = 0
	exitError = 1
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sevstack-gate <pack|ledger|gate|verify-close|hook|eval|ui> [flags]")
		os.Exit(exitError)
	}
	subcommand := os.Args[1]
	args := os.Args[2:]

	var err error
	switch subcommand {
	case "pack":
		err = runPack(args)
	case "ledger":
		err = runLedger(args)
	case "gate":
		err = runGate(args)
	case "verify-close":
		err = runVerifyClose(args)
	case "hook":
		err = runHook(args)
	case "eval":
		err = runEval(args)
	case "ui":
		err = runUI(args)
	default:
		err = fmt.Errorf("unknown subcommand %q", subcommand)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(exitError)
	}
	os.Exit(exitOK)
}

func runPack(args []string) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	inputPath := fs.String("input", "", "path to pack input JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inputPath == "" {
		return errors.New("-input is required")
	}
	raw, err := os.ReadFile(*inputPath)
	if err != nil {
		return err
	}
	pack, err := gate.SynthesizeContextPack(raw, time.Now().UTC())
	if err != nil {
		return err
	}
	return writeJSON(pack)
}

func runLedger(args []string) error {
	fs := flag.NewFlagSet("ledger", flag.ContinueOnError)
	ledgerPath := fs.String("ledger", "ledger.jsonl", "path to ledger.jsonl")
	entryPath := fs.String("entry", "", "path to ledger entry JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *entryPath == "" {
		return errors.New("-entry is required")
	}
	raw, err := os.ReadFile(*entryPath)
	if err != nil {
		return err
	}
	var entry gate.LedgerEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return err
	}
	if err := gate.AppendLedgerEntry(*ledgerPath, entry); err != nil {
		return err
	}
	return writeJSON(map[string]string{"status": "appended", "ledger": *ledgerPath})
}

func runGate(args []string) error {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	ledgerPath := fs.String("ledger", "ledger.jsonl", "path to ledger.jsonl")
	id := fs.String("id", "", "gate decision id")
	action := fs.String("action", "", "action being gated")
	status := fs.String("status", gate.GateStatusApproved, "approved or rejected")
	blastRadius := fs.String("blast-radius", gate.BlastRadiusLow, "low|medium|high|critical")
	reversibility := fs.String("reversibility", gate.ReversibilityReversible, "reversible|partially-reversible|irreversible")
	errorBudget := fs.Float64("error-budget", 100.0, "remaining error budget pct")
	acks := fs.String("acks", "", "comma-separated ack_items")
	rationale := fs.String("rationale", "", "non-trivial rationale")
	approver := fs.String("approver", "", "approver identifier")
	if err := fs.Parse(args); err != nil {
		return err
	}

	decision := gate.GateDecision{
		ID:                      *id,
		Action:                  *action,
		BlastRadius:             *blastRadius,
		Reversibility:           *reversibility,
		ErrorBudgetRemainingPct: *errorBudget,
		Status:                  *status,
		AckItems:                splitCSV(*acks),
		Rationale:               *rationale,
		Approver:                *approver,
	}
	if err := gate.RecordGateDecision(*ledgerPath, decision, time.Now().UTC()); err != nil {
		return err
	}
	return writeJSON(decision)
}

func runVerifyClose(args []string) error {
	fs := flag.NewFlagSet("verify-close", flag.ContinueOnError)
	ledgerPath := fs.String("ledger", "ledger.jsonl", "path to ledger.jsonl")
	packPath := fs.String("pack", "", "optional path to context pack JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	state, err := gate.LoadCaseState(*ledgerPath)
	if err != nil {
		return err
	}
	if *packPath != "" {
		raw, err := os.ReadFile(*packPath)
		if err != nil {
			return err
		}
		var pack gate.ContextPack
		if err := json.Unmarshal(raw, &pack); err != nil {
			return err
		}
		state.ContextPack = &pack
	}
	result := gate.VerifyClose(state, time.Now().UTC())
	if err := writeJSON(result); err != nil {
		return err
	}
	if !result.Passed {
		return fmt.Errorf("close verification failed with %d violation(s)", len(result.Violations))
	}
	return nil
}

func runHook(args []string) error {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	toolName := fs.String("tool", "", "tool name")
	command := fs.String("command", "", "command string")
	readOnly := fs.Bool("read-only", true, "whether read-only mode is enforced")
	gateID := fs.String("gate-id", "", "approved gate id")
	ledgerPath := fs.String("ledger", "", "path to ledger.jsonl")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res := gate.EvaluateHook(gate.HookInput{
		ToolName:         *toolName,
		Command:          *command,
		ReadOnlyEnforced: *readOnly,
		ApprovedGateID:   *gateID,
		LedgerPath:       *ledgerPath,
	})
	if err := writeJSON(res); err != nil {
		return err
	}
	if res.Decision != gate.HookAllow {
		return errors.New(res.Reason)
	}
	return nil
}

func runEval(args []string) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	casesDir := fs.String("cases", "eval/testdata/cases", "path to eval cases directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	entries, err := os.ReadDir(*casesDir)
	if err != nil {
		return err
	}
	count := 0
	for _, entry := range entries {
		if entry.IsDir() {
			count++
		}
	}
	return writeJSON(map[string]any{
		"cases_dir":   *casesDir,
		"case_count":  count,
		"hint":        "run `go test -v ./eval/...` for full deterministic 4-metric evaluation",
	})
}

func runUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	ledgerPath := fs.String("ledger", "ledger.jsonl", "path to ledger.jsonl")
	packPath := fs.String("pack", "", "optional path to context pack JSON")
	addr := fs.String("addr", "127.0.0.1:8080", "listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "sevstack-gate read-only audit UI listening on http://%s\n", *addr)
	return gate.ServeUI(*addr, *ledgerPath, *packPath)
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
