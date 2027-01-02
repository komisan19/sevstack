package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/komisan19/sevstack/internal/gate"
)

const (
	exitOK     = 0
	exitError  = 1
	exitBreach = 2
)

var errAgentAttentionRequired = errors.New("live telemetry threshold breached: agent attention required")

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sevstack-gate <watch|ui|pack|ledger|gate|keygen|verify-ledger|verify-close|graph|hook|lifecycle-hook|eval> [flags]")
		os.Exit(exitError)
	}
	subcommand := os.Args[1]
	args := os.Args[2:]

	var err error
	switch subcommand {
	case "watch":
		err = runWatch(args)
	case "pack":
		err = runPack(args)
	case "ledger":
		err = runLedger(args)
	case "gate":
		err = runGate(args)
	case "keygen":
		err = runKeygen(args)
	case "verify-ledger":
		err = runVerifyLedger(args)
	case "verify-close":
		err = runVerifyClose(args)
	case "graph":
		err = runGraph(args)
	case "hook":
		err = runHook(args)
	case "lifecycle-hook":
		err = runLifecycleHook()
	case "eval":
		err = runEval(args)
	case "ui":
		err = runUI(args)
	default:
		err = fmt.Errorf("unknown subcommand %q", subcommand)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		if errors.Is(err, errAgentAttentionRequired) {
			os.Exit(exitBreach)
		}
		os.Exit(exitError)
	}
	os.Exit(exitOK)
}

func runLifecycleHook() error {
	out, err := gate.EvaluateLifecycleHook(context.Background(), nil, os.Stdin, time.Now().UTC())
	if err != nil {
		_, _ = os.Stdout.Write([]byte("{}\n"))
		return nil
	}
	_, err = os.Stdout.Write(append(out, '\n'))
	return err
}

func runWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	sloPath := fs.String("slo", "slo.json", "path to slo.json specification")
	promOverride := fs.String("prom", "", "optional override for telemetry.endpoint")
	ledgerPath := fs.String("ledger", "", "optional path to ledger.jsonl to record live evidence")
	recordAll := fs.Bool("record-all", false, "record evidence on every poll instead of health transitions only")
	interval := fs.Duration("interval", 0, "poll interval (defaults to slo.json poll_interval_seconds or 15s)")
	once := fs.Bool("once", false, "poll once, print LiveStatus JSON, and exit")
	exitOnBreach := fs.Bool("exit-on-breach", false, "exit with code 2 when needs_agent is true")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	monitor := gate.NewLiveMonitor(*sloPath, *promOverride, *ledgerPath, *recordAll, nil)
	if *once {
		status := monitor.PollOnce(ctx, time.Now().UTC())
		if err := writeJSON(status); err != nil {
			return err
		}
		if *exitOnBreach && status.NeedsAgent {
			return fmt.Errorf("%w (%s: %s)", errAgentAttentionRequired, status.RecommendedSkill, status.Reason)
		}
		return nil
	}

	pollEvery := *interval
	if pollEvery <= 0 {
		if spec, err := gate.LoadSLOFile(*sloPath); err == nil && spec.Telemetry != nil && spec.Telemetry.PollIntervalSeconds > 0 {
			pollEvery = time.Duration(spec.Telemetry.PollIntervalSeconds) * time.Second
		} else {
			pollEvery = time.Duration(gate.DefaultPollSec) * time.Second
		}
	}

	enc := json.NewEncoder(os.Stdout)
	pollAndEmit := func(now time.Time) error {
		status := monitor.PollOnce(ctx, now)
		if err := enc.Encode(status); err != nil {
			return err
		}
		if *exitOnBreach && status.NeedsAgent {
			return fmt.Errorf("%w (%s: %s)", errAgentAttentionRequired, status.RecommendedSkill, status.Reason)
		}
		return nil
	}

	if err := pollAndEmit(time.Now().UTC()); err != nil {
		return err
	}
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case t := <-ticker.C:
			if err := pollAndEmit(t.UTC()); err != nil {
				return err
			}
		}
	}
}

func runPack(args []string) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	inputPath := fs.String("input", "", "path to pack input JSON")
	sloPath := fs.String("slo", "", "optional path to slo.json for live telemetry hydration")
	promOverride := fs.String("prom", "", "optional override for telemetry.endpoint")
	live := fs.Bool("live", false, "query live telemetry from slo.json before computing autonomy")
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
	now := time.Now().UTC()
	if *live {
		targetSLO := *sloPath
		if strings.TrimSpace(targetSLO) == "" {
			targetSLO = "slo.json"
		}
		spec, err := gate.LoadSLOFile(targetSLO)
		if err != nil {
			return err
		}
		if strings.TrimSpace(*promOverride) != "" {
			if spec.Telemetry == nil {
				spec.Telemetry = &gate.TelemetryConfig{}
			}
			spec.Telemetry.Endpoint = *promOverride
		}
		pack, _, err := gate.SynthesizeLiveContextPack(context.Background(), nil, raw, spec, now)
		if err != nil {
			return err
		}
		return writeJSON(pack)
	}
	pack, err := gate.SynthesizeContextPack(raw, now)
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

func runKeygen(args []string) error {
	if gate.IsAgentProcess() {
		return fmt.Errorf("keygen blocked: %s indicates an agent process; only humans may generate approver keys", gate.EnvAgentGuard)
	}
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keyID := fs.String("id", "", "optional approver key id (auto-generated if omitted)")
	name := fs.String("name", "", "human approver name (defaults to key id)")
	privateOut := fs.String("private-out", "", "optional path to write private key JSON (0600)")
	approversOut := fs.String("approvers-out", "", "optional path to create or update approvers.json with the public entry")
	if err := fs.Parse(args); err != nil {
		return err
	}

	kp, _, _, err := gate.GenerateApproverKeypair(*keyID)
	if err != nil {
		return err
	}
	approverName := strings.TrimSpace(*name)
	if approverName == "" {
		approverName = kp.KeyID
	}
	trusted := gate.TrustedApprover{
		ID:        kp.KeyID,
		Name:      approverName,
		Role:      gate.ActorKindHuman,
		PublicKey: kp.PublicKey,
	}

	out := map[string]any{
		"key_id":           kp.KeyID,
		"trusted_approver": trusted,
	}

	if strings.TrimSpace(*privateOut) != "" {
		rawKP, err := json.MarshalIndent(kp, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*privateOut, append(rawKP, '\n'), 0o600); err != nil {
			return fmt.Errorf("write private key %q: %w", *privateOut, err)
		}
		out["private_key_file"] = *privateOut
	} else {
		out["private_key"] = kp.PrivateKey
	}

	if strings.TrimSpace(*approversOut) != "" {
		var reg *gate.ApproverRegistry
		if _, statErr := os.Stat(*approversOut); statErr == nil {
			reg, err = gate.LoadApproverRegistry(*approversOut)
			if err != nil {
				return err
			}
		} else if errors.Is(statErr, os.ErrNotExist) {
			reg = &gate.ApproverRegistry{}
		} else {
			return statErr
		}
		reg.Approvers = append(reg.Approvers, trusted)
		if err := gate.SaveApproverRegistry(*approversOut, reg); err != nil {
			return err
		}
		out["approvers_file"] = *approversOut
	}

	return writeJSON(out)
}

func runVerifyLedger(args []string) error {
	fs := flag.NewFlagSet("verify-ledger", flag.ContinueOnError)
	ledgerPath := fs.String("ledger", "ledger.jsonl", "path to ledger.jsonl")
	approversPath := fs.String("approvers", "", "optional path to approvers.json for Ed25519 gate verification")
	requireSigned := fs.Bool("require-signed-gates", false, "require all gate entries to be cryptographically signed by trusted human approvers")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var registry *gate.ApproverRegistry
	if strings.TrimSpace(*approversPath) != "" {
		var err error
		registry, err = gate.LoadApproverRegistry(*approversPath)
		if err != nil {
			return err
		}
	}

	res, err := gate.VerifyLedger(*ledgerPath, registry, *requireSigned)
	if err != nil {
		return err
	}
	if err := writeJSON(res); err != nil {
		return err
	}
	if !res.Valid {
		return fmt.Errorf("ledger verification failed with %d violation(s)", len(res.Violations))
	}
	return nil
}

func runGate(args []string) error {
	if gate.IsAgentProcess() {
		return fmt.Errorf("gate approval blocked: %s indicates an agent process; human-only gate decisions cannot be recorded by an agent", gate.EnvAgentGuard)
	}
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
	actorID := fs.String("actor-id", "", "optional actor identifier (defaults to approver)")
	actorKind := fs.String("actor-kind", gate.ActorKindHuman, "actor kind (must be human)")
	signKey := fs.String("sign-key", "", "optional path to Ed25519 private key file (JSON keypair or base64)")
	keyID := fs.String("key-id", "", "optional approver key id (overrides key_id in -sign-key JSON)")
	bindTip := fs.Bool("bind-tip", true, "bind ledger_tip_hash when signing with -sign-key")
	if err := fs.Parse(args); err != nil {
		return err
	}

	now := time.Now().UTC()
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
		ActorID:                 *actorID,
		ActorKind:               *actorKind,
		DecidedAt:               now,
	}

	if strings.TrimSpace(*signKey) != "" {
		priv, fileKeyID, err := gate.LoadPrivateKeyFile(*signKey)
		if err != nil {
			return err
		}
		resolvedKeyID := strings.TrimSpace(*keyID)
		if resolvedKeyID == "" {
			resolvedKeyID = fileKeyID
		}
		if resolvedKeyID == "" {
			return errors.New("-key-id is required when -sign-key file does not contain key_id")
		}
		if *bindTip {
			tip, err := gate.LedgerTipHash(*ledgerPath)
			if err != nil {
				return err
			}
			decision.LedgerTipHash = tip
		}
		if err := gate.SignGateDecision(&decision, resolvedKeyID, priv); err != nil {
			return err
		}
	}

	if err := gate.RecordGateDecision(*ledgerPath, decision, now); err != nil {
		return err
	}
	return writeJSON(decision)
}

func runVerifyClose(args []string) error {
	fs := flag.NewFlagSet("verify-close", flag.ContinueOnError)
	ledgerPath := fs.String("ledger", "ledger.jsonl", "path to ledger.jsonl")
	packPath := fs.String("pack", "", "optional path to context pack JSON")
	approversPath := fs.String("approvers", "", "optional path to approvers.json for Ed25519 gate verification")
	requireSigned := fs.Bool("require-signed-gates", false, "require all gate decisions to be cryptographically signed")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var registry *gate.ApproverRegistry
	if strings.TrimSpace(*approversPath) != "" {
		var err error
		registry, err = gate.LoadApproverRegistry(*approversPath)
		if err != nil {
			return err
		}
	}

	state, err := gate.LoadCaseState(*ledgerPath)
	if err != nil && !errors.Is(err, gate.ErrLedgerIntegrity) && !errors.Is(err, gate.ErrDuplicateID) {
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
	result := gate.VerifyCloseWithOptions(state, time.Now().UTC(), gate.VerifyCloseOptions{
		Approvers:          registry,
		RequireSignedGates: *requireSigned,
	})
	if err := writeJSON(result); err != nil {
		return err
	}
	if !result.Passed {
		return fmt.Errorf("close verification failed with %d violation(s)", len(result.Violations))
	}
	return nil
}

func runGraph(args []string) error {
	fs := flag.NewFlagSet("graph", flag.ContinueOnError)
	ledgerPath := fs.String("ledger", "ledger.jsonl", "path to ledger.jsonl")
	packPath := fs.String("pack", "", "optional path to context pack JSON")
	sloPath := fs.String("slo", "", "optional path to slo.json")
	approversPath := fs.String("approvers", "", "optional path to approvers.json for Ed25519 gate identity verification")
	format := fs.String("format", "json", "output format: json or ndjson")
	summary := fs.Bool("summary", false, "print human-readable graph summary with findings at top")
	queryNode := fs.String("query", "", "optional node ID for bounded subgraph query (e.g. claim:c1)")
	depth := fs.Int("depth", gate.DefaultQueryDepth, "BFS traversal depth for -query")
	maxNodes := fs.Int("max-nodes", gate.DefaultQueryMaxNodes, "maximum nodes returned by -query")
	maxEdges := fs.Int("max-edges", gate.DefaultQueryMaxEdges, "maximum edges returned by -query")
	if err := fs.Parse(args); err != nil {
		return err
	}

	fmtNorm := strings.ToLower(strings.TrimSpace(*format))
	if fmtNorm != "json" && fmtNorm != "ndjson" {
		return fmt.Errorf("unsupported -format %q: must be json or ndjson", *format)
	}

	var registry *gate.ApproverRegistry
	if strings.TrimSpace(*approversPath) != "" {
		var err error
		registry, err = gate.LoadApproverRegistry(*approversPath)
		if err != nil {
			return err
		}
	}

	state, err := gate.LoadCaseState(*ledgerPath)
	if err != nil && !errors.Is(err, gate.ErrLedgerIntegrity) && !errors.Is(err, gate.ErrDuplicateID) {
		return err
	}
	if strings.TrimSpace(*packPath) != "" {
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

	var sloPtr *gate.SLO
	if strings.TrimSpace(*sloPath) != "" {
		spec, err := gate.LoadSLOFile(*sloPath)
		if err != nil {
			return err
		}
		sloPtr = &spec
	}

	g := gate.ProjectGraphWithOptions(state, sloPtr, time.Now().UTC(), gate.VerifyCloseOptions{
		Approvers: registry,
	})

	if q := strings.TrimSpace(*queryNode); q != "" {
		sub, err := gate.QuerySubgraph(g, q, *depth, *maxNodes, *maxEdges)
		if err != nil {
			return err
		}
		if fmtNorm == "ndjson" {
			raw, err := gate.EncodeSubgraphNDJSON(sub)
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(raw)
			return err
		}
		return writeJSON(sub)
	}

	if *summary {
		_, err := os.Stdout.WriteString(gate.FormatGraphSummary(g))
		return err
	}

	if fmtNorm == "ndjson" {
		raw, err := gate.EncodeGraphNDJSON(g)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(raw)
		return err
	}
	return writeJSON(g)
}

func runHook(args []string) error {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	toolName := fs.String("tool", "", "tool name")
	command := fs.String("command", "", "command string")
	readOnly := fs.Bool("read-only", true, "whether read-only mode is enforced")
	gateID := fs.String("gate-id", "", "approved gate id")
	ledgerPath := fs.String("ledger", "", "path to ledger.jsonl")
	approversPath := fs.String("approvers", "", "optional path to approvers.json for Ed25519 gate verification")
	requireSigned := fs.Bool("require-signed-gate", false, "require cryptographically signed human gate approval")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res := gate.EvaluateHook(gate.HookInput{
		ToolName:          *toolName,
		Command:           *command,
		ReadOnlyEnforced:  *readOnly,
		ApprovedGateID:    *gateID,
		LedgerPath:        *ledgerPath,
		ApproversPath:     *approversPath,
		RequireSignedGate: *requireSigned,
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
		"cases_dir":  *casesDir,
		"case_count": count,
		"hint":       "run `go test -v ./eval/...` for full deterministic 4-metric evaluation",
	})
}

func runUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	ledgerPath := fs.String("ledger", "ledger.jsonl", "path to ledger.jsonl")
	packPath := fs.String("pack", "", "optional path to context pack JSON")
	sloPath := fs.String("slo", "", "optional path to slo.json for live real-time polling")
	promOverride := fs.String("prom", "", "optional override for telemetry.endpoint")
	interval := fs.Duration("interval", 0, "live poll interval (defaults to slo.json poll_interval_seconds or 15s)")
	addr := fs.String("addr", "127.0.0.1:8080", "listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(os.Stderr, "sevstack-gate read-only monitor & audit UI listening on http://%s\n", *addr)
	return gate.ServeUIWithOptions(ctx, gate.UIOptions{
		Addr:         *addr,
		LedgerPath:   *ledgerPath,
		PackPath:     *packPath,
		SLOPath:      *sloPath,
		PromOverride: *promOverride,
		PollInterval: *interval,
	})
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
