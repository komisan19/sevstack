package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultHTTPTimeout = 5 * time.Second
	maxTelemetryBytes  = 1 << 20 // 1 MiB
)

// LoadSLOFile parses an slo.json specification file.
func LoadSLOFile(path string) (SLO, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return SLO{}, fmt.Errorf("read slo file %q: %w", path, err)
	}
	var slo SLO
	if err := json.Unmarshal(raw, &slo); err != nil {
		return SLO{}, fmt.Errorf("parse slo file %q: %w", path, err)
	}
	if strings.TrimSpace(slo.Service) == "" {
		return SLO{}, errors.New("slo.service is required")
	}
	if slo.Objective <= 0 || slo.Objective >= 100 {
		return SLO{}, fmt.Errorf("slo.objective must be between 0 and 100 (exclusive), got %v", slo.Objective)
	}
	return slo, nil
}

// PollLiveStatus queries the configured live telemetry backend (Prometheus or HTTP JSON)
// and computes real-time SLI health, burn rate, autonomy policy, and agent wake triggers.
func PollLiveStatus(ctx context.Context, client *http.Client, spec SLO, now time.Time) LiveStatus {
	nowUTC := now.UTC()
	ttl := DefaultTTLSeconds
	provider := ProviderPrometheus
	rawEndpoint := ""
	if spec.Telemetry != nil {
		if spec.Telemetry.TTLSeconds > 0 {
			ttl = spec.Telemetry.TTLSeconds
		}
		if strings.TrimSpace(spec.Telemetry.Provider) != "" {
			provider = strings.ToLower(strings.TrimSpace(spec.Telemetry.Provider))
		}
		rawEndpoint = strings.TrimSpace(spec.Telemetry.Endpoint)
	}

	base := LiveStatus{
		Service:    spec.Service,
		SpecRef:    spec.SpecRef,
		CUJ:        spec.CUJ,
		Window:     spec.Window,
		SLI:        spec.SLI,
		ObservedAt: nowUTC,
		TTLSeconds: ttl,
		Source:     sanitizeEndpointURL(rawEndpoint),
		Provider:   provider,
		SLO: SLO{
			Service:           spec.Service,
			Objective:         spec.Objective,
			Window:            spec.Window,
			CUJ:               spec.CUJ,
			SpecRef:           spec.SpecRef,
			SLI:               spec.SLI,
			ErrorBudgetPolicy: spec.ErrorBudgetPolicy,
		},
	}

	if spec.Telemetry == nil || rawEndpoint == "" {
		return markBlindStatus(base, "live telemetry endpoint is not configured in slo.json", []string{"telemetry.endpoint"})
	}
	parsedURL, err := validateEndpointURL(rawEndpoint)
	if err != nil {
		return markBlindStatus(base, fmt.Sprintf("invalid telemetry endpoint: %v", err), []string{"telemetry.endpoint"})
	}

	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	var (
		measurements map[string]float64
		missing      []string
		fetchErr     error
	)
	switch provider {
	case ProviderPrometheus:
		measurements, missing, fetchErr = pollPrometheus(ctx, client, parsedURL, spec.Telemetry.Queries, nowUTC)
	case ProviderHTTPJSON:
		measurements, missing, fetchErr = pollHTTPJSON(ctx, client, parsedURL)
	default:
		return markBlindStatus(base, fmt.Sprintf("unsupported telemetry provider %q", provider), []string{"telemetry.provider"})
	}
	if fetchErr != nil {
		return markBlindStatus(base, fmt.Sprintf("telemetry query failed: %v", fetchErr), missing)
	}

	base.Measurements = measurements
	return evaluateLiveMeasurements(base, spec, measurements, missing)
}

// LiveStatusToEvidence converts a LiveStatus snapshot into an append-only ledger Evidence record.
func LiveStatusToEvidence(status LiveStatus) Evidence {
	source := status.Source
	if strings.TrimSpace(source) == "" {
		source = "unconfigured-telemetry"
	}
	method := status.Provider
	if strings.TrimSpace(method) == "" {
		method = ProviderPrometheus
	}
	ttl := status.TTLSeconds
	if ttl <= 0 {
		ttl = DefaultTTLSeconds
	}
	summary := fmt.Sprintf(
		"live_watch health=%s service=%s budget_remaining=%.2f%% burn_1h=%.2fx burn_6h=%.2fx (%s)",
		status.Health,
		status.Service,
		status.SLO.ErrorBudgetRemainingPct,
		status.SLO.BurnRate1h,
		status.SLO.BurnRate6h,
		status.Reason,
	)
	return Evidence{
		ID:          fmt.Sprintf("ev-live-%d", status.ObservedAt.UTC().UnixNano()),
		Source:      source,
		CollectedAt: status.ObservedAt.UTC(),
		Method:      method,
		TTLSeconds:  ttl,
		Summary:     summary,
	}
}

// SynthesizeLiveContextPack overlays fresh live telemetry onto a PackInput before computing autonomy.
func SynthesizeLiveContextPack(ctx context.Context, client *http.Client, raw []byte, spec SLO, now time.Time) (ContextPack, LiveStatus, error) {
	live := PollLiveStatus(ctx, client, spec, now)
	var input PackInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return ContextPack{}, live, fmt.Errorf("parse pack input: %w", err)
	}
	if strings.TrimSpace(input.Service) == "" {
		input.Service = spec.Service
	}
	input.SLO = live.SLO
	if input.Signals == nil {
		input.Signals = map[string]any{}
	}
	input.Signals["live_telemetry"] = map[string]any{
		"health":            live.Health,
		"reason":            live.Reason,
		"observed_at":       live.ObservedAt,
		"source":            live.Source,
		"needs_agent":       live.NeedsAgent,
		"recommended_skill": live.RecommendedSkill,
		"missing_signals":   live.MissingSignals,
	}

	mergedRaw, err := json.Marshal(input)
	if err != nil {
		return ContextPack{}, live, fmt.Errorf("marshal live pack input: %w", err)
	}
	pack, err := SynthesizeContextPack(mergedRaw, now)
	if err != nil {
		return ContextPack{}, live, err
	}
	if live.Health == HealthBlind && pack.Mode == ModeChangeRisk {
		pack.Autonomy = live.Autonomy
	}
	return pack, live, nil
}

func evaluateLiveMeasurements(base LiveStatus, spec SLO, m map[string]float64, missing []string) LiveStatus {
	allowedErr := (100.0 - spec.Objective) / 100.0
	if allowedErr <= 0 {
		return markBlindStatus(base, "invalid slo.objective prevents burn-rate calculation", []string{"slo.objective"})
	}

	if v, ok := m["valid_events_rate"]; ok {
		val := v
		base.ValidEventsRate = &val
		if val <= 0 {
			return markBlindStatus(base, "zero valid_events rate detected (silent traffic loss or broken OTel instrumentation)", missing)
		}
	}

	burn1h, ok1h := resolveBurnRate(m, "burn_rate_1h", "good_ratio_1h", allowedErr)
	if !ok1h {
		missing = appendUnique(missing, "burn_rate_1h")
	}
	burn6h, ok6h := resolveBurnRate(m, "burn_rate_6h", "good_ratio_6h", allowedErr)
	if !ok6h && hasConfiguredQuery(spec.Telemetry, "burn_rate_6h", "good_ratio_6h") {
		missing = appendUnique(missing, "burn_rate_6h")
	}
	budgetPct, okBudget := resolveRemainingBudget(m, allowedErr)
	if !okBudget {
		missing = appendUnique(missing, "error_budget_remaining_pct")
	}

	base.SLO.BurnRate1h = roundMetric(burn1h)
	base.SLO.BurnRate6h = roundMetric(burn6h)
	base.SLO.ErrorBudgetRemainingPct = roundMetric(budgetPct)

	if len(missing) > 0 {
		sort.Strings(missing)
		return markBlindStatus(
			base,
			fmt.Sprintf("missing or absent live SLI signals: %s", strings.Join(missing, ", ")),
			missing,
		)
	}

	base.Fresh = true
	guardrailsBelow, freezeAt := resolvePolicyThresholds(spec.ErrorBudgetPolicy)
	base.Autonomy = computeChangeRiskPolicyWithThresholds(base.SLO, guardrailsBelow, freezeAt)

	switch {
	case base.SLO.BurnRate1h >= BurnRateCritical:
		base.Health = HealthCritical
		base.Reason = fmt.Sprintf("critical fast burn detected (1h burn rate %.2fx >= %.1fx)", base.SLO.BurnRate1h, BurnRateCritical)
		base.NeedsAgent = true
		base.RecommendedSkill = "/sevstack:incident"
	case base.SLO.ErrorBudgetRemainingPct <= freezeAt:
		base.Health = HealthCritical
		base.Reason = fmt.Sprintf("error budget exhausted (%.2f%% <= %.1f%% freeze threshold)", base.SLO.ErrorBudgetRemainingPct, freezeAt)
		base.NeedsAgent = true
		base.RecommendedSkill = "/sevstack:change-risk"
	case base.SLO.ErrorBudgetRemainingPct < guardrailsBelow || base.SLO.BurnRate1h >= BurnRateHigh || base.SLO.BurnRate6h >= BurnRateHigh:
		base.Health = HealthDegraded
		base.Reason = fmt.Sprintf("slow burn or low error budget (remaining %.2f%%, 1h %.2fx, 6h %.2fx)", base.SLO.ErrorBudgetRemainingPct, base.SLO.BurnRate1h, base.SLO.BurnRate6h)
		base.NeedsAgent = true
		base.RecommendedSkill = "/sevstack:change-risk"
	case base.SLO.BurnRate1h >= BurnRateElevated || base.SLO.BurnRate6h >= BurnRateElevated:
		base.Health = HealthDegraded
		base.Reason = fmt.Sprintf("elevated burn rate under observation (1h %.2fx, 6h %.2fx)", base.SLO.BurnRate1h, base.SLO.BurnRate6h)
		base.NeedsAgent = false
	default:
		base.Health = HealthHealthy
		base.Reason = "all live CUJ SLIs and burn rates are within objective"
		base.NeedsAgent = false
	}
	return base
}

func markBlindStatus(base LiveStatus, reason string, missing []string) LiveStatus {
	base.Fresh = false
	base.Health = HealthBlind
	base.Reason = reason
	base.MissingSignals = missing
	base.NeedsAgent = true
	base.RecommendedSkill = "/sevstack:otel"
	base.Autonomy = AutonomyPolicy{
		Mode:              ModeChangeRisk,
		Level:             AutonomyHumanGate,
		ReadOnlyEnforced:  true,
		RequiresHumanGate: true,
		RequiredAckItems:  []string{ackErrorBudgetImpactReview, ackRollbackPlanVerified},
		Reason:            "blind or missing live telemetry blocks autonomous rollout",
	}
	return base
}

func resolveBurnRate(m map[string]float64, directKey, ratioKey string, allowedErr float64) (float64, bool) {
	if val, ok := m[directKey]; ok {
		return math.Max(0, val), true
	}
	if ratio, ok := m[ratioKey]; ok {
		errRatio := math.Max(0, 1.0-ratio)
		return errRatio / allowedErr, true
	}
	return 0, false
}

func resolveRemainingBudget(m map[string]float64, allowedErr float64) (float64, bool) {
	if val, ok := m["error_budget_remaining_pct"]; ok {
		return val, true
	}
	if ratio, ok := m["good_ratio_window"]; ok {
		errRatio := math.Max(0, 1.0-ratio)
		consumed := errRatio / allowedErr
		return (1.0 - consumed) * 100.0, true
	}
	return 0, false
}

func resolvePolicyThresholds(policy *ErrorBudgetPolicy) (guardrailsBelow float64, freezeAt float64) {
	guardrailsBelow = ErrorBudgetLow
	freezeAt = ErrorBudgetFreeze
	if policy != nil {
		if policy.GuardrailsBelowPct > 0 {
			guardrailsBelow = policy.GuardrailsBelowPct
		}
		freezeAt = policy.FreezeAtPct
	}
	return guardrailsBelow, freezeAt
}

func computeChangeRiskPolicyWithThresholds(slo SLO, guardrailsBelow, freezeAt float64) AutonomyPolicy {
	if slo.ErrorBudgetRemainingPct <= freezeAt || slo.BurnRate1h >= BurnRateCritical {
		return AutonomyPolicy{
			Mode:              ModeChangeRisk,
			Level:             AutonomyFreeze,
			ReadOnlyEnforced:  true,
			RequiresHumanGate: true,
			RequiredAckItems:  []string{ackErrorBudgetExhausted, ackEmergencyOverride, ackRollbackPlanVerified},
			Reason:            "error budget exhausted or critical burn rate enforces change freeze",
		}
	}
	if slo.ErrorBudgetRemainingPct < guardrailsBelow || slo.BurnRate1h >= BurnRateHigh || slo.BurnRate6h >= BurnRateHigh {
		return AutonomyPolicy{
			Mode:              ModeChangeRisk,
			Level:             AutonomyHumanGate,
			ReadOnlyEnforced:  true,
			RequiresHumanGate: true,
			RequiredAckItems:  []string{ackErrorBudgetImpactReview, ackCanaryPlanVerified},
			Reason:            "low error budget or high burn rate requires human gate",
		}
	}
	if slo.BurnRate1h >= BurnRateElevated || slo.BurnRate6h >= BurnRateElevated {
		return AutonomyPolicy{
			Mode:              ModeChangeRisk,
			Level:             AutonomySupervised,
			ReadOnlyEnforced:  false,
			RequiresHumanGate: false,
			RequiredAckItems:  []string{ackBurnRateMonitored},
			Reason:            "elevated burn rate requires supervised rollout",
		}
	}
	return AutonomyPolicy{
		Mode:              ModeChangeRisk,
		Level:             AutonomyAuto,
		ReadOnlyEnforced:  false,
		RequiresHumanGate: false,
		RequiredAckItems:  []string{},
		Reason:            "healthy error budget and burn rate allow autonomous rollout",
	}
}

func pollPrometheus(ctx context.Context, client *http.Client, baseURL *url.URL, q TelemetryQueries, now time.Time) (map[string]float64, []string, error) {
	named := [][2]string{
		{"burn_rate_1h", q.BurnRate1h},
		{"burn_rate_6h", q.BurnRate6h},
		{"error_budget_remaining_pct", q.ErrorBudgetRemainingPct},
		{"good_ratio_1h", q.GoodRatio1h},
		{"good_ratio_6h", q.GoodRatio6h},
		{"good_ratio_window", q.GoodRatioWindow},
		{"valid_events_rate", q.ValidEventsRate},
	}

	measurements := make(map[string]float64)
	var missing []string
	configuredCount := 0

	for _, item := range named {
		key, expr := item[0], strings.TrimSpace(item[1])
		if expr == "" {
			continue
		}
		configuredCount++
		val, present, err := queryPrometheusInstant(ctx, client, baseURL, expr, now)
		if err != nil {
			return nil, missing, fmt.Errorf("%s: %w", key, err)
		}
		if !present {
			missing = append(missing, key)
			continue
		}
		measurements[key] = val
	}

	if configuredCount == 0 {
		return nil, []string{"telemetry.queries"}, errors.New("no PromQL queries configured in slo.json")
	}
	return measurements, missing, nil
}

type promResponse struct {
	Status string   `json:"status"`
	Error  string   `json:"error,omitempty"`
	Data   promData `json:"data"`
}

type promData struct {
	ResultType string          `json:"resultType"`
	Result     json.RawMessage `json:"result"`
}

type promVectorSample struct {
	Value [2]any `json:"value"`
}

func queryPrometheusInstant(ctx context.Context, client *http.Client, baseURL *url.URL, expr string, now time.Time) (float64, bool, error) {
	u := *baseURL
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v1/query"
	params := u.Query()
	params.Set("query", expr)
	params.Set("time", strconv.FormatInt(now.Unix(), 10))
	u.RawQuery = params.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTelemetryBytes))
	if err != nil {
		return 0, false, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("HTTP %d from Prometheus", resp.StatusCode)
	}

	var parsed promResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0, false, fmt.Errorf("decode Prometheus response: %w", err)
	}
	if parsed.Status != "success" {
		return 0, false, fmt.Errorf("prometheus status %q: %s", parsed.Status, parsed.Error)
	}

	switch parsed.Data.ResultType {
	case "vector":
		var samples []promVectorSample
		if err := json.Unmarshal(parsed.Data.Result, &samples); err != nil {
			return 0, false, fmt.Errorf("decode Prometheus vector: %w", err)
		}
		if len(samples) == 0 {
			return 0, false, nil // absent()
		}
		return parsePromSampleValue(samples[0].Value[1])
	case "scalar":
		var tuple [2]any
		if err := json.Unmarshal(parsed.Data.Result, &tuple); err != nil {
			return 0, false, fmt.Errorf("decode Prometheus scalar: %w", err)
		}
		return parsePromSampleValue(tuple[1])
	default:
		return 0, false, fmt.Errorf("unsupported Prometheus resultType %q", parsed.Data.ResultType)
	}
}

func parsePromSampleValue(raw any) (float64, bool, error) {
	str, ok := raw.(string)
	if !ok {
		return 0, false, fmt.Errorf("unexpected sample value type %T", raw)
	}
	val, err := strconv.ParseFloat(str, 64)
	if err != nil {
		return 0, false, err
	}
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return 0, false, nil
	}
	return val, true, nil
}

func pollHTTPJSON(ctx context.Context, client *http.Client, endpoint *url.URL) (map[string]float64, []string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTelemetryBytes))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HTTP %d from telemetry endpoint", resp.StatusCode)
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, nil, fmt.Errorf("decode telemetry JSON: %w", err)
	}

	keys := []string{
		"burn_rate_1h",
		"burn_rate_6h",
		"error_budget_remaining_pct",
		"good_ratio_1h",
		"good_ratio_6h",
		"good_ratio_window",
		"valid_events_rate",
	}
	measurements := make(map[string]float64)
	for _, k := range keys {
		rawVal, exists := payload[k]
		if !exists || rawVal == nil {
			continue
		}
		if num, ok := rawVal.(float64); ok && !math.IsNaN(num) && !math.IsInf(num, 0) {
			measurements[k] = num
		}
	}
	if len(measurements) == 0 {
		return nil, []string{"burn_rate_1h", "error_budget_remaining_pct"}, nil
	}
	return measurements, nil, nil
}

func validateEndpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("scheme must be http or https, got %q", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return nil, errors.New("host is required")
	}
	return u, nil
}

func sanitizeEndpointURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return RedactedValue
	}
	if u.User != nil {
		u.User = nil
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func hasConfiguredQuery(cfg *TelemetryConfig, keys ...string) bool {
	if cfg == nil {
		return false
	}
	q := cfg.Queries
	lookup := map[string]string{
		"burn_rate_1h":               q.BurnRate1h,
		"burn_rate_6h":               q.BurnRate6h,
		"error_budget_remaining_pct": q.ErrorBudgetRemainingPct,
		"good_ratio_1h":              q.GoodRatio1h,
		"good_ratio_6h":              q.GoodRatio6h,
		"good_ratio_window":          q.GoodRatioWindow,
		"valid_events_rate":          q.ValidEventsRate,
	}
	for _, k := range keys {
		if strings.TrimSpace(lookup[k]) != "" {
			return true
		}
	}
	return false
}

func appendUnique(items []string, val string) []string {
	for _, item := range items {
		if item == val {
			return items
		}
	}
	return append(items, val)
}

func roundMetric(val float64) float64 {
	return math.Round(val*1000) / 1000
}
