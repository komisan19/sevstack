package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// GraphSchemaVersion is the current deterministic graph projection schema version.
	GraphSchemaVersion = 1

	NodeKindClaim    = "claim"
	NodeKindEvidence = "evidence"
	NodeKindGate     = "gate"
	NodeKindAction   = "action"
	NodeKindActor    = "actor"
	NodeKindService  = "service"
	NodeKindSLO      = "slo"

	// Fixed edge directions:
	//   supports:       evidence:<id> -> claim:<id>
	//   decided_by:     gate:<id>     -> actor:<id>
	//   approves:       gate:<id>     -> action:<action>
	//   rejects:        gate:<id>     -> action:<action>
	//   supersedes:     claim:<new>   -> claim:<old>
	//   about:          claim:<id>    -> service:<name>
	//   affects:        action:<act>  -> service:<name>
	//   collected_from: evidence:<id> -> service:<name>
	EdgeTypeSupports      = "supports"
	EdgeTypeDecidedBy     = "decided_by"
	EdgeTypeApproves      = "approves"
	EdgeTypeRejects       = "rejects"
	EdgeTypeSupersedes    = "supersedes"
	EdgeTypeAbout         = "about"
	EdgeTypeAffects       = "affects"
	EdgeTypeCollectedFrom = "collected_from"

	GraphStatusHealthy    = "healthy"
	GraphStatusViolations = "violations"

	DefaultQueryDepth    = 2
	DefaultQueryMaxNodes = 50
	DefaultQueryMaxEdges = 100
)

// GraphNode represents a namespaced entity (<kind>:<id>) projected from ledger.jsonl.
type GraphNode struct {
	ID    string         `json:"id"`
	Kind  string         `json:"kind"`
	Label string         `json:"label,omitempty"`
	Attrs map[string]any `json:"attrs,omitempty"`
}

// GraphEdge represents a directed relationship between two namespaced GraphNodes.
type GraphEdge struct {
	Type  string         `json:"type"`
	From  string         `json:"from"`
	To    string         `json:"to"`
	Attrs map[string]any `json:"attrs,omitempty"`
}

// GraphConflict preserves duplicate-ID anomalies instead of overwriting last-write-wins.
type GraphConflict struct {
	Kind        string `json:"kind"`
	EntityID    string `json:"entity_id"`
	NodeID      string `json:"node_id"`
	Occurrences int    `json:"occurrences"`
	Reason      string `json:"reason"`
}

// GraphSummary surfaces health status and unresolved findings at the top of output.
type GraphSummary struct {
	Status                    string   `json:"status"`
	NodeCount                 int      `json:"node_count"`
	EdgeCount                 int      `json:"edge_count"`
	ClaimCount                int      `json:"claim_count"`
	EvidenceCount             int      `json:"evidence_count"`
	GateCount                 int      `json:"gate_count"`
	LegacyUnchained           bool     `json:"legacy_unchained,omitempty"`
	UnresolvedFindings        []string `json:"unresolved_findings,omitempty"`
	UnsupportedClaims         []string `json:"unsupported_claims,omitempty"`
	StaleEvidence             []string `json:"stale_evidence,omitempty"`
	UnapprovedGates           []string `json:"unapproved_gates,omitempty"`
	DanglingRefs              []string `json:"dangling_refs,omitempty"`
	DuplicateIDs              []string `json:"duplicate_ids,omitempty"`
	SupersedesCycles          []string `json:"supersedes_cycles,omitempty"`
	SupersededClaimIssues     []string `json:"superseded_claim_issues,omitempty"`
	LedgerIntegrityViolations []string `json:"ledger_integrity_violations,omitempty"`
}

// Graph is the pure deterministic projection derived from CaseState (+ optional SLO/ContextPack).
type Graph struct {
	GraphVersion int             `json:"graph_version"`
	CaseID       string          `json:"case_id,omitempty"`
	Nodes        []GraphNode     `json:"nodes"`
	Edges        []GraphEdge     `json:"edges"`
	Conflicts    []GraphConflict `json:"conflicts,omitempty"`
	Cycles       [][]string      `json:"cycles,omitempty"`
	Summary      GraphSummary    `json:"summary"`
}

// SubgraphResult holds a bounded BFS neighborhood around StartNode.
type SubgraphResult struct {
	GraphVersion int             `json:"graph_version"`
	StartNode    string          `json:"start_node"`
	Depth        int             `json:"depth"`
	MaxNodes     int             `json:"max_nodes"`
	MaxEdges     int             `json:"max_edges"`
	Truncated    bool            `json:"truncated"`
	Nodes        []GraphNode     `json:"nodes"`
	Edges        []GraphEdge     `json:"edges"`
	Conflicts    []GraphConflict `json:"conflicts,omitempty"`
}

// GraphNodeID builds a namespaced node identifier (<kind>:<id>).
func GraphNodeID(kind, id string) string {
	return kind + ":" + id
}

// ProjectGraph deterministically derives an operational graph from CaseState
// and optional SLO metadata. It is pure and performs no I/O or wall-clock reads;
// now is used exclusively for evidence TTL freshness evaluation.
func ProjectGraph(state CaseState, slo *SLO, now time.Time) Graph {
	return ProjectGraphWithOptions(state, slo, now, VerifyCloseOptions{})
}

// ProjectGraphWithOptions deterministically derives an operational graph with
// optional cryptographic verification of human gate approvals against an ApproverRegistry.
func ProjectGraphWithOptions(state CaseState, slo *SLO, now time.Time, opts VerifyCloseOptions) Graph {
	b := newGraphBuilder(state, slo, now, opts)
	return b.build()
}

type edgeKey struct {
	typ  string
	from string
	to   string
}

type actorRecord struct {
	id               string
	kind             string
	identityVerified bool
}

type graphBuilder struct {
	state CaseState
	slo   *SLO
	now   time.Time
	opts  VerifyCloseOptions

	nodes     map[string]GraphNode
	edges     map[edgeKey]GraphEdge
	actors    map[string]*actorRecord
	conflicts map[string]*GraphConflict

	evidences     map[string]Evidence
	evidenceOrder []string
	evidenceCount map[string]int

	claims       map[string]Claim
	claimOrder   []string
	claimCount   map[string]int
	supersededBy map[string][]string

	gates        map[string]GateDecision
	gateOrder    []string
	gateCount    map[string]int
	gateEntryIdx map[string]LedgerEntry

	serviceName  string
	effectiveSLO *SLO
	caseID       string

	summary GraphSummary
	cycles  [][]string
}

func newGraphBuilder(state CaseState, slo *SLO, now time.Time, opts VerifyCloseOptions) *graphBuilder {
	return &graphBuilder{
		state:         state,
		slo:           slo,
		now:           now,
		opts:          opts,
		nodes:         make(map[string]GraphNode),
		edges:         make(map[edgeKey]GraphEdge),
		actors:        make(map[string]*actorRecord),
		conflicts:     make(map[string]*GraphConflict),
		evidences:     make(map[string]Evidence),
		evidenceCount: make(map[string]int),
		claims:        make(map[string]Claim),
		claimCount:    make(map[string]int),
		supersededBy:  make(map[string][]string),
		gates:         make(map[string]GateDecision),
		gateCount:     make(map[string]int),
		gateEntryIdx:  make(map[string]LedgerEntry),
	}
}

func (b *graphBuilder) build() Graph {
	b.resolveCaseAndServiceContext()
	b.collectEntities()
	b.projectServiceAndSLO()
	b.projectEvidences()
	b.projectClaimsAndSupersession()
	b.projectGatesAndActions()
	b.projectActors()
	b.finalizeSummary()

	return Graph{
		GraphVersion: GraphSchemaVersion,
		CaseID:       b.caseID,
		Nodes:        b.sortedNodes(),
		Edges:        b.sortedEdges(),
		Conflicts:    b.sortedConflicts(),
		Cycles:       b.cycles,
		Summary:      b.summary,
	}
}

func (b *graphBuilder) resolveCaseAndServiceContext() {
	b.caseID = strings.TrimSpace(b.state.CaseID)
	if b.caseID == "" && b.state.ContextPack != nil {
		b.caseID = strings.TrimSpace(b.state.ContextPack.CaseID)
	}

	if b.slo != nil && strings.TrimSpace(b.slo.Service) != "" {
		cp := *b.slo
		b.effectiveSLO = &cp
		b.serviceName = strings.TrimSpace(cp.Service)
	} else if b.state.ContextPack != nil {
		if svc := strings.TrimSpace(b.state.ContextPack.Service); svc != "" {
			b.serviceName = svc
		}
		if sloSvc := strings.TrimSpace(b.state.ContextPack.SLO.Service); sloSvc != "" {
			cp := b.state.ContextPack.SLO
			b.effectiveSLO = &cp
			if b.serviceName == "" {
				b.serviceName = sloSvc
			}
		}
	}
}

func (b *graphBuilder) collectEntities() {
	if len(b.state.Entries) > 0 {
		for _, entry := range b.state.Entries {
			if actorID := strings.TrimSpace(entry.ActorID); actorID != "" {
				kind := normalizeActorKindForGraph(entry.ActorKind)
				b.registerActor(actorID, kind, false)
			}
			switch entry.Type {
			case EntryTypeEvidence:
				if entry.Evidence == nil {
					continue
				}
				ev := *entry.Evidence
				b.evidenceCount[ev.ID]++
				if b.evidenceCount[ev.ID] == 1 {
					b.evidences[ev.ID] = ev
					b.evidenceOrder = append(b.evidenceOrder, ev.ID)
				} else {
					b.recordConflict(NodeKindEvidence, ev.ID, b.evidenceCount[ev.ID])
				}
			case EntryTypeClaim:
				if entry.Claim == nil {
					continue
				}
				c := *entry.Claim
				b.claimCount[c.ID]++
				if b.claimCount[c.ID] == 1 {
					b.claims[c.ID] = c
					b.claimOrder = append(b.claimOrder, c.ID)
				} else {
					b.recordConflict(NodeKindClaim, c.ID, b.claimCount[c.ID])
				}
			case EntryTypeGate:
				if entry.Gate == nil {
					continue
				}
				g := *entry.Gate
				b.gateCount[g.ID]++
				if b.gateCount[g.ID] == 1 {
					b.gates[g.ID] = g
					b.gateOrder = append(b.gateOrder, g.ID)
					b.gateEntryIdx[g.ID] = entry
				} else {
					b.recordConflict(NodeKindGate, g.ID, b.gateCount[g.ID])
				}
			}
		}
		return
	}

	// Fallback for CaseState constructed directly in memory without Entries.
	evIDs := make([]string, 0, len(b.state.Evidences))
	for id := range b.state.Evidences {
		evIDs = append(evIDs, id)
	}
	sort.Strings(evIDs)
	for _, id := range evIDs {
		b.evidences[id] = b.state.Evidences[id]
		b.evidenceOrder = append(b.evidenceOrder, id)
		b.evidenceCount[id] = 1
	}

	for _, c := range b.state.Claims {
		b.claimCount[c.ID]++
		if b.claimCount[c.ID] == 1 {
			b.claims[c.ID] = c
			b.claimOrder = append(b.claimOrder, c.ID)
		} else {
			b.recordConflict(NodeKindClaim, c.ID, b.claimCount[c.ID])
		}
	}

	for _, g := range b.state.Gates {
		b.gateCount[g.ID]++
		if b.gateCount[g.ID] == 1 {
			b.gates[g.ID] = g
			b.gateOrder = append(b.gateOrder, g.ID)
		} else {
			b.recordConflict(NodeKindGate, g.ID, b.gateCount[g.ID])
		}
	}
}

func (b *graphBuilder) recordConflict(kind, entityID string, count int) {
	nid := GraphNodeID(kind, entityID)
	b.conflicts[nid] = &GraphConflict{
		Kind:        kind,
		EntityID:    entityID,
		NodeID:      nid,
		Occurrences: count,
		Reason:      fmt.Sprintf("duplicate %s id %q (%d occurrences)", kind, entityID, count),
	}
}

func (b *graphBuilder) registerActor(id, kind string, identityVerified bool) {
	rec, exists := b.actors[id]
	if !exists {
		b.actors[id] = &actorRecord{
			id:               id,
			kind:             kind,
			identityVerified: identityVerified,
		}
		return
	}
	if rec.kind == ActorKindUnknown && kind != ActorKindUnknown {
		rec.kind = kind
	}
	if identityVerified {
		rec.identityVerified = true
	}
}

func (b *graphBuilder) addEdge(edgeType, from, to string, attrs map[string]any) {
	key := edgeKey{typ: edgeType, from: from, to: to}
	if _, exists := b.edges[key]; exists {
		return
	}
	b.edges[key] = GraphEdge{
		Type:  edgeType,
		From:  from,
		To:    to,
		Attrs: attrs,
	}
}

func (b *graphBuilder) projectServiceAndSLO() {
	if b.serviceName != "" {
		svcNodeID := GraphNodeID(NodeKindService, b.serviceName)
		b.nodes[svcNodeID] = GraphNode{
			ID:    svcNodeID,
			Kind:  NodeKindService,
			Label: b.serviceName,
		}
	}
	if b.effectiveSLO != nil && strings.TrimSpace(b.effectiveSLO.Service) != "" {
		sloSvc := strings.TrimSpace(b.effectiveSLO.Service)
		sloNodeID := GraphNodeID(NodeKindSLO, sloSvc)
		attrs := map[string]any{
			"service":                    sloSvc,
			"objective":                  b.effectiveSLO.Objective,
			"error_budget_remaining_pct": b.effectiveSLO.ErrorBudgetRemainingPct,
			"burn_rate_1h":               b.effectiveSLO.BurnRate1h,
			"burn_rate_6h":               b.effectiveSLO.BurnRate6h,
		}
		if strings.TrimSpace(b.effectiveSLO.Window) != "" {
			attrs["window"] = strings.TrimSpace(b.effectiveSLO.Window)
		}
		if strings.TrimSpace(b.effectiveSLO.CUJ) != "" {
			attrs["cuj"] = strings.TrimSpace(b.effectiveSLO.CUJ)
		}
		b.nodes[sloNodeID] = GraphNode{
			ID:    sloNodeID,
			Kind:  NodeKindSLO,
			Label: sloSvc,
			Attrs: attrs,
		}
	}
}

func (b *graphBuilder) projectEvidences() {
	for _, id := range b.evidenceOrder {
		ev := b.evidences[id]
		nid := GraphNodeID(NodeKindEvidence, ev.ID)
		fresh := IsEvidenceFresh(ev, b.now)
		conflicted := b.evidenceCount[ev.ID] > 1
		b.nodes[nid] = GraphNode{
			ID:    nid,
			Kind:  NodeKindEvidence,
			Label: ev.Summary,
			Attrs: map[string]any{
				"source":      ev.Source,
				"method":      ev.Method,
				"fresh":       fresh,
				"ttl_seconds": ev.TTLSeconds,
				"missing":     false,
				"conflicted":  conflicted,
			},
		}
		if !fresh {
			b.summary.StaleEvidence = append(b.summary.StaleEvidence, nid)
		}
		if b.serviceName != "" {
			b.addEdge(EdgeTypeCollectedFrom, nid, GraphNodeID(NodeKindService, b.serviceName), nil)
		}
	}
}

func (b *graphBuilder) projectClaimsAndSupersession() {
	// Index supersedes edges first so every claim knows whether it is superseded.
	for _, id := range b.claimOrder {
		c := b.claims[id]
		sup := strings.TrimSpace(c.SupersedesID)
		if sup == "" {
			continue
		}
		b.supersededBy[sup] = append(b.supersededBy[sup], c.ID)
	}
	for oldID := range b.supersededBy {
		sort.Strings(b.supersededBy[oldID])
	}

	// Detect cycles in supersedes edges deterministically.
	b.cycles = detectSupersedesCycles(b.claims)
	cycleNodeSet := make(map[string]struct{})
	for _, cycle := range b.cycles {
		b.summary.SupersedesCycles = append(b.summary.SupersedesCycles, strings.Join(cycle, " -> "))
		for _, nid := range cycle {
			cycleNodeSet[nid] = struct{}{}
		}
	}

	// Detect forked/ambiguous supersession (multiple claims superseding the same claim).
	oldIDs := make([]string, 0, len(b.supersededBy))
	for oldID := range b.supersededBy {
		oldIDs = append(oldIDs, oldID)
	}
	sort.Strings(oldIDs)
	for _, oldID := range oldIDs {
		if len(b.supersededBy[oldID]) > 1 {
			b.summary.SupersededClaimIssues = append(b.summary.SupersededClaimIssues,
				fmt.Sprintf("claim %s is superseded by multiple claims (%s); cannot resolve single latest active claim",
					oldID, strings.Join(b.supersededBy[oldID], ", ")))
		}
	}

	// Emit claim nodes, supports edges, supersedes edges, dangling nodes, and about edges.
	for _, id := range b.claimOrder {
		c := b.claims[id]
		cid := GraphNodeID(NodeKindClaim, c.ID)
		superseded := len(b.supersededBy[c.ID]) > 0
		conflicted := b.claimCount[c.ID] > 1

		attrs := map[string]any{
			"claim_type": c.Type,
			"statement":  c.Statement,
			"superseded": superseded,
			"missing":    false,
			"conflicted": conflicted,
		}
		if sup := strings.TrimSpace(c.SupersedesID); sup != "" {
			attrs["supersedes_id"] = sup
		}
		b.nodes[cid] = GraphNode{
			ID:    cid,
			Kind:  NodeKindClaim,
			Label: c.Statement,
			Attrs: attrs,
		}

		if b.serviceName != "" {
			b.addEdge(EdgeTypeAbout, cid, GraphNodeID(NodeKindService, b.serviceName), nil)
		}

		// Supersedes edge (claim:<new> -> claim:<old>).
		if sup := strings.TrimSpace(c.SupersedesID); sup != "" {
			targetID := GraphNodeID(NodeKindClaim, sup)
			b.addEdge(EdgeTypeSupersedes, cid, targetID, nil)
			if _, exists := b.claims[sup]; !exists {
				if _, nodeExists := b.nodes[targetID]; !nodeExists {
					b.nodes[targetID] = GraphNode{
						ID:    targetID,
						Kind:  NodeKindClaim,
						Label: sup,
						Attrs: map[string]any{
							"missing": true,
						},
					}
				}
				b.summary.DanglingRefs = append(b.summary.DanglingRefs,
					fmt.Sprintf("%s -> %s (missing superseded claim)", cid, targetID))
			}
		}

		// Evidence supports edges (evidence:<evID> -> claim:<c.ID>).
		hasExistingEvidence := false
		hasFreshEvidence := false
		for _, rawEvID := range c.EvidenceIDs {
			evID := strings.TrimSpace(rawEvID)
			evNodeID := GraphNodeID(NodeKindEvidence, evID)
			b.addEdge(EdgeTypeSupports, evNodeID, cid, nil)

			ev, exists := b.evidences[evID]
			if !exists {
				if _, nodeExists := b.nodes[evNodeID]; !nodeExists {
					b.nodes[evNodeID] = GraphNode{
						ID:    evNodeID,
						Kind:  NodeKindEvidence,
						Label: evID,
						Attrs: map[string]any{
							"missing": true,
						},
					}
				}
				b.summary.DanglingRefs = append(b.summary.DanglingRefs,
					fmt.Sprintf("%s -> %s (missing evidence)", cid, evNodeID))

				// Detect if a claim mistakenly referenced a superseded claim ID in evidence_ids.
				bareClaimID := strings.TrimPrefix(evID, NodeKindClaim+":")
				if len(b.supersededBy[bareClaimID]) > 0 {
					b.summary.SupersededClaimIssues = append(b.summary.SupersededClaimIssues,
						fmt.Sprintf("claim %s depends on superseded claim %s", c.ID, bareClaimID))
				}
				continue
			}
			hasExistingEvidence = true
			if IsEvidenceFresh(ev, b.now) {
				hasFreshEvidence = true
			}
		}

		// Record unsupported claims in summary.
		switch c.Type {
		case ClaimTypeFact:
			if len(c.EvidenceIDs) == 0 || !hasExistingEvidence {
				b.summary.UnsupportedClaims = append(b.summary.UnsupportedClaims,
					fmt.Sprintf("%s (fact lacks existing evidence)", cid))
			}
		case ClaimTypeHypothesis:
			if strings.TrimSpace(c.FalsificationCondition) == "" {
				b.summary.UnsupportedClaims = append(b.summary.UnsupportedClaims,
					fmt.Sprintf("%s (hypothesis lacks falsification_condition)", cid))
			}
		case ClaimTypeRecovery:
			if !b.isCleanlySupersededByFreshRecovery(c.ID, cycleNodeSet) {
				if len(c.EvidenceIDs) == 0 || !hasExistingEvidence {
					b.summary.UnsupportedClaims = append(b.summary.UnsupportedClaims,
						fmt.Sprintf("%s (recovery lacks existing evidence)", cid))
				} else if !hasFreshEvidence {
					b.summary.UnsupportedClaims = append(b.summary.UnsupportedClaims,
						fmt.Sprintf("%s (recovery lacks fresh evidence)", cid))
				}
			}
		default:
			b.summary.UnsupportedClaims = append(b.summary.UnsupportedClaims,
				fmt.Sprintf("%s (unknown claim type %q)", cid, c.Type))
		}
	}
}

func (b *graphBuilder) isCleanlySupersededByFreshRecovery(claimID string, cycleNodes map[string]struct{}) bool {
	if _, inCycle := cycleNodes[GraphNodeID(NodeKindClaim, claimID)]; inCycle {
		return false
	}
	curr := claimID
	visited := map[string]struct{}{curr: {}}
	for {
		nexts := b.supersededBy[curr]
		if len(nexts) != 1 {
			if curr == claimID {
				return false
			}
			if len(nexts) > 1 {
				return false
			}
			// Reached unique latest active descendant curr.
			latest, ok := b.claims[curr]
			if !ok || latest.Type != ClaimTypeRecovery {
				return false
			}
			if len(latest.EvidenceIDs) == 0 {
				return false
			}
			for _, evID := range latest.EvidenceIDs {
				ev, exists := b.evidences[evID]
				if !exists || !IsEvidenceFresh(ev, b.now) {
					return false
				}
			}
			return true
		}
		next := nexts[0]
		if _, seen := visited[next]; seen {
			return false
		}
		if _, inCycle := cycleNodes[GraphNodeID(NodeKindClaim, next)]; inCycle {
			return false
		}
		visited[next] = struct{}{}
		curr = next
	}
}

func (b *graphBuilder) projectGatesAndActions() {
	latestByAction := make(map[string]GateDecision)
	for _, id := range b.gateOrder {
		g := b.gates[id]
		entry := b.gateEntryIdx[id]
		gid := GraphNodeID(NodeKindGate, g.ID)
		conflicted := b.gateCount[g.ID] > 1

		signed := strings.TrimSpace(g.Signature) != ""
		identityVerified := false
		if b.opts.Approvers != nil && signed {
			if VerifyGateSignature(g, b.opts.Approvers) == nil {
				identityVerified = true
			}
		}
		selfReported := !identityVerified

		actorKind := normalizeActorKindForGraph(g.ActorKind)
		if actorKind == ActorKindUnknown {
			actorKind = normalizeActorKindForGraph(entry.ActorKind)
		}
		actorID := strings.TrimSpace(g.ActorID)
		if actorID == "" {
			actorID = strings.TrimSpace(g.Approver)
		}
		if actorID == "" {
			actorID = strings.TrimSpace(entry.ActorID)
		}
		if actorID == "" {
			actorID = ActorKindUnknown
		}

		attrs := map[string]any{
			"status":            g.Status,
			"action":            g.Action,
			"approver":          g.Approver,
			"actor_kind":        actorKind,
			"signed":            signed,
			"identity_verified": identityVerified,
			"self_reported":     selfReported,
			"conflicted":        conflicted,
		}
		if keyID := strings.TrimSpace(g.ApproverKeyID); keyID != "" {
			attrs["approver_key_id"] = keyID
		}
		b.nodes[gid] = GraphNode{
			ID:    gid,
			Kind:  NodeKindGate,
			Label: g.Action,
			Attrs: attrs,
		}

		// Action node and approves/rejects edge.
		actID := GraphNodeID(NodeKindAction, g.Action)
		if _, exists := b.nodes[actID]; !exists {
			b.nodes[actID] = GraphNode{
				ID:    actID,
				Kind:  NodeKindAction,
				Label: g.Action,
			}
		}
		switch g.Status {
		case GateStatusApproved:
			b.addEdge(EdgeTypeApproves, gid, actID, nil)
		case GateStatusRejected:
			b.addEdge(EdgeTypeRejects, gid, actID, nil)
		}
		if b.serviceName != "" {
			b.addEdge(EdgeTypeAffects, actID, GraphNodeID(NodeKindService, b.serviceName), nil)
		}

		// Actor node and decided_by edge.
		b.registerActor(actorID, actorKind, identityVerified)
		b.addEdge(EdgeTypeDecidedBy, gid, GraphNodeID(NodeKindActor, actorID), nil)

		latestByAction[g.Action] = g
	}

	actions := make([]string, 0, len(latestByAction))
	for act := range latestByAction {
		actions = append(actions, act)
	}
	sort.Strings(actions)
	hasApproved := false
	for _, act := range actions {
		dec := latestByAction[act]
		if dec.Status == GateStatusApproved {
			hasApproved = true
		} else {
			b.summary.UnapprovedGates = append(b.summary.UnapprovedGates,
				fmt.Sprintf("%s for action %q is %s", GraphNodeID(NodeKindGate, dec.ID), act, dec.Status))
		}
	}
	if b.state.ContextPack != nil && b.state.ContextPack.Autonomy.RequiresHumanGate && !hasApproved {
		b.summary.UnapprovedGates = append(b.summary.UnapprovedGates,
			"human gate required by autonomy policy but no approved gate exists")
	}
}

func (b *graphBuilder) projectActors() {
	for id, rec := range b.actors {
		nid := GraphNodeID(NodeKindActor, id)
		b.nodes[nid] = GraphNode{
			ID:    nid,
			Kind:  NodeKindActor,
			Label: id,
			Attrs: map[string]any{
				"kind":              rec.kind,
				"self_reported":     !rec.identityVerified,
				"identity_verified": rec.identityVerified,
			},
		}
	}
}

func (b *graphBuilder) finalizeSummary() {
	b.summary.NodeCount = len(b.nodes)
	b.summary.EdgeCount = len(b.edges)
	b.summary.ClaimCount = len(b.claims)
	b.summary.EvidenceCount = len(b.evidences)
	b.summary.GateCount = len(b.gates)
	b.summary.LegacyUnchained = b.state.LegacyUnchained

	for _, c := range b.sortedConflicts() {
		b.summary.DuplicateIDs = append(b.summary.DuplicateIDs, c.Reason)
	}
	// Include any duplicate IDs recorded on state if not already represented.
	for _, dup := range b.state.DuplicateIDs {
		already := false
		for _, existing := range b.summary.DuplicateIDs {
			if strings.Contains(dup, existing) || strings.Contains(existing, dup) {
				already = true
				break
			}
		}
		if !already && len(b.conflicts) == 0 {
			b.summary.DuplicateIDs = append(b.summary.DuplicateIDs, dup)
		}
	}

	b.summary.LedgerIntegrityViolations = dedupSortedStrings(b.state.LedgerIntegrityViolations)
	b.summary.UnsupportedClaims = dedupSortedStrings(b.summary.UnsupportedClaims)
	b.summary.StaleEvidence = dedupSortedStrings(b.summary.StaleEvidence)
	b.summary.UnapprovedGates = dedupSortedStrings(b.summary.UnapprovedGates)
	b.summary.DanglingRefs = dedupSortedStrings(b.summary.DanglingRefs)
	b.summary.DuplicateIDs = dedupSortedStrings(b.summary.DuplicateIDs)
	b.summary.SupersedesCycles = dedupSortedStrings(b.summary.SupersedesCycles)
	b.summary.SupersededClaimIssues = dedupSortedStrings(b.summary.SupersededClaimIssues)

	var findings []string
	if b.summary.ClaimCount == 0 {
		findings = append(findings, "no claims recorded (vacuous close)")
	}
	for _, item := range b.summary.LedgerIntegrityViolations {
		findings = append(findings, "integrity: "+item)
	}
	for _, item := range b.summary.DuplicateIDs {
		findings = append(findings, "duplicate: "+item)
	}
	for _, item := range b.summary.DanglingRefs {
		findings = append(findings, "dangling: "+item)
	}
	for _, item := range b.summary.SupersedesCycles {
		findings = append(findings, "cycle: "+item)
	}
	for _, item := range b.summary.SupersededClaimIssues {
		findings = append(findings, "superseded: "+item)
	}
	for _, item := range b.summary.UnsupportedClaims {
		findings = append(findings, "unsupported: "+item)
	}
	for _, item := range b.summary.UnapprovedGates {
		findings = append(findings, "gate: "+item)
	}
	b.summary.UnresolvedFindings = dedupSortedStrings(findings)
	if len(b.summary.UnresolvedFindings) == 0 {
		b.summary.Status = GraphStatusHealthy
	} else {
		b.summary.Status = GraphStatusViolations
	}
}

func (b *graphBuilder) sortedNodes() []GraphNode {
	out := make([]GraphNode, 0, len(b.nodes))
	for _, n := range b.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

func (b *graphBuilder) sortedEdges() []GraphEdge {
	out := make([]GraphEdge, 0, len(b.edges))
	for _, e := range b.edges {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

func (b *graphBuilder) sortedConflicts() []GraphConflict {
	if len(b.conflicts) == 0 {
		return nil
	}
	out := make([]GraphConflict, 0, len(b.conflicts))
	for _, c := range b.conflicts {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].EntityID < out[j].EntityID
	})
	return out
}

func normalizeActorKindForGraph(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case ActorKindHuman:
		return ActorKindHuman
	case ActorKindAgent:
		return ActorKindAgent
	case ActorKindSystem:
		return ActorKindSystem
	default:
		return ActorKindUnknown
	}
}

func detectSupersedesCycles(claims map[string]Claim) [][]string {
	ids := make([]string, 0, len(claims))
	for id := range claims {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	seenCycles := make(map[string][]string)
	for _, start := range ids {
		path := []string{start}
		posInPath := map[string]int{start: 0}
		curr := start
		for {
			c, ok := claims[curr]
			if !ok {
				break
			}
			next := strings.TrimSpace(c.SupersedesID)
			if next == "" {
				break
			}
			if idx, inPath := posInPath[next]; inPath {
				cycleIDs := canonicalizeCycle(path[idx:])
				key := strings.Join(cycleIDs, "->")
				seenCycles[key] = cycleIDs
				break
			}
			if _, exists := claims[next]; !exists {
				break
			}
			posInPath[next] = len(path)
			path = append(path, next)
			curr = next
		}
	}

	if len(seenCycles) == 0 {
		return nil
	}
	keys := make([]string, 0, len(seenCycles))
	for k := range seenCycles {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, seenCycles[k])
	}
	return out
}

func canonicalizeCycle(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	minIdx := 0
	for i := 1; i < len(raw); i++ {
		if raw[i] < raw[minIdx] {
			minIdx = i
		}
	}
	out := make([]string, 0, len(raw)+1)
	for i := 0; i < len(raw); i++ {
		id := raw[(minIdx+i)%len(raw)]
		out = append(out, GraphNodeID(NodeKindClaim, id))
	}
	out = append(out, GraphNodeID(NodeKindClaim, raw[minIdx]))
	return out
}

func dedupSortedStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	cp := make([]string, len(items))
	copy(cp, items)
	sort.Strings(cp)
	out := cp[:0]
	for _, item := range cp {
		if len(out) == 0 || out[len(out)-1] != item {
			out = append(out, item)
		}
	}
	return out
}

// FormatGraphSummary renders a human-readable summary placing overall health
// status and all unresolved findings at the top.
func FormatGraphSummary(g Graph) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Graph Summary (schema v%d): STATUS=%s\n", g.GraphVersion, strings.ToUpper(g.Summary.Status)))
	if g.CaseID != "" {
		sb.WriteString(fmt.Sprintf("Case: %s\n", g.CaseID))
	}
	sb.WriteString(fmt.Sprintf("Counts: nodes=%d edges=%d claims=%d evidence=%d gates=%d\n",
		g.Summary.NodeCount, g.Summary.EdgeCount, g.Summary.ClaimCount, g.Summary.EvidenceCount, g.Summary.GateCount))
	if g.Summary.LegacyUnchained {
		sb.WriteString("Mode: legacy-unchained (read-compatible; no SHA-256 hash chain present)\n")
	}

	writeSection := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		sb.WriteString(fmt.Sprintf("\n%s (%d):\n", title, len(items)))
		for _, item := range items {
			sb.WriteString("  - " + item + "\n")
		}
	}

	if len(g.Summary.UnresolvedFindings) == 0 {
		sb.WriteString("\nFindings: none (all graph checks healthy)\n")
	} else {
		writeSection("Unresolved Findings", g.Summary.UnresolvedFindings)
	}
	writeSection("Unsupported Claims", g.Summary.UnsupportedClaims)
	writeSection("Stale Evidence", g.Summary.StaleEvidence)
	writeSection("Unapproved / Missing Gates", g.Summary.UnapprovedGates)
	writeSection("Dangling References", g.Summary.DanglingRefs)
	writeSection("Duplicate ID Conflicts", g.Summary.DuplicateIDs)
	writeSection("Supersedes Cycles", g.Summary.SupersedesCycles)
	writeSection("Superseded Claim Issues", g.Summary.SupersededClaimIssues)
	writeSection("Ledger Integrity Violations", g.Summary.LedgerIntegrityViolations)

	return sb.String()
}

type ndjsonMetaRecord struct {
	RecordType   string       `json:"record_type"`
	GraphVersion int          `json:"graph_version"`
	CaseID       string       `json:"case_id,omitempty"`
	Summary      GraphSummary `json:"summary"`
}

type ndjsonNodeRecord struct {
	RecordType string         `json:"record_type"`
	ID         string         `json:"id"`
	Kind       string         `json:"kind"`
	Label      string         `json:"label,omitempty"`
	Attrs      map[string]any `json:"attrs,omitempty"`
}

type ndjsonEdgeRecord struct {
	RecordType string         `json:"record_type"`
	Type       string         `json:"type"`
	From       string         `json:"from"`
	To         string         `json:"to"`
	Attrs      map[string]any `json:"attrs,omitempty"`
}

type ndjsonConflictRecord struct {
	RecordType  string `json:"record_type"`
	Kind        string `json:"kind"`
	EntityID    string `json:"entity_id"`
	NodeID      string `json:"node_id"`
	Occurrences int    `json:"occurrences"`
	Reason      string `json:"reason"`
}

type ndjsonCycleRecord struct {
	RecordType string   `json:"record_type"`
	Nodes      []string `json:"nodes"`
}

// EncodeGraphNDJSON encodes a Graph into deterministic newline-delimited JSON
// with one record per line ("meta", "node", "edge", "conflict", "cycle").
func EncodeGraphNDJSON(g Graph) ([]byte, error) {
	var buf bytes.Buffer
	writeLine := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
		return nil
	}

	if err := writeLine(ndjsonMetaRecord{
		RecordType:   "meta",
		GraphVersion: g.GraphVersion,
		CaseID:       g.CaseID,
		Summary:      g.Summary,
	}); err != nil {
		return nil, err
	}
	for _, n := range g.Nodes {
		if err := writeLine(ndjsonNodeRecord{
			RecordType: "node",
			ID:         n.ID,
			Kind:       n.Kind,
			Label:      n.Label,
			Attrs:      n.Attrs,
		}); err != nil {
			return nil, err
		}
	}
	for _, e := range g.Edges {
		if err := writeLine(ndjsonEdgeRecord{
			RecordType: "edge",
			Type:       e.Type,
			From:       e.From,
			To:         e.To,
			Attrs:      e.Attrs,
		}); err != nil {
			return nil, err
		}
	}
	for _, c := range g.Conflicts {
		if err := writeLine(ndjsonConflictRecord{
			RecordType:  "conflict",
			Kind:        c.Kind,
			EntityID:    c.EntityID,
			NodeID:      c.NodeID,
			Occurrences: c.Occurrences,
			Reason:      c.Reason,
		}); err != nil {
			return nil, err
		}
	}
	for _, cycle := range g.Cycles {
		if err := writeLine(ndjsonCycleRecord{
			RecordType: "cycle",
			Nodes:      cycle,
		}); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

type ndjsonSubgraphMetaRecord struct {
	RecordType   string `json:"record_type"`
	GraphVersion int    `json:"graph_version"`
	StartNode    string `json:"start_node"`
	Depth        int    `json:"depth"`
	MaxNodes     int    `json:"max_nodes"`
	MaxEdges     int    `json:"max_edges"`
	Truncated    bool   `json:"truncated"`
}

// EncodeSubgraphNDJSON encodes a SubgraphResult into deterministic NDJSON.
func EncodeSubgraphNDJSON(sub SubgraphResult) ([]byte, error) {
	var buf bytes.Buffer
	writeLine := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
		return nil
	}
	if err := writeLine(ndjsonSubgraphMetaRecord{
		RecordType:   "meta",
		GraphVersion: sub.GraphVersion,
		StartNode:    sub.StartNode,
		Depth:        sub.Depth,
		MaxNodes:     sub.MaxNodes,
		MaxEdges:     sub.MaxEdges,
		Truncated:    sub.Truncated,
	}); err != nil {
		return nil, err
	}
	for _, n := range sub.Nodes {
		if err := writeLine(ndjsonNodeRecord{
			RecordType: "node",
			ID:         n.ID,
			Kind:       n.Kind,
			Label:      n.Label,
			Attrs:      n.Attrs,
		}); err != nil {
			return nil, err
		}
	}
	for _, e := range sub.Edges {
		if err := writeLine(ndjsonEdgeRecord{
			RecordType: "edge",
			Type:       e.Type,
			From:       e.From,
			To:         e.To,
			Attrs:      e.Attrs,
		}); err != nil {
			return nil, err
		}
	}
	for _, c := range sub.Conflicts {
		if err := writeLine(ndjsonConflictRecord{
			RecordType:  "conflict",
			Kind:        c.Kind,
			EntityID:    c.EntityID,
			NodeID:      c.NodeID,
			Occurrences: c.Occurrences,
			Reason:      c.Reason,
		}); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// QuerySubgraph performs a deterministic bounded BFS up to depth hops in both
// edge directions starting from startID, capping results at maxNodes/maxEdges.
func QuerySubgraph(g Graph, startID string, depth int, maxNodes int, maxEdges int) (SubgraphResult, error) {
	if depth < 0 {
		return SubgraphResult{}, errors.New("query depth must be non-negative")
	}
	if maxNodes <= 0 {
		maxNodes = DefaultQueryMaxNodes
	}
	if maxEdges <= 0 {
		maxEdges = DefaultQueryMaxEdges
	}

	nodeByID := make(map[string]GraphNode, len(g.Nodes))
	for _, n := range g.Nodes {
		nodeByID[n.ID] = n
	}
	if _, ok := nodeByID[startID]; !ok {
		return SubgraphResult{}, fmt.Errorf("node %q not found in graph", startID)
	}

	// Build undirected sorted neighbor lists for deterministic BFS traversal.
	adjSet := make(map[string]map[string]struct{}, len(g.Nodes))
	addNeighbor := func(a, b string) {
		if adjSet[a] == nil {
			adjSet[a] = make(map[string]struct{})
		}
		adjSet[a][b] = struct{}{}
	}
	for _, e := range g.Edges {
		addNeighbor(e.From, e.To)
		addNeighbor(e.To, e.From)
	}
	adj := make(map[string][]string, len(adjSet))
	for id, set := range adjSet {
		neighbors := make([]string, 0, len(set))
		for nb := range set {
			neighbors = append(neighbors, nb)
		}
		sort.Strings(neighbors)
		adj[id] = neighbors
	}

	type queueItem struct {
		id  string
		hop int
	}
	visited := map[string]struct{}{startID: {}}
	queue := []queueItem{{id: startID, hop: 0}}
	truncated := false

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		if curr.hop >= depth {
			continue
		}
		for _, nb := range adj[curr.id] {
			if _, seen := visited[nb]; seen {
				continue
			}
			if len(visited) >= maxNodes {
				truncated = true
				continue
			}
			visited[nb] = struct{}{}
			queue = append(queue, queueItem{id: nb, hop: curr.hop + 1})
		}
	}

	nodes := make([]GraphNode, 0, len(visited))
	for id := range visited {
		if n, ok := nodeByID[id]; ok {
			nodes = append(nodes, n)
		}
	}
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].ID < nodes[j].ID
	})

	var edges []GraphEdge
	for _, e := range g.Edges {
		_, okFrom := visited[e.From]
		_, okTo := visited[e.To]
		if okFrom && okTo {
			if len(edges) >= maxEdges {
				truncated = true
				break
			}
			edges = append(edges, e)
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Type != edges[j].Type {
			return edges[i].Type < edges[j].Type
		}
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		return edges[i].To < edges[j].To
	})

	var conflicts []GraphConflict
	for _, c := range g.Conflicts {
		if _, ok := visited[c.NodeID]; ok {
			conflicts = append(conflicts, c)
		}
	}

	return SubgraphResult{
		GraphVersion: g.GraphVersion,
		StartNode:    startID,
		Depth:        depth,
		MaxNodes:     maxNodes,
		MaxEdges:     maxEdges,
		Truncated:    truncated,
		Nodes:        nodes,
		Edges:        edges,
		Conflicts:    conflicts,
	}, nil
}
