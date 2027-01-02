package gate

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// VerifyClose deterministically validates all close invariants for a case by
// projecting the ledger into its operational graph.
func VerifyClose(state CaseState, now time.Time) CloseVerificationResult {
	return VerifyCloseWithOptions(state, now, VerifyCloseOptions{})
}

// VerifyCloseWithOptions validates all graph-based close invariants alongside
// hash-chain integrity and optional Ed25519 human gate signature verification.
func VerifyCloseWithOptions(state CaseState, now time.Time, opts VerifyCloseOptions) CloseVerificationResult {
	g := ProjectGraphWithOptions(state, nil, now, opts)
	var violations []string

	// Ledger hash-chain integrity violations (chained ledgers).
	violations = append(violations, state.LedgerIntegrityViolations...)

	// Invariant 7: duplicate ID conflicts (evidence / claim / gate).
	if len(g.Conflicts) > 0 {
		for _, c := range g.Conflicts {
			violations = append(violations, c.Reason)
		}
	} else {
		violations = append(violations, state.DuplicateIDs...)
	}

	// Invariant 1: zero claims cannot vacuously close a case.
	if g.Summary.ClaimCount == 0 {
		violations = append(violations, "at least one claim is required to close a case")
	}

	// Invariants 2, 3, 4, 6, 8: claim support, freshness, falsification,
	// dangling references, supersedes cycles, and superseded-claim dependencies.
	violations = append(violations, verifyGraphClaimsAndSupersession(state, g, now)...)

	// Invariant 5 + cryptographic human-only gate verification.
	violations = append(violations, verifyGatesWithOptions(state, opts)...)

	return CloseVerificationResult{
		Passed:     len(violations) == 0,
		Violations: violations,
	}
}

func verifyGraphClaimsAndSupersession(state CaseState, g Graph, now time.Time) []string {
	var violations []string

	nodeByID := make(map[string]GraphNode, len(g.Nodes))
	for _, n := range g.Nodes {
		nodeByID[n.ID] = n
	}

	// Map incoming supports edges (claimNodeID -> []evidenceNodeID) and supersedes edges.
	supportsByClaim := make(map[string][]string)
	supersedesByClaim := make(map[string][]string)
	supersededBy := make(map[string][]string)
	for _, e := range g.Edges {
		switch e.Type {
		case EdgeTypeSupports:
			supportsByClaim[e.To] = append(supportsByClaim[e.To], e.From)
		case EdgeTypeSupersedes:
			supersedesByClaim[e.From] = append(supersedesByClaim[e.From], e.To)
			oldID := strings.TrimPrefix(e.To, NodeKindClaim+":")
			newID := strings.TrimPrefix(e.From, NodeKindClaim+":")
			supersededBy[oldID] = append(supersededBy[oldID], newID)
		}
	}

	// Index canonical claims by ID (first-seen order, matching graph projection).
	claimByID := make(map[string]Claim, len(state.Claims))
	var claimOrder []string
	if len(state.Entries) > 0 {
		for _, entry := range state.Entries {
			if entry.Type == EntryTypeClaim && entry.Claim != nil {
				if _, exists := claimByID[entry.Claim.ID]; !exists {
					claimByID[entry.Claim.ID] = *entry.Claim
					claimOrder = append(claimOrder, entry.Claim.ID)
				}
			}
		}
	} else {
		for _, c := range state.Claims {
			if _, exists := claimByID[c.ID]; !exists {
				claimByID[c.ID] = c
				claimOrder = append(claimOrder, c.ID)
			}
		}
	}

	cycleNodeSet := make(map[string]struct{})
	for _, cycle := range g.Cycles {
		violations = append(violations, fmt.Sprintf("supersedes cycle detected: %s", strings.Join(cycle, " -> ")))
		for _, nid := range cycle {
			cycleNodeSet[nid] = struct{}{}
		}
	}

	for _, claimID := range claimOrder {
		claim := claimByID[claimID]
		cid := GraphNodeID(NodeKindClaim, claim.ID)

		// Dangling supersedes_id reference (Invariant 6).
		for _, targetNodeID := range supersedesByClaim[cid] {
			if targetNode, ok := nodeByID[targetNodeID]; ok && boolAttr(targetNode.Attrs, "missing") {
				violations = append(violations, fmt.Sprintf("dangling reference: claim %s supersedes missing claim %s",
					claim.ID, strings.TrimPrefix(targetNodeID, NodeKindClaim+":")))
			}
		}

		// Claim type-specific graph invariants (Invariants 2, 3, 4, 6).
		evNodeIDs := supportsByClaim[cid]
		switch claim.Type {
		case ClaimTypeFact:
			if len(evNodeIDs) == 0 {
				violations = append(violations, fmt.Sprintf("fact claim %s lacks evidence_ids", claim.ID))
				continue
			}
			for _, evNodeID := range evNodeIDs {
				evNode := nodeByID[evNodeID]
				evRawID := strings.TrimPrefix(evNodeID, NodeKindEvidence+":")
				if boolAttr(evNode.Attrs, "missing") {
					violations = append(violations, fmt.Sprintf("fact claim %s references missing evidence %s (dangling reference)", claim.ID, evRawID))
				}
			}
		case ClaimTypeHypothesis:
			if strings.TrimSpace(claim.FalsificationCondition) == "" {
				violations = append(violations, fmt.Sprintf("hypothesis claim %s lacks falsification_condition", claim.ID))
			}
		case ClaimTypeRecovery:
			if len(evNodeIDs) == 0 {
				violations = append(violations, fmt.Sprintf("recovery claim %s lacks fresh evidence", claim.ID))
				continue
			}
			supersededFresh := isClaimCleanlySupersededByFreshRecovery(claim.ID, claimByID, state.Evidences, supersededBy, cycleNodeSet, now)
			for _, evNodeID := range evNodeIDs {
				evNode := nodeByID[evNodeID]
				evRawID := strings.TrimPrefix(evNodeID, NodeKindEvidence+":")
				if boolAttr(evNode.Attrs, "missing") {
					violations = append(violations, fmt.Sprintf("recovery claim %s references missing evidence %s (dangling reference)", claim.ID, evRawID))
					continue
				}
				if !boolAttr(evNode.Attrs, "fresh") && !supersededFresh {
					violations = append(violations, fmt.Sprintf("recovery claim %s evidence %s is stale", claim.ID, evRawID))
				}
			}
		default:
			violations = append(violations, fmt.Sprintf("claim %s has unknown type %q", claim.ID, claim.Type))
		}
	}

	// Superseded-claim dependency issues (Invariant 8).
	violations = append(violations, g.Summary.SupersededClaimIssues...)

	return violations
}

func isClaimCleanlySupersededByFreshRecovery(
	claimID string,
	claims map[string]Claim,
	evidences map[string]Evidence,
	supersededBy map[string][]string,
	cycleNodes map[string]struct{},
	now time.Time,
) bool {
	if _, inCycle := cycleNodes[GraphNodeID(NodeKindClaim, claimID)]; inCycle {
		return false
	}
	curr := claimID
	visited := map[string]struct{}{curr: {}}
	for {
		nexts := supersededBy[curr]
		if len(nexts) != 1 {
			if curr == claimID || len(nexts) > 1 {
				return false
			}
			latest, ok := claims[curr]
			if !ok || latest.Type != ClaimTypeRecovery || len(latest.EvidenceIDs) == 0 {
				return false
			}
			for _, evID := range latest.EvidenceIDs {
				ev, exists := evidences[evID]
				if !exists || !IsEvidenceFresh(ev, now) {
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

func boolAttr(attrs map[string]any, key string) bool {
	if attrs == nil {
		return false
	}
	v, ok := attrs[key].(bool)
	return ok && v
}

func verifyGatesWithOptions(state CaseState, opts VerifyCloseOptions) []string {
	var violations []string
	requiresGate := state.ContextPack != nil && state.ContextPack.Autonomy.RequiresHumanGate
	if opts.RequireSignedGates && opts.Approvers == nil && (len(state.Gates) > 0 || requiresGate) {
		violations = append(violations, "signed human gates are required but no approver registry was provided")
	}

	latestByAction := make(map[string]GateDecision)
	hasValidApproved := false
	allowLegacyOmittedActor := state.LegacyUnchained && opts.Approvers == nil && !opts.RequireSignedGates

	for _, decision := range state.Gates {
		gateValid := true
		actor := strings.ToLower(strings.TrimSpace(decision.ActorKind))
		switch {
		case actor == ActorKindAgent:
			violations = append(violations, fmt.Sprintf("gate %s for action %q was submitted by agent (actor_kind=%q); human-only approval required", decision.ID, decision.Action, decision.ActorKind))
			gateValid = false
		case actor == "" && allowLegacyOmittedActor:
			// Backward-compatible legacy unchained ledger without actor_kind metadata.
		case actor != ActorKindHuman:
			violations = append(violations, fmt.Sprintf("gate %s for action %q has invalid actor_kind %q; must be %q", decision.ID, decision.Action, decision.ActorKind, ActorKindHuman))
			gateValid = false
		}

		if err := ValidateGateDecision(decision); err != nil {
			violations = append(violations, fmt.Sprintf("gate %s invalid: %v", decision.ID, err))
			gateValid = false
		}

		hasSigMeta := strings.TrimSpace(decision.Signature) != "" || strings.TrimSpace(decision.ApproverKeyID) != ""
		if opts.Approvers != nil {
			if err := VerifyGateSignature(decision, opts.Approvers); err != nil {
				violations = append(violations, fmt.Sprintf("gate %s signature verification failed: %v", decision.ID, err))
				gateValid = false
			}
		} else if hasSigMeta {
			violations = append(violations, fmt.Sprintf("gate %s carries cryptographic signature metadata but no approver registry was provided to verify it", decision.ID))
			gateValid = false
		}

		latestByAction[decision.Action] = decision
		if decision.Status == GateStatusApproved && gateValid {
			hasValidApproved = true
		}
	}

	actions := make([]string, 0, len(latestByAction))
	for action := range latestByAction {
		actions = append(actions, action)
	}
	sort.Strings(actions)
	for _, action := range actions {
		decision := latestByAction[action]
		if decision.Status != GateStatusApproved {
			violations = append(violations, fmt.Sprintf("gate for action %q is %s (not approved)", action, decision.Status))
		}
	}

	if requiresGate && !hasValidApproved {
		violations = append(violations, "human gate is required by autonomy policy but no approved gate exists")
	}
	return violations
}
