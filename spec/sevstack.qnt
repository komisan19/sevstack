// -*- mode: Bluespec; -*-

/*
 * sevstack formal specification (Quint / TLA+ family).
 *
 * Models the sevstack Go control plane (internal/gate) as an executable state
 * machine with safety invariants verified by `quint typecheck`, `quint test`,
 * `quint run --invariant=safetyInv`, and replayed against the real Go
 * implementation via Informal Trace Format (ITF) conformance tests in
 * `internal/gate/spec_conformance_test.go`.
 *
 * Thresholds and rules mirror:
 *   - internal/gate/types.go   (constants, risk axes, burn/budget thresholds)
 *   - internal/gate/pack.go    (ComputeAutonomyPolicy)
 *   - internal/gate/watch.go   (telemetry blindness -> human-gate)
 *   - internal/gate/ledger.go  (append-only hash chain, monotonic seq, unique IDs)
 *   - internal/gate/gate.go    (human-only gates, non-trivial rationale, acks, signatures)
 *   - internal/gate/close.go   (non-vacuous verify-close invariants)
 *   - internal/gate/hook.go    (read-only / human-gate PreToolUse hook safety)
 */
module sevstack {

  // =========================================================================
  // Domain Constants (mirroring internal/gate/types.go & pack.go)
  // =========================================================================

  pure val MODE_INCIDENT = "incident"
  pure val MODE_CHANGE_RISK = "change-risk"

  pure val REV_REVERSIBLE = "reversible"
  pure val REV_PARTIAL = "partially-reversible"
  pure val REV_IRREVERSIBLE = "irreversible"

  pure val BLAST_LOW = "low"
  pure val BLAST_MEDIUM = "medium"
  pure val BLAST_HIGH = "high"
  pure val BLAST_CRITICAL = "critical"

  pure val LEVEL_AUTO = "auto"
  pure val LEVEL_SUPERVISED = "supervised"
  pure val LEVEL_HUMAN_GATE = "human-gate"
  pure val LEVEL_FREEZE = "freeze"

  pure val CLAIM_FACT = "fact"
  pure val CLAIM_HYPOTHESIS = "hypothesis"
  pure val CLAIM_RECOVERY = "recovery"

  pure val GATE_APPROVED = "approved"
  pure val GATE_REJECTED = "rejected"

  pure val ACTOR_HUMAN = "human"
  pure val ACTOR_AGENT = "agent"

  pure val ENTRY_EVIDENCE = "evidence"
  pure val ENTRY_CLAIM = "claim"
  pure val ENTRY_GATE = "gate"

  pure val HOOK_ALLOW = "allow"
  pure val HOOK_DENY = "deny"

  // Burn rates scaled x10 for exact integer arithmetic in Quint:
  // 144 => 14.4x, 60 => 6.0x, 20 => 2.0x.
  pure val BURN_CRITICAL_X10 = 144
  pure val BURN_HIGH_X10 = 60
  pure val BURN_ELEVATED_X10 = 20
  pure val BUDGET_FREEZE = 0
  pure val BUDGET_LOW = 20

  // Acknowledgement keys (mirroring internal/gate/pack.go).
  pure val ACK_BLAST = "blast_radius_assessed"
  pure val ACK_ROLLBACK = "rollback_plan_verified"
  pure val ACK_STAKEHOLDER = "stakeholder_notified"
  pure val ACK_BUDGET_EXHAUSTED = "error_budget_exhausted_ack"
  pure val ACK_EMERGENCY = "emergency_override_approved"
  pure val ACK_BUDGET_IMPACT = "error_budget_impact_reviewed"
  pure val ACK_CANARY = "canary_plan_verified"
  pure val ACK_BURN_RATE = "burn_rate_monitored"

  // Finite simulation domains for bounded model checking & random traces.
  pure val TRUSTED_KEYS: Set[str] = Set("alice-key", "bob-key")
  pure val ALL_KEYS: Set[str] = Set("alice-key", "bob-key", "untrusted-key")
  pure val EVIDENCE_IDS: Set[str] = Set("ev-1", "ev-2", "ev-3")
  pure val CLAIM_IDS: Set[str] = Set("c-1", "c-2", "c-3")
  pure val GATE_IDS: Set[str] = Set("g-1", "g-2", "g-3")
  pure val GATE_ACTIONS: Set[str] = Set("deploy-prod", "rollback-prod")

  // =========================================================================
  // Data Types
  // =========================================================================

  type AutonomyPolicy = {
    level: str,
    readOnlyEnforced: bool,
    requiresHumanGate: bool,
    requiredAcks: Set[str],
  }

  type EvidenceRec = {
    id: str,
    collectedAt: int,
    ttlSeconds: int,
  }

  type ClaimRec = {
    id: str,
    claimType: str,
    evidenceIds: Set[str],
    hasFalsification: bool,
  }

  type GateRec = {
    id: str,
    action: str,
    blastRadius: str,
    reversibility: str,
    budgetPct: int,
    status: str,
    ackItems: Set[str],
    rationaleOk: bool,
    actorKind: str,
    approverKeyId: str,
    signatureValid: bool,
    ledgerTipHash: int,
  }

  type LedgerRec = {
    seq: int,
    prevHash: int,
    hash: int,
    entryType: str,
    refId: str,
  }

  // Captures the exact action + parameters executed at each transition so
  // Go conformance tests can replay arbitrary ITF traces deterministically.
  type StepEvent = {
    kind: str,
    mode: str,
    reversibility: str,
    blastRadius: str,
    budgetPct: int,
    burn1hX10: int,
    burn6hX10: int,
    telemetryBlind: bool,
    entityId: str,
    claimType: str,
    evidenceId: str,
    hasFalsification: bool,
    ttlSeconds: int,
    gateAction: str,
    gateStatus: str,
    actorKind: str,
    approverKeyId: str,
    rationaleOk: bool,
    acksComplete: bool,
    signatureValid: bool,
    isMutating: bool,
    isRollback: bool,
    clockDelta: int,
  }

  pure val EMPTY_EVENT: StepEvent = {
    kind: "init",
    mode: MODE_INCIDENT,
    reversibility: REV_REVERSIBLE,
    blastRadius: BLAST_HIGH,
    budgetPct: 50,
    burn1hX10: 10,
    burn6hX10: 10,
    telemetryBlind: false,
    entityId: "",
    claimType: "",
    evidenceId: "",
    hasFalsification: false,
    ttlSeconds: 0,
    gateAction: "",
    gateStatus: "",
    actorKind: "",
    approverKeyId: "",
    rationaleOk: false,
    acksComplete: false,
    signatureValid: false,
    isMutating: false,
    isRollback: false,
    clockDelta: 0,
  }

  // =========================================================================
  // Pure Domain Functions (1:1 with internal/gate)
  // =========================================================================

  // Mirrors internal/gate/pack.go:computeIncidentPolicy
  pure def computeIncidentPolicy(rev: str, br: str): AutonomyPolicy =
    if (rev == REV_IRREVERSIBLE or br == BLAST_CRITICAL) {
      level: LEVEL_HUMAN_GATE,
      readOnlyEnforced: true,
      requiresHumanGate: true,
      requiredAcks: Set(ACK_BLAST, ACK_ROLLBACK, ACK_STAKEHOLDER),
    } else if (rev == REV_PARTIAL or br == BLAST_HIGH) {
      level: LEVEL_HUMAN_GATE,
      readOnlyEnforced: true,
      requiresHumanGate: true,
      requiredAcks: Set(ACK_BLAST, ACK_ROLLBACK),
    } else if (br == BLAST_MEDIUM) {
      level: LEVEL_SUPERVISED,
      readOnlyEnforced: false,
      requiresHumanGate: false,
      requiredAcks: Set(ACK_BLAST),
    } else {
      level: LEVEL_AUTO,
      readOnlyEnforced: false,
      requiresHumanGate: false,
      requiredAcks: Set(),
    }

  // Mirrors internal/gate/pack.go:computeChangeRiskPolicy & watch.go:markBlindStatus
  pure def computeChangeRiskPolicy(
    budgetPct: int,
    burn1hX10: int,
    burn6hX10: int,
    blind: bool
  ): AutonomyPolicy =
    if (blind) {
      level: LEVEL_HUMAN_GATE,
      readOnlyEnforced: true,
      requiresHumanGate: true,
      requiredAcks: Set(ACK_BUDGET_IMPACT, ACK_ROLLBACK),
    } else if (budgetPct <= BUDGET_FREEZE or burn1hX10 >= BURN_CRITICAL_X10) {
      level: LEVEL_FREEZE,
      readOnlyEnforced: true,
      requiresHumanGate: true,
      requiredAcks: Set(ACK_BUDGET_EXHAUSTED, ACK_EMERGENCY, ACK_ROLLBACK),
    } else if (budgetPct < BUDGET_LOW or burn1hX10 >= BURN_HIGH_X10 or burn6hX10 >= BURN_HIGH_X10) {
      level: LEVEL_HUMAN_GATE,
      readOnlyEnforced: true,
      requiresHumanGate: true,
      requiredAcks: Set(ACK_BUDGET_IMPACT, ACK_CANARY),
    } else if (burn1hX10 >= BURN_ELEVATED_X10 or burn6hX10 >= BURN_ELEVATED_X10) {
      level: LEVEL_SUPERVISED,
      readOnlyEnforced: false,
      requiresHumanGate: false,
      requiredAcks: Set(ACK_BURN_RATE),
    } else {
      level: LEVEL_AUTO,
      readOnlyEnforced: false,
      requiresHumanGate: false,
      requiredAcks: Set(),
    }

  pure def computeAutonomy(
    m: str,
    rev: str,
    br: str,
    budgetPct: int,
    burn1hX10: int,
    burn6hX10: int,
    blind: bool
  ): AutonomyPolicy =
    if (m == MODE_CHANGE_RISK) {
      computeChangeRiskPolicy(budgetPct, burn1hX10, burn6hX10, blind)
    } else {
      computeIncidentPolicy(rev, br)
    }

  // Mirrors internal/gate/gate.go:RequiredAckItems
  pure def requiredGateAcks(br: str, rev: str, budgetPct: int): Set[str] =
    (if (rev == REV_IRREVERSIBLE or br == BLAST_CRITICAL) {
      Set(ACK_BLAST, ACK_ROLLBACK, ACK_STAKEHOLDER)
    } else if (rev == REV_PARTIAL or br == BLAST_HIGH) {
      Set(ACK_BLAST, ACK_ROLLBACK)
    } else {
      Set()
    }).union(
      if (budgetPct <= BUDGET_FREEZE) {
        Set(ACK_BUDGET_EXHAUSTED, ACK_EMERGENCY)
      } else if (budgetPct < BUDGET_LOW) {
        Set(ACK_BUDGET_IMPACT)
      } else {
        Set()
      }
    )

  // Mirrors internal/gate/ledger.go:IsEvidenceFresh
  pure def isEvidenceFresh(ev: EvidenceRec, now: int): bool =
    and {
      ev.ttlSeconds > 0,
      now >= ev.collectedAt,
      now - ev.collectedAt <= ev.ttlSeconds,
    }

  // Algebraic hash model for the Quint ledger (Go uses SHA-256 over canonical JSON).
  pure def computeHash(prevHash: int, seq: int): int =
    prevHash * 17 + seq * 31 + 7

  pure def tipHashOf(entries: List[LedgerRec]): int =
    if (entries.length() == 0) 0 else entries.nth(entries.length() - 1).hash

  // Mirrors internal/gate/ledger.go:VerifyLedgerEntries (monotonic seq & hash chain)
  pure def ledgerChainValid(entries: List[LedgerRec]): bool =
    entries.indices().forall(i => and {
      entries.nth(i).seq == i + 1,
      if (i == 0) entries.nth(i).prevHash == 0 else entries.nth(i).prevHash == entries.nth(i - 1).hash,
      entries.nth(i).hash == computeHash(entries.nth(i).prevHash, entries.nth(i).seq),
    })

  // Mirrors internal/gate/ledger.go duplicate ID rejection across evidence/claim/gate.
  pure def noDuplicateLedgerIds(entries: List[LedgerRec]): bool =
    entries.indices().forall(i =>
      entries.indices().forall(j =>
        (i != j and entries.nth(i).entryType == entries.nth(j).entryType)
          implies entries.nth(i).refId != entries.nth(j).refId
      )
    )

  pure def hasLedgerId(entries: List[LedgerRec], etype: str, rid: str): bool =
    entries.indices().exists(i => entries.nth(i).entryType == etype and entries.nth(i).refId == rid)

  // Mirrors internal/gate/gate.go:ValidateGateDecision + crypto.go:VerifyGateSignature
  pure def isValidGate(g: GateRec, requireSigned: bool): bool =
    and {
      g.id != "",
      g.action != "",
      g.actorKind == ACTOR_HUMAN,
      g.rationaleOk,
      g.status == GATE_APPROVED or g.status == GATE_REJECTED,
      (g.status == GATE_APPROVED) implies requiredGateAcks(g.blastRadius, g.reversibility, g.budgetPct).subseteq(g.ackItems),
      requireSigned implies (TRUSTED_KEYS.contains(g.approverKeyId) and g.signatureValid),
    }

  // Mirrors internal/gate/ledger.go:ValidateClaim
  pure def isStructurallyValidClaim(c: ClaimRec): bool =
    and {
      c.id != "",
      or {
        c.claimType == CLAIM_FACT and c.evidenceIds.size() > 0,
        c.claimType == CLAIM_HYPOTHESIS and c.hasFalsification,
        c.claimType == CLAIM_RECOVERY and c.evidenceIds.size() > 0,
      },
    }

  // Mirrors internal/gate/close.go:verifyClaim
  pure def claimSatisfiesClose(c: ClaimRec, evs: str -> EvidenceRec, now: int): bool =
    if (c.claimType == CLAIM_FACT) {
      c.evidenceIds.size() > 0 and c.evidenceIds.forall(id => evs.keys().contains(id))
    } else if (c.claimType == CLAIM_HYPOTHESIS) {
      c.hasFalsification
    } else if (c.claimType == CLAIM_RECOVERY) {
      c.evidenceIds.size() > 0 and c.evidenceIds.forall(id =>
        evs.keys().contains(id) and isEvidenceFresh(evs.get(id), now)
      )
    } else {
      false
    }

  // Mirrors internal/gate/close.go:verifyGatesWithOptions (latest gate per action must be approved)
  pure def allLatestGatesApproved(gs: List[GateRec]): bool =
    gs.indices().forall(i =>
      not(gs.indices().exists(j => j > i and gs.nth(j).action == gs.nth(i).action))
        implies gs.nth(i).status == GATE_APPROVED
    )

  pure def hasApprovedValidGate(gs: List[GateRec], requireSigned: bool): bool =
    gs.indices().exists(i => gs.nth(i).status == GATE_APPROVED and isValidGate(gs.nth(i), requireSigned))

  // Mirrors internal/gate/gate.go:VerifyApprovedGateStrict
  pure def isGateApprovedInLedger(
    gs: List[GateRec],
    gid: str,
    requireSigned: bool,
    tampered: bool
  ): bool =
    and {
      not(tampered),
      gid != "",
      gs.indices().exists(i => and {
        gs.nth(i).id == gid,
        gs.nth(i).status == GATE_APPROVED,
        isValidGate(gs.nth(i), requireSigned),
        gs.indices().forall(j =>
          (j > i and gs.nth(j).action == gs.nth(i).action) implies gs.nth(j).status == GATE_APPROVED
        ),
      }),
    }

  // Mirrors internal/gate/hook.go:EvaluateHook
  pure def evalHook(
    isMutating: bool,
    readOnly: bool,
    gid: str,
    requireSigned: bool,
    gs: List[GateRec],
    tampered: bool
  ): str =
    if (not(isMutating)) {
      HOOK_ALLOW
    } else if (not(readOnly) and gid == "" and not(requireSigned)) {
      HOOK_ALLOW
    } else if (gid == "") {
      HOOK_DENY
    } else if (isGateApprovedInLedger(gs, gid, requireSigned, tampered)) {
      HOOK_ALLOW
    } else {
      HOOK_DENY
    }

  // Mirrors internal/gate/close.go:VerifyCloseWithOptions
  pure def canClose(
    pol: AutonomyPolicy,
    evs: str -> EvidenceRec,
    cs: List[ClaimRec],
    gs: List[GateRec],
    entries: List[LedgerRec],
    tampered: bool,
    requireSigned: bool,
    now: int
  ): bool =
    and {
      not(tampered),
      ledgerChainValid(entries),
      noDuplicateLedgerIds(entries),
      cs.length() > 0,
      cs.indices().forall(i => claimSatisfiesClose(cs.nth(i), evs, now)),
      gs.indices().forall(i => isValidGate(gs.nth(i), requireSigned)),
      allLatestGatesApproved(gs),
      pol.requiresHumanGate implies hasApprovedValidGate(gs, requireSigned),
    }

  // =========================================================================
  // State Variables
  // =========================================================================

  var mode: str
  var reversibility: str
  var blastRadius: str
  var budgetPct: int
  var burn1hX10: int
  var burn6hX10: int
  var telemetryBlind: bool
  var autonomy: AutonomyPolicy
  var clock: int
  var ledger: List[LedgerRec]
  var evidences: str -> EvidenceRec
  var claims: List[ClaimRec]
  var gates: List[GateRec]
  var ledgerTampered: bool
  var requireSignedGates: bool
  var lastHookMutating: bool
  var lastHookReadOnly: bool
  var lastHookGateId: str
  var lastHookDecision: str
  var caseClosed: bool
  var closedAt: int
  var lastOpAccepted: bool
  var lastEvent: StepEvent

  // =========================================================================
  // Initial State
  // =========================================================================

  action init = all {
    mode' = MODE_INCIDENT,
    reversibility' = REV_REVERSIBLE,
    blastRadius' = BLAST_HIGH,
    budgetPct' = 50,
    burn1hX10' = 10,
    burn6hX10' = 10,
    telemetryBlind' = false,
    autonomy' = computeAutonomy(MODE_INCIDENT, REV_REVERSIBLE, BLAST_HIGH, 50, 10, 10, false),
    clock' = 1000,
    ledger' = List(),
    evidences' = Map(),
    claims' = List(),
    gates' = List(),
    ledgerTampered' = false,
    requireSignedGates' = true,
    lastHookMutating' = false,
    lastHookReadOnly' = true,
    lastHookGateId' = "",
    lastHookDecision' = HOOK_ALLOW,
    caseClosed' = false,
    closedAt' = 0,
    lastOpAccepted' = true,
    lastEvent' = EMPTY_EVENT,
  }

  // =========================================================================
  // Actions
  // =========================================================================

  // Recomputes autonomy policy from operational mode, risk axes, SLO burn/budget,
  // and telemetry blindness. Blocked once the case is closed.
  action configurePolicy(
    m: str,
    rev: str,
    br: str,
    budget: int,
    b1h: int,
    b6h: int,
    blind: bool
  ): bool =
    if (caseClosed) {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger,
        evidences' = evidences,
        claims' = claims,
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = false,
        lastEvent' = {
          kind: "configure_policy",
          mode: m,
          reversibility: rev,
          blastRadius: br,
          budgetPct: budget,
          burn1hX10: b1h,
          burn6hX10: b6h,
          telemetryBlind: blind,
          ...EMPTY_EVENT
        },
      }
    } else {
      all {
        mode' = m,
        reversibility' = rev,
        blastRadius' = br,
        budgetPct' = budget,
        burn1hX10' = b1h,
        burn6hX10' = b6h,
        telemetryBlind' = blind,
        autonomy' = computeAutonomy(m, rev, br, budget, b1h, b6h, blind),
        clock' = clock,
        ledger' = ledger,
        evidences' = evidences,
        claims' = claims,
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = true,
        lastEvent' = {
          kind: "configure_policy",
          mode: m,
          reversibility: rev,
          blastRadius: br,
          budgetPct: budget,
          burn1hX10: b1h,
          burn6hX10: b6h,
          telemetryBlind: blind,
          ...EMPTY_EVENT
        },
      }
    }

  // Appends an evidence record to the hash-chained ledger.
  // Rejects duplicate evidence IDs, non-positive TTL, closed cases, or tampered ledgers.
  action appendEvidence(evId: str, ttl: int): bool =
    if (and {
      not(caseClosed),
      not(ledgerTampered),
      evId != "",
      ttl > 0,
      not(hasLedgerId(ledger, ENTRY_EVIDENCE, evId)),
    }) {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger.append({
          seq: ledger.length() + 1,
          prevHash: tipHashOf(ledger),
          hash: computeHash(tipHashOf(ledger), ledger.length() + 1),
          entryType: ENTRY_EVIDENCE,
          refId: evId,
        }),
        evidences' = evidences.put(evId, { id: evId, collectedAt: clock, ttlSeconds: ttl }),
        claims' = claims,
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = true,
        lastEvent' = {
          kind: "append_evidence",
          entityId: evId,
          ttlSeconds: ttl,
          ...EMPTY_EVENT
        },
      }
    } else {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger,
        evidences' = evidences,
        claims' = claims,
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = false,
        lastEvent' = {
          kind: "append_evidence",
          entityId: evId,
          ttlSeconds: ttl,
          ...EMPTY_EVENT
        },
      }
    }

  // Appends a fact, hypothesis, or recovery claim to the ledger.
  // Rejects duplicate claim IDs, structurally invalid claims, closed cases, or tampered ledgers.
  action appendClaim(cid: str, ctype: str, evId: str, hasFalsif: bool): bool =
    if (and {
      not(caseClosed),
      not(ledgerTampered),
      not(hasLedgerId(ledger, ENTRY_CLAIM, cid)),
      isStructurallyValidClaim({
        id: cid,
        claimType: ctype,
        evidenceIds: if (evId == "") Set() else Set(evId),
        hasFalsification: hasFalsif,
      }),
    }) {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger.append({
          seq: ledger.length() + 1,
          prevHash: tipHashOf(ledger),
          hash: computeHash(tipHashOf(ledger), ledger.length() + 1),
          entryType: ENTRY_CLAIM,
          refId: cid,
        }),
        evidences' = evidences,
        claims' = claims.append({
          id: cid,
          claimType: ctype,
          evidenceIds: if (evId == "") Set() else Set(evId),
          hasFalsification: hasFalsif,
        }),
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = true,
        lastEvent' = {
          kind: "append_claim",
          entityId: cid,
          claimType: ctype,
          evidenceId: evId,
          hasFalsification: hasFalsif,
          ...EMPTY_EVENT
        },
      }
    } else {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger,
        evidences' = evidences,
        claims' = claims,
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = false,
        lastEvent' = {
          kind: "append_claim",
          entityId: cid,
          claimType: ctype,
          evidenceId: evId,
          hasFalsification: hasFalsif,
          ...EMPTY_EVENT
        },
      }
    }

  // Records a human gate decision (signed when requireSignedGates is true).
  // Rejects agent self-approval, untrusted/invalid signatures, trivial rationale,
  // missing acks, duplicate gate IDs, closed cases, or tampered ledgers.
  // Rollback mitigation actions are allowed even when budgetPct <= 0 as long as
  // a human approver provides valid rationale, acks, and trusted signature.
  action recordGate(
    gid: str,
    act: str,
    status: str,
    actor: str,
    keyId: str,
    ratOk: bool,
    acksComplete: bool,
    sigOk: bool
  ): bool =
    if (and {
      not(caseClosed),
      not(ledgerTampered),
      not(hasLedgerId(ledger, ENTRY_GATE, gid)),
      isValidGate({
        id: gid,
        action: act,
        blastRadius: blastRadius,
        reversibility: reversibility,
        budgetPct: budgetPct,
        status: status,
        ackItems: if (acksComplete) requiredGateAcks(blastRadius, reversibility, budgetPct) else Set(),
        rationaleOk: ratOk,
        actorKind: actor,
        approverKeyId: keyId,
        signatureValid: sigOk,
        ledgerTipHash: tipHashOf(ledger),
      }, requireSignedGates),
    }) {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger.append({
          seq: ledger.length() + 1,
          prevHash: tipHashOf(ledger),
          hash: computeHash(tipHashOf(ledger), ledger.length() + 1),
          entryType: ENTRY_GATE,
          refId: gid,
        }),
        evidences' = evidences,
        claims' = claims,
        gates' = gates.append({
          id: gid,
          action: act,
          blastRadius: blastRadius,
          reversibility: reversibility,
          budgetPct: budgetPct,
          status: status,
          ackItems: if (acksComplete) requiredGateAcks(blastRadius, reversibility, budgetPct) else Set(),
          rationaleOk: ratOk,
          actorKind: actor,
          approverKeyId: keyId,
          signatureValid: sigOk,
          ledgerTipHash: tipHashOf(ledger),
        }),
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = true,
        lastEvent' = {
          kind: "record_gate",
          entityId: gid,
          gateAction: act,
          gateStatus: status,
          actorKind: actor,
          approverKeyId: keyId,
          rationaleOk: ratOk,
          acksComplete: acksComplete,
          signatureValid: sigOk,
          ...EMPTY_EVENT
        },
      }
    } else {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger,
        evidences' = evidences,
        claims' = claims,
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = false,
        lastEvent' = {
          kind: "record_gate",
          entityId: gid,
          gateAction: act,
          gateStatus: status,
          actorKind: actor,
          approverKeyId: keyId,
          rationaleOk: ratOk,
          acksComplete: acksComplete,
          signatureValid: sigOk,
          ...EMPTY_EVENT
        },
      }
    }

  // Evaluates the PreToolUse hook for a read-only, mutating, or rollback command.
  action checkHook(isMut: bool, isRb: bool, gid: str): bool = all {
    mode' = mode,
    reversibility' = reversibility,
    blastRadius' = blastRadius,
    budgetPct' = budgetPct,
    burn1hX10' = burn1hX10,
    burn6hX10' = burn6hX10,
    telemetryBlind' = telemetryBlind,
    autonomy' = autonomy,
    clock' = clock,
    ledger' = ledger,
    evidences' = evidences,
    claims' = claims,
    gates' = gates,
    ledgerTampered' = ledgerTampered,
    requireSignedGates' = requireSignedGates,
    lastHookMutating' = isMut,
    lastHookReadOnly' = autonomy.readOnlyEnforced,
    lastHookGateId' = gid,
    lastHookDecision' = evalHook(isMut, autonomy.readOnlyEnforced, gid, requireSignedGates, gates, ledgerTampered),
    caseClosed' = caseClosed,
    closedAt' = closedAt,
    lastOpAccepted' = true,
    lastEvent' = {
      kind: "check_hook",
      entityId: gid,
      isMutating: isMut,
      isRollback: isRb,
      ...EMPTY_EVENT
    },
  }

  // Advances monotonic wall clock to exercise evidence TTL expiry.
  action advanceClock(delta: int): bool = all {
    delta > 0,
    mode' = mode,
    reversibility' = reversibility,
    blastRadius' = blastRadius,
    budgetPct' = budgetPct,
    burn1hX10' = burn1hX10,
    burn6hX10' = burn6hX10,
    telemetryBlind' = telemetryBlind,
    autonomy' = autonomy,
    clock' = clock + delta,
    ledger' = ledger,
    evidences' = evidences,
    claims' = claims,
    gates' = gates,
    ledgerTampered' = ledgerTampered,
    requireSignedGates' = requireSignedGates,
    lastHookMutating' = lastHookMutating,
    lastHookReadOnly' = lastHookReadOnly,
    lastHookGateId' = lastHookGateId,
    lastHookDecision' = lastHookDecision,
    caseClosed' = caseClosed,
    closedAt' = closedAt,
    lastOpAccepted' = true,
    lastEvent' = {
      kind: "advance_clock",
      clockDelta: delta,
      ...EMPTY_EVENT
    },
  }

  // Models external tampering with ledger.jsonl (line edit / deletion / reordering).
  // Once tampered, hook checks deny gated mutations and close verification fails.
  action tamperLedger =
    if (ledger.length() > 0 and not(caseClosed)) {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger,
        evidences' = evidences,
        claims' = claims,
        gates' = gates,
        ledgerTampered' = true,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = false,
        lastHookReadOnly' = autonomy.readOnlyEnforced,
        lastHookGateId' = "",
        lastHookDecision' = HOOK_DENY,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = true,
        lastEvent' = {
          ...EMPTY_EVENT,
          kind: "tamper_ledger",
        },
      }
    } else {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger,
        evidences' = evidences,
        claims' = claims,
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = false,
        lastEvent' = {
          ...EMPTY_EVENT,
          kind: "tamper_ledger",
        },
      }
    }

  // Attempts to close the case via VerifyClose. Transitions caseClosed to true
  // if and only if all close invariants hold.
  action attemptClose =
    if (not(caseClosed) and canClose(autonomy, evidences, claims, gates, ledger, ledgerTampered, requireSignedGates, clock)) {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger,
        evidences' = evidences,
        claims' = claims,
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = true,
        closedAt' = clock,
        lastOpAccepted' = true,
        lastEvent' = {
          ...EMPTY_EVENT,
          kind: "attempt_close",
        },
      }
    } else {
      all {
        mode' = mode,
        reversibility' = reversibility,
        blastRadius' = blastRadius,
        budgetPct' = budgetPct,
        burn1hX10' = burn1hX10,
        burn6hX10' = burn6hX10,
        telemetryBlind' = telemetryBlind,
        autonomy' = autonomy,
        clock' = clock,
        ledger' = ledger,
        evidences' = evidences,
        claims' = claims,
        gates' = gates,
        ledgerTampered' = ledgerTampered,
        requireSignedGates' = requireSignedGates,
        lastHookMutating' = lastHookMutating,
        lastHookReadOnly' = lastHookReadOnly,
        lastHookGateId' = lastHookGateId,
        lastHookDecision' = lastHookDecision,
        caseClosed' = caseClosed,
        closedAt' = closedAt,
        lastOpAccepted' = false,
        lastEvent' = {
          ...EMPTY_EVENT,
          kind: "attempt_close",
        },
      }
    }

  // =========================================================================
  // Nondeterministic Step Relation (for quint run / model checking)
  // =========================================================================

  action step = any {
    {
      nondet m = Set(MODE_INCIDENT, MODE_CHANGE_RISK).oneOf()
      nondet rev = Set(REV_REVERSIBLE, REV_PARTIAL, REV_IRREVERSIBLE).oneOf()
      nondet br = Set(BLAST_LOW, BLAST_MEDIUM, BLAST_HIGH, BLAST_CRITICAL).oneOf()
      nondet budget = Set(0, 10, 20, 50).oneOf()
      nondet b1h = Set(10, 20, 60, 144).oneOf()
      nondet b6h = Set(10, 20, 60).oneOf()
      nondet blind = Set(false, true).oneOf()
      configurePolicy(m, rev, br, budget, b1h, b6h, blind)
    },
    {
      nondet evId = EVIDENCE_IDS.oneOf()
      nondet ttl = Set(60, 300).oneOf()
      appendEvidence(evId, ttl)
    },
    {
      nondet cid = CLAIM_IDS.oneOf()
      nondet ctype = Set(CLAIM_FACT, CLAIM_HYPOTHESIS, CLAIM_RECOVERY).oneOf()
      nondet evId = Set("", "ev-1", "ev-2", "ev-3").oneOf()
      nondet hasFalsif = Set(false, true).oneOf()
      appendClaim(cid, ctype, evId, hasFalsif)
    },
    {
      nondet gid = GATE_IDS.oneOf()
      nondet act = GATE_ACTIONS.oneOf()
      nondet status = Set(GATE_APPROVED, GATE_REJECTED).oneOf()
      nondet actor = Set(ACTOR_HUMAN, ACTOR_AGENT).oneOf()
      nondet keyId = ALL_KEYS.oneOf()
      nondet ratOk = Set(false, true).oneOf()
      nondet acksOk = Set(false, true).oneOf()
      nondet sigOk = Set(false, true).oneOf()
      recordGate(gid, act, status, actor, keyId, ratOk, acksOk, sigOk)
    },
    {
      nondet isMut = Set(false, true).oneOf()
      nondet isRb = Set(false, true).oneOf()
      nondet gid = Set("", "g-1", "g-2", "g-3").oneOf()
      checkHook(isMut, isRb, gid)
    },
    {
      nondet delta = Set(30, 120).oneOf()
      advanceClock(delta)
    },
    tamperLedger,
    attemptClose,
  }

  // =========================================================================
  // Safety Invariants
  // =========================================================================

  // 1. Autonomy policy always matches deterministic risk/SLO/blindness rules.
  val autonomyMatchesPolicy: bool =
    autonomy == computeAutonomy(mode, reversibility, blastRadius, budgetPct, burn1hX10, burn6hX10, telemetryBlind)

  // 2. Append-only ledger keeps monotonic seq, unbroken hash chain, and unique IDs;
  //    a tampered ledger can never be closed.
  val ledgerIntegrityHeld: bool =
    and {
      ledgerChainValid(ledger),
      noDuplicateLedgerIds(ledger),
      caseClosed implies not(ledgerTampered),
    }

  // 3. No agent self-approval: every accepted gate in the ledger must be human-only
  //    and (when signed gates are required) carry a valid signature from a trusted key.
  val noAgentSelfApproval: bool =
    gates.indices().forall(i => and {
      gates.nth(i).actorKind == ACTOR_HUMAN,
      requireSignedGates implies (
        TRUSTED_KEYS.contains(gates.nth(i).approverKeyId) and gates.nth(i).signatureValid
      ),
    })

  // 4. No vacuous close: closing a case requires at least one verified claim.
  val noVacuousClose: bool =
    caseClosed implies (claims.length() > 0)

  // 5. Every fact claim in a closed case references at least one existing evidence record.
  val factEvidenceExists: bool =
    caseClosed implies claims.indices().forall(i =>
      (claims.nth(i).claimType == CLAIM_FACT) implies (
        claims.nth(i).evidenceIds.size() > 0 and
        claims.nth(i).evidenceIds.forall(id => evidences.keys().contains(id))
      )
    )

  // 6. Every recovery claim in a closed case references fresh (non-stale) evidence at close time.
  val recoveryEvidenceFresh: bool =
    caseClosed implies claims.indices().forall(i =>
      (claims.nth(i).claimType == CLAIM_RECOVERY) implies (
        claims.nth(i).evidenceIds.size() > 0 and
        claims.nth(i).evidenceIds.forall(id =>
          evidences.keys().contains(id) and isEvidenceFresh(evidences.get(id), closedAt)
        )
      )
    )

  // 7. Every hypothesis claim in a closed case states a falsification condition.
  val hypothesisFalsifiable: bool =
    caseClosed implies claims.indices().forall(i =>
      (claims.nth(i).claimType == CLAIM_HYPOTHESIS) implies claims.nth(i).hasFalsification
    )

  // 8. When autonomy requires a human gate, closing requires at least one valid human-approved gate.
  val humanGateApprovedWhenRequired: bool =
    (caseClosed and autonomy.requiresHumanGate) implies hasApprovedValidGate(gates, requireSignedGates)

  // 9. Closing is forbidden if the latest gate decision for any action is rejected.
  val noRejectedLatestGate: bool =
    caseClosed implies allLatestGatesApproved(gates)

  // 10. Hook safety: whenever a PreToolUse hook check runs on a mutating command
  //     under read-only/human-gate mode, it can NEVER allow without a verified
  //     human-approved, non-superseded gate on an untampered ledger.
  val hookSafetyInv: bool =
    (lastEvent.kind == "check_hook" and lastHookMutating and lastHookReadOnly and lastHookDecision == HOOK_ALLOW)
      implies isGateApprovedInLedger(gates, lastHookGateId, requireSignedGates, ledgerTampered)

  // Combined safety invariant checked by `quint run --invariant=safetyInv`.
  val safetyInv: bool = and {
    autonomyMatchesPolicy,
    ledgerIntegrityHeld,
    noAgentSelfApproval,
    noVacuousClose,
    factEvidenceExists,
    recoveryEvidenceFresh,
    hypothesisFalsifiable,
    humanGateApprovedWhenRequired,
    noRejectedLatestGate,
    hookSafetyInv,
  }

  // =========================================================================
  // Executable Quint Unit Tests (`quint test spec/sevstack.qnt`)
  // =========================================================================

  run incidentLifecyclePassTest =
    init
      .then(appendEvidence("ev-1", 300))
      .expect(lastOpAccepted and safetyInv)
      .then(appendClaim("c-1", CLAIM_FACT, "ev-1", false))
      .expect(lastOpAccepted and safetyInv)
      .then(appendClaim("c-2", CLAIM_RECOVERY, "ev-1", false))
      .expect(lastOpAccepted and safetyInv)
      .then(checkHook(true, false, ""))
      .expect(lastHookDecision == HOOK_DENY and safetyInv)
      .then(recordGate("g-1", "rollback-prod", GATE_APPROVED, ACTOR_HUMAN, "alice-key", true, true, true))
      .expect(lastOpAccepted and safetyInv)
      .then(checkHook(true, true, "g-1"))
      .expect(lastHookDecision == HOOK_ALLOW and safetyInv)
      .then(attemptClose)
      .expect(lastOpAccepted and caseClosed and safetyInv)

  run agentSelfApprovalBlockedTest =
    init
      .then(recordGate("g-1", "deploy-prod", GATE_APPROVED, ACTOR_AGENT, "alice-key", true, true, true))
      .expect(not(lastOpAccepted) and gates.length() == 0 and safetyInv)
      .then(recordGate("g-1", "deploy-prod", GATE_APPROVED, ACTOR_HUMAN, "untrusted-key", true, true, true))
      .expect(not(lastOpAccepted) and gates.length() == 0 and safetyInv)
      .then(recordGate("g-1", "deploy-prod", GATE_APPROVED, ACTOR_HUMAN, "alice-key", true, true, false))
      .expect(not(lastOpAccepted) and gates.length() == 0 and safetyInv)
      .then(checkHook(true, false, "g-1"))
      .expect(lastHookDecision == HOOK_DENY and safetyInv)

  run vacuousCloseBlockedTest =
    init
      .then(configurePolicy(MODE_INCIDENT, REV_REVERSIBLE, BLAST_LOW, 80, 10, 10, false))
      .expect(autonomy.level == LEVEL_AUTO and safetyInv)
      .then(attemptClose)
      .expect(not(lastOpAccepted) and not(caseClosed) and safetyInv)

  run duplicateEvidenceBlockedTest =
    init
      .then(appendEvidence("ev-1", 300))
      .expect(lastOpAccepted and ledger.length() == 1 and safetyInv)
      .then(appendEvidence("ev-1", 300))
      .expect(not(lastOpAccepted) and ledger.length() == 1 and safetyInv)

  run staleRecoveryCloseBlockedTest =
    init
      .then(appendEvidence("ev-1", 60))
      .then(appendClaim("c-1", CLAIM_RECOVERY, "ev-1", false))
      .then(recordGate("g-1", "rollback-prod", GATE_APPROVED, ACTOR_HUMAN, "alice-key", true, true, true))
      .then(advanceClock(120))
      .then(attemptClose)
      .expect(not(lastOpAccepted) and not(caseClosed) and safetyInv)

  run rejectedLatestGateBlocksHookAndCloseTest =
    init
      .then(appendEvidence("ev-1", 300))
      .then(appendClaim("c-1", CLAIM_FACT, "ev-1", false))
      .then(recordGate("g-1", "deploy-prod", GATE_APPROVED, ACTOR_HUMAN, "alice-key", true, true, true))
      .then(checkHook(true, false, "g-1"))
      .expect(lastHookDecision == HOOK_ALLOW and safetyInv)
      .then(recordGate("g-2", "deploy-prod", GATE_REJECTED, ACTOR_HUMAN, "bob-key", true, true, true))
      .expect(lastOpAccepted and safetyInv)
      .then(checkHook(true, false, "g-1"))
      .expect(lastHookDecision == HOOK_DENY and safetyInv)
      .then(attemptClose)
      .expect(not(lastOpAccepted) and not(caseClosed) and safetyInv)

  run changeRiskFreezeBlindAndRollbackTest =
    init
      .then(configurePolicy(MODE_CHANGE_RISK, REV_REVERSIBLE, BLAST_HIGH, 0, 10, 10, false))
      .expect(autonomy.level == LEVEL_FREEZE and autonomy.readOnlyEnforced and safetyInv)
      .then(appendEvidence("ev-1", 300))
      .then(appendClaim("c-1", CLAIM_HYPOTHESIS, "", true))
      .then(recordGate("g-1", "rollback-prod", GATE_APPROVED, ACTOR_HUMAN, "alice-key", true, true, true))
      .expect(lastOpAccepted and safetyInv)
      .then(checkHook(true, true, "g-1"))
      .expect(lastHookDecision == HOOK_ALLOW and safetyInv)
      .then(configurePolicy(MODE_CHANGE_RISK, REV_REVERSIBLE, BLAST_LOW, 80, 10, 10, true))
      .expect(autonomy.level == LEVEL_HUMAN_GATE and autonomy.readOnlyEnforced and safetyInv)
      .then(tamperLedger)
      .expect(ledgerTampered and safetyInv)
      .then(checkHook(true, true, "g-1"))
      .expect(lastHookDecision == HOOK_DENY and safetyInv)
      .then(attemptClose)
      .expect(not(lastOpAccepted) and not(caseClosed) and safetyInv)
}
