package db

// Exploration node kinds (exploration_nodes.kind).
const (
	KindBegin   = "begin"   // DEPRECATED: legacy task root; new tasks seed an origin fact (KindFact + StateOrigin) instead
	KindGoal    = "goal"    // a task objective
	KindIntent  = "intent"  // an exploration direction (planner-generated)
	KindFact    = "fact"     // a worker's exploration result/conclusion, tied to its intent
	KindDeadEnd = "dead_end" // a bounded negative finding (tested_scope + observed + coverage_key), isolated from positive facts
	KindFinding = "finding"  // a confirmed vulnerability (report_finding), distinct from a fact
	KindHint    = "hint"
	KindDigest  = "digest" // a compressed fold of cold intents/facts (cold-digest-spec §1); lossless — members kept, restorable by id
)

// Dead-end node states (kind='dead_end'). Active dead-ends prevent repeated
// exploration of the same bounded scope; superseded dead-ends mark scopes
// invalidated by new credentials, permissions, or upstream facts.
const (
	StateDeadEndActive     = "active"
	StateDeadEndSuperseded = "superseded"
)

// Digest node states (kind='digest'). A digest is 'active' while it renders in
// graph_overview; major compaction retires a merged-away segment to 'superseded'
// (its covers edges repointed to the new digest) — cold-digest-spec §5.1.
const (
	StateDigestActive     = "active"
	StateDigestSuperseded = "superseded"
)

// StateOrigin marks the task root fact (KindFact) seeded at task creation — the
// exploration graph's origin. Every intent traces back to it, so "an intent must
// connect to a fact" holds uniformly from the very first intent. Worker-produced
// facts use state 'confirmed', so this never collides.
const StateOrigin = "origin"

// Fact verification and retraction states (kind='fact'). Worker-recorded facts
// with verifiable evidence default to 'confirmed'; high-impact or observed claims
// lacking evidence are downgraded to 'unverified' at write time; the supervisor
// can mark hallucinated or invalidated facts 'disputed' or 'retracted'.
const (
	StateFactConfirmed  = "confirmed"
	StateFactUnverified = "unverified"
	StateFactDisputed   = "disputed"
	StateFactRetracted  = "retracted"
	StateFactSuperseded = "superseded"
)

// StateIntentDeleted marks an intent the user假删除(soft delete): it drops out of
// the frontier and graph_overview like other terminal states, but keeps its node
// and full lineage. The delete reason lives in exploration_nodes.delete_reason.
const StateIntentDeleted = "deleted"

// Exploration edge relations (exploration_edges.rel).
const (
	RelSpawns      = "spawns"
	RelDerivedFrom = "derived_from"
	RelYields      = "yields"
	RelProves      = "proves"
	RelCovers      = "covers"     // digest --covers--> member (cold-digest-spec §1); source of truth for "which digest folds node X"
	RelSupersedes  = "supersedes" // new_fact --supersedes--> old_fact (causal replacement of invalidated/stale fact)
)
