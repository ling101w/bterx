package agent

// cold-digest §4/§5/§7: the Compactor ties the pure algorithms (coldgraph.go)
// to the store (db/digest.go) and the LLM. It runs in two modes:
//
//	maintain — cheap, synchronous, once per planner round: bump round_no,
//	           recompute hot/cold, stamp/clear cold_since_round (§2.3). This is
//	           the bookkeeping the planner does anyway; it never calls the LLM.
//	minor/major — background, off the planner hot path (§7): group cold nodes
//	           and compress each ≥2 block into a digest via the LLM. minor folds
//	           only the not-yet-covered cold set (tiered append); major re-derives
//	           the whole grouping from source and merges fragments (§5.1/§5.2),
//	           reusing bodies whose signature is unchanged (§5.3).
//
// Concurrency: one compaction per task at a time (mutex), ≥cooldown between runs,
// and a commit-time liveness recheck drops any member that revived while the body
// was being generated so a digest never covers a hot node.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"zhixu/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// Compactor performs background cold-node compaction for many explorations.
type Compactor struct {
	prov     llm.Provider
	model    string
	params   coldParams
	n, m            int           // minor / major thresholds (§7 N=20, M=8)
	cooldown         time.Duration // min gap between compactions per task (§7 60s)
	badBlockCooldown time.Duration // cooldown for deterministic 4xx poison blocks (30m)
	maxDur           time.Duration // hard cap on one background compaction
	blockTimeout     time.Duration // per-block LLM timeout so one slow block never eats the whole run
	maxBlocksPerRun  int           // cap blocks compressed per run so giant tasks finish incrementally

	mu           sync.Mutex
	running      map[int64]bool
	lastRun      map[int64]time.Time
	badBlocks    map[string]time.Time // "expID:sig" -> cooldown deadline
	minMaxTokens int                  // learned output budget floor for always-thinking models (0 = default)
}

// NewCompactor builds a compactor. prov/model are used for the §4 body LLM call
// (same model the agent runs on, per §4). A nil Compactor is a safe no-op.
func NewCompactor(prov llm.Provider, model string) *Compactor {
	return &Compactor{
		prov:             prov,
		model:            model,
		params:           defaultColdParams(),
		n:                20,
		m:                8,
		cooldown:         60 * time.Second,
		badBlockCooldown: 30 * time.Minute,
		maxDur:           8 * time.Minute,
		blockTimeout:     90 * time.Second,
		maxBlocksPerRun:  6,
		running:          map[int64]bool{},
		lastRun:          map[int64]time.Time{},
		badBlocks:        map[string]time.Time{},
	}
}

// OnPlannerRound is the single entry the planner calls each wake-up. It bumps the
// round, maintains the cold stamps synchronously, then (if a threshold is hit and
// no compaction is running / cooling down) launches a background compaction that
// outlives this planner round.
func (c *Compactor) OnPlannerRound(ctx context.Context, ts *db.ExplorationStore) {
	if c == nil || c.prov == nil || ts == nil {
		return
	}
	round, uncompressed, recompactable, err := c.maintain(ts)
	if err != nil {
		log.Printf("[compaction] maintain exp=%d: %v", ts.ID(), err)
		return
	}
	needMinor := uncompressed >= c.n
	needMajor := recompactable >= c.m
	if !needMinor && !needMajor {
		return
	}
	if !c.tryStart(ts.ID()) {
		return // already running, or within cooldown —派生态最终一致，下轮再压
	}
	go func() {
		defer c.finish(ts.ID())
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.maxDur)
		defer cancel()
		// 压缩是裸 provider 调用（compress 里直接 prov.Complete），不经过 agentcore
		// 的会话循环，所以 ctx 上没有 session id；按 session-id 头做提示缓存/粘性
		// 路由的网关（opencode zen 缺 x-opencode-session 直接 400）就收不到该头。
		// 这里补一个按探索稳定的 id：同一探索的所有压缩请求共享它，既能带上头，
		// 也让 llmrec 能把这次调用的 token 归因回该探索（此前记不到）。
		bg = transcript.WithSessionID(bg, fmt.Sprintf("exp%d-compactor", ts.ID()))
		if needMajor {
			c.major(bg, ts)
		} else {
			c.minor(bg, ts)
		}
	}()
	_ = round
}

// maintain bumps round_no, recomputes hot/cold over the whole graph, and applies
// the cold_since_round stamp/clear ops (§2.3). Returns the new round plus the
// counts that drive the trigger: how many eligible-cold nodes are not yet covered
// (minor) and how many active digests are unsealed fragments/dirty (major).
func (c *Compactor) maintain(ts *db.ExplorationStore) (round int64, uncompressed, recompactableDigests int, err error) {
	round, err = ts.BumpRound()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	hot := g.hotSet()
	structCold := g.structuralCold(hot)
	ops := computeStampOps(structCold, stamps, round)
	if err = ts.ApplyStampOps(toDBStampOps(ops)); err != nil {
		return
	}
	applyStampsInPlace(stamps, ops)
	elig := g.eligibleCold(structCold, stamps, round, c.params)
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed++
		}
	}
	ad, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	sealedIDs, _, dirty := c.partitionSealedDigests(g, elig, ad, nodeByID, cvers)
	recompactableDigests = len(ad) - len(sealedIDs)
	if dirty >= 4 && recompactableDigests < c.m {
		recompactableDigests = c.m
	}
	return
}

// minor folds the not-yet-covered eligible-cold set into new digest segments
// (tiered append, §5). Existing digests are untouched.
func (c *Compactor) minor(ctx context.Context, ts *db.ExplorationStore) {
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, c.params)
	uncompressed := map[int64]bool{}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed[id] = true
		}
	}
	rawBlocks := g.groupWithSizes(uncompressed, c.params, func(id int64) int {
		return nodeCompressionBytes(nodeByID[id])
	})
	var blocks []block
	for _, b := range rawBlocks {
		if c.isBadBlockCooling(ts.ID(), blockSignature(b, cvers)) {
			continue
		}
		blocks = append(blocks, b)
	}
	if len(blocks) == 0 {
		return // this batch has no ≥2 connected/shared-parent block — nothing to fold (§7)
	}
	if c.maxBlocksPerRun > 0 && len(blocks) > c.maxBlocksPerRun {
		blocks = blocks[:c.maxBlocksPerRun]
	}
	for _, b := range blocks {
		if ctx.Err() != nil {
			return
		}
		bctx := ctx
		var cancel context.CancelFunc
		if c.blockTimeout > 0 {
			bctx, cancel = context.WithTimeout(ctx, c.blockTimeout)
		}
		c.foldBlock(bctx, ts, g, b, nodeByID, cvers, c.generationFor(b, nil))
		if cancel != nil {
			cancel()
		}
	}
	// A minor may have pushed unsealed fragment count over M → merge in the same run.
	if ad, e := ts.ActiveDigests(); e == nil {
		sealedIDs, _, dirty := c.partitionSealedDigests(g, elig, ad, nodeByID, cvers)
		if len(ad)-len(sealedIDs) >= c.m || dirty >= 4 {
			c.major(ctx, ts)
		}
	}
}

// partitionSealedDigests identifies active digests that are saturated (full
// member count or >= 75% byte budget) AND still valid (all members remain cold
// in elig and content_version signature matches). Keeping sealed historical
// digests frozen prevents a single newly-cooled node from ripple-shifting
// topoBFSOrder chunk boundaries across hundreds of old digests.
func (c *Compactor) partitionSealedDigests(
	g *coldGraph,
	elig map[int64]bool,
	active []*db.Node,
	nodeByID map[int64]*db.Node,
	cvers map[int64]int,
) (sealedIDs map[int64]bool, sealedMembers map[int64]bool, dirtyCount int) {
	sealedIDs = map[int64]bool{}
	sealedMembers = map[int64]bool{}
	if len(active) == 0 {
		return sealedIDs, sealedMembers, 0
	}
	// Process newest-first so if legacy overlapping digests exist, the latest
	// saturated digest wins and older overlapping duplicates remain unsealed for cleanup.
	ordered := append([]*db.Node(nil), active...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID > ordered[j].ID })
	byteFloor := (c.params.MaxBytes * 3) / 4
	for _, d := range ordered {
		if d == nil {
			continue
		}
		members := digestMemberIDs(d)
		if len(members) < c.params.K {
			dirtyCount++
			continue
		}
		valid := true
		totalBytes := 0
		for _, m := range members {
			if !elig[m] {
				valid = false
				break
			}
			totalBytes += effectiveNodeSize(nodeCompressionBytes(nodeByID[m]))
		}
		if !valid {
			dirtyCount++
			continue
		}
		sig, _ := digestSigGen(d)
		if sig == "" || sig != blockSignature(g.buildBlock(members), cvers) {
			dirtyCount++
			continue
		}
		saturated := (c.params.MaxMembers > 0 && len(members) >= c.params.MaxMembers) ||
			(byteFloor > 0 && totalBytes >= byteFloor)
		if !saturated {
			continue
		}
		overlap := false
		for _, m := range members {
			if sealedMembers[m] {
				overlap = true
				break
			}
		}
		if overlap {
			dirtyCount++
			continue
		}
		sealedIDs[d.ID] = true
		for _, m := range members {
			sealedMembers[m] = true
		}
	}
	return sealedIDs, sealedMembers, dirtyCount
}

// major re-derives the grouping over UNSEALED eligible-cold nodes (§5.1 回源重压)
// while keeping saturated, unmodified historical digests frozen so newly cooled
// nodes never ripple-invalidate ancient blocks. Unsealed fragments and dirty
// digests reconcile by signature: unchanged blocks reuse their digest, stale
// unsealed digests are superseded, and new/merged blocks are compressed afresh.
func (c *Compactor) major(ctx context.Context, ts *db.ExplorationStore) {
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	active, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, c.params)
	sealedIDs, sealedMembers, _ := c.partitionSealedDigests(g, elig, active, nodeByID, cvers)
	unsealedElig := make(map[int64]bool, len(elig))
	for id := range elig {
		if !sealedMembers[id] {
			unsealedElig[id] = true
		}
	}
	blocks := g.groupWithSizes(unsealedElig, c.params, func(id int64) int {
		return nodeCompressionBytes(nodeByID[id])
	})

	bySig := map[string]*db.Node{}
	for _, d := range active {
		if sealedIDs[d.ID] {
			continue
		}
		sig, _ := digestSigGen(d)
		bySig[sig] = d
	}
	desired := map[string]bool{}
	var toCreate []block
	skippedCooling := false
	for _, b := range blocks {
		sig := blockSignature(b, cvers)
		desired[sig] = true
		if _, ok := bySig[sig]; ok {
			continue // unchanged → reuse the existing digest, skip LLM (§5.3)
		}
		if c.isBadBlockCooling(ts.ID(), sig) {
			skippedCooling = true
			continue // poison block cooling down → do not starve healthy blocks or wipe old digests
		}
		toCreate = append(toCreate, b)
	}
	truncated := c.maxBlocksPerRun > 0 && len(toCreate) > c.maxBlocksPerRun
	if truncated {
		toCreate = toCreate[:c.maxBlocksPerRun]
	}
	// Fold candidate blocks FIRST, then supersede overlapping old unsealed digests
	// ONLY for blocks whose new digest actually committed (preserving valid existing
	// digests when a newly merged block hits a first-time 400 poison error or timeout).
	succeededMembers := map[int64]bool{}
	allSucceeded := true
	for _, b := range toCreate {
		if ctx.Err() != nil {
			allSucceeded = false
			break
		}
		bctx := ctx
		var cancel context.CancelFunc
		if c.blockTimeout > 0 {
			bctx, cancel = context.WithTimeout(ctx, c.blockTimeout)
		}
		ok := c.foldBlock(bctx, ts, g, b, nodeByID, cvers, c.generationFor(b, active))
		if cancel != nil {
			cancel()
		}
		if ok {
			for _, mid := range b.Members {
				succeededMembers[mid] = true
			}
		} else {
			allSucceeded = false
		}
	}
	var stale []int64
	for _, d := range active {
		if sealedIDs[d.ID] {
			continue // frozen full historical digest — never ripple-invalidate
		}
		sig, _ := digestSigGen(d)
		if desired[sig] {
			continue
		}
		if allSucceeded && !skippedCooling && !truncated && (len(toCreate) == 0 || c.maxBlocksPerRun <= 0 || len(blocks) <= c.maxBlocksPerRun) {
			stale = append(stale, d.ID)
			continue
		}
		for _, mid := range digestMemberIDs(d) {
			if succeededMembers[mid] {
				stale = append(stale, d.ID)
				break
			}
		}
	}
	if len(stale) > 0 {
		if err := ts.SupersedeDigests(stale); err != nil {
			log.Printf("[compaction] supersede exp=%d: %v", ts.ID(), err)
		}
	}
}

// foldBlock compresses one block and writes its digest — with a commit-time
// liveness recheck (§ concurrency): between grouping and write the graph may have
// changed, so any member that has since gone hot (revived) is dropped from the
// covers set. If the block dissolves below K it is skipped. Returns true iff a
// new digest was committed.
func (c *Compactor) foldBlock(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int) bool {
	sig := blockSignature(b, cvers)
	if c.isBadBlockCooling(ts.ID(), sig) {
		return false
	}
	body, err := c.compress(ctx, g, b, nodeByID)
	if err != nil {
		if isDeterministicCompactionReject(err) {
			c.markBadBlock(ts.ID(), sig)
			log.Printf("[compaction] compress exp=%d block=%v: %v (冷却 %v 跳过重复提交)", ts.ID(), b.Members, err, c.effectiveBadBlockCooldown())
		} else {
			log.Printf("[compaction] compress exp=%d block=%v: %v", ts.ID(), b.Members, err)
		}
		return false
	}
	// Re-read fresh state and drop any member that revived while we compressed.
	fresh, _, err := loadColdGraph(ts)
	if err != nil {
		return false
	}
	freshHot := fresh.hotSet()
	members := make([]int64, 0, len(b.Members))
	for _, mID := range b.Members {
		if !freshHot[mID] {
			members = append(members, mID)
		}
	}
	if len(members) < c.params.K {
		return false // block revived out from under us — leave those nodes hot, don't fold
	}
	final := block{Members: members, Anchors: b.Anchors}
	payload := digestPayload(body, final, nodeByID, generation, blockSignature(final, cvers))
	if _, err := ts.AddDigest(payload, members); err != nil {
		log.Printf("[compaction] add digest exp=%d: %v", ts.ID(), err)
		return false
	}
	return true
}

func (c *Compactor) effectiveBadBlockCooldown() time.Duration {
	if c.badBlockCooldown > 0 {
		return c.badBlockCooldown
	}
	return 30 * time.Minute
}

func (c *Compactor) isBadBlockCooling(expID int64, sig string) bool {
	key := fmt.Sprintf("%d:%s", expID, sig)
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.badBlocks == nil {
		return false
	}
	until, ok := c.badBlocks[key]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(c.badBlocks, key)
		return false
	}
	return true
}

func (c *Compactor) markBadBlock(expID int64, sig string) {
	key := fmt.Sprintf("%d:%s", expID, sig)
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.badBlocks == nil {
		c.badBlocks = map[string]time.Time{}
	}
	// Opportunistically prune expired entries so the map stays bounded.
	for k, until := range c.badBlocks {
		if !now.Before(until) {
			delete(c.badBlocks, k)
		}
	}
	c.badBlocks[key] = now.Add(c.effectiveBadBlockCooldown())
}

func isDeterministicCompactionReject(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, pat := range []string{
		"status 400",
		"status 403",
		"status 422",
		"invalid_request_error",
		"content_filter",
		"the request could not be processed",
	} {
		if strings.Contains(s, pat) {
			return true
		}
	}
	return false
}

// generationFor computes a digest's重摘代次 (§1): 1 for a fresh fold; for a major
// merge, max(generation) over the active digests that overlap this block's
// members, +1.
func (c *Compactor) generationFor(b block, active []*db.Node) int {
	if len(active) == 0 {
		return 1
	}
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	best := 0
	for _, d := range active {
		_, gen := digestSigGen(d)
		for _, m := range digestMemberIDs(d) {
			if memberSet[m] {
				if gen > best {
					best = gen
				}
				break
			}
		}
	}
	return best + 1
}

// tryStart acquires the per-task compaction lock, honoring the cooldown.
func (c *Compactor) tryStart(expID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[expID] {
		return false
	}
	if t, ok := c.lastRun[expID]; ok && time.Since(t) < c.cooldown {
		return false
	}
	c.running[expID] = true
	return true
}

func (c *Compactor) finish(expID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running[expID] = false
	c.lastRun[expID] = time.Now()
}

// --- helpers: db ↔ coldgraph ---

// loadColdGraph reads the exploration's nodes + edges and builds the cold-graph
// view plus an id→node index (for summaries/payload during compression).
func loadColdGraph(ts *db.ExplorationStore) (*coldGraph, map[int64]*db.Node, error) {
	// Compaction must see the WHOLE graph, not the default row caps — pass a very
	// high limit so the LIMIT clause is effectively unbounded for real task sizes.
	const allRows = 1 << 30
	nodes, err := ts.Nodes(allRows)
	if err != nil {
		return nil, nil, err
	}
	edges, err := ts.Edges(allRows)
	if err != nil {
		return nil, nil, err
	}
	cgNodes := make([]cgNode, 0, len(nodes))
	byID := make(map[int64]*db.Node, len(nodes))
	for _, n := range nodes {
		cgNodes = append(cgNodes, cgNode{ID: n.ID, Kind: n.Kind, State: n.State})
		byID[n.ID] = n
	}
	cgEdges := make([]cgEdge, 0, len(edges))
	for _, e := range edges {
		cgEdges = append(cgEdges, cgEdge{From: e.From, Rel: e.Rel, To: e.To})
	}
	return newColdGraph(cgNodes, cgEdges), byID, nil
}

func toDBStampOps(ops []stampOp) []db.StampOp {
	out := make([]db.StampOp, len(ops))
	for i, o := range ops {
		out[i] = db.StampOp{ID: o.ID, Set: o.Set, Round: o.Round}
	}
	return out
}

// applyStampsInPlace folds the just-applied ops into the in-memory stamp map so
// eligibility can be computed immediately without a re-read.
func applyStampsInPlace(stamps map[int64]*int64, ops []stampOp) {
	for _, o := range ops {
		if o.Set {
			r := o.Round
			stamps[o.ID] = &r
		} else {
			stamps[o.ID] = nil
		}
	}
}

// --- helpers: digest payload ---

// digestPayload builds the digest node payload (cold-digest §1): the body, the
// member ids split by kind (restore cache; source of truth is the covers edges),
// the anchor ids, the generation, and the change-detection signature.
func digestPayload(body string, b block, nodeByID map[int64]*db.Node, generation int, signature string) map[string]any {
	var facts, intents []int64
	for _, m := range b.Members {
		if n := nodeByID[m]; n != nil && n.Kind == db.KindIntent {
			intents = append(intents, m)
		} else {
			facts = append(facts, m)
		}
	}
	return map[string]any{
		"body":       body,
		"member_ids": map[string]any{"facts": facts, "intents": intents},
		"anchor_ids": b.Anchors,
		"generation": generation,
		"signature":  signature,
	}
}

func digestSigGen(n *db.Node) (string, int) {
	var p struct {
		Signature  string `json:"signature"`
		Generation int    `json:"generation"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Signature, p.Generation
}

func digestMemberIDs(n *db.Node) []int64 {
	var p struct {
		MemberIDs struct {
			Facts   []int64 `json:"facts"`
			Intents []int64 `json:"intents"`
		} `json:"member_ids"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return append(append([]int64{}, p.MemberIDs.Facts...), p.MemberIDs.Intents...)
}

// --- helpers: compression input + LLM (§4) ---

func nodeSummary(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
		if t, ok := p["text"].(string); ok {
			return t
		}
	}
	return ""
}

func nodeConfidence(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if c, ok := p["confidence"].(string); ok {
			return c
		}
	}
	return ""
}

const (
	maxCompressionMemberRunes = 1200
	maxCompressionAnchorRunes = 300
	maxCompressionAnchors     = 8
)

func nodeCompressionBytes(n *db.Node) int {
	s := nodeSummary(n)
	if r := []rune(s); len(r) > maxCompressionMemberRunes {
		s = string(r[:maxCompressionMemberRunes])
	}
	return len(s) + 160 // line header + edge/metadata overhead
}

// buildCompressionInput renders the connected sub-graph for the §4 prompt:
// member nodes (summary + id + kind + state + confidence), the internal blood
// edges among members, and — for a §3.1 shared-parent group — the anchor parents
// as context ("共同父 #p"), which are NOT members.
func buildCompressionInput(g *coldGraph, b block, nodeByID map[int64]*db.Node) string {
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	var sb strings.Builder
	sb.WriteString("【成员节点（要压缩的）】：\n")
	for _, m := range b.Members {
		n := nodeByID[m]
		kind := "fact"
		if n != nil && n.Kind == db.KindIntent {
			kind = "intent"
		}
		state := ""
		if n != nil {
			state = n.State
		}
		line := fmt.Sprintf("- #%d [%s/%s] %s", m, kind, state, truncateRunes(nodeSummary(n), maxCompressionMemberRunes))
		if conf := nodeConfidence(n); conf != "" {
			line += fmt.Sprintf(" (confidence=%s)", conf)
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	// internal edges among members
	var edgeLines []string
	for _, m := range b.Members {
		for _, to := range g.children[m] {
			if memberSet[to] {
				edgeLines = append(edgeLines, fmt.Sprintf("- #%d 产出/派生→ #%d", m, to))
			}
		}
	}
	if len(edgeLines) > 0 {
		sb.WriteString("\n【成员之间的血缘边（父→子）】：\n")
		sort.Strings(edgeLines)
		sb.WriteString(strings.Join(edgeLines, "\n"))
		sb.WriteByte('\n')
	}
	if len(b.Anchors) > 0 {
		sb.WriteString("\n【共同父 / 上下文锚（不是成员，只用于理解这些结果从哪个意图探出）】：\n")
		shown := b.Anchors
		omitted := 0
		if len(shown) > maxCompressionAnchors {
			omitted = len(shown) - maxCompressionAnchors
			shown = shown[:maxCompressionAnchors]
		}
		for _, a := range shown {
			n := nodeByID[a]
			state := ""
			if n != nil {
				state = n.State
			}
			fmt.Fprintf(&sb, "- #%d [%s] %s\n", a, state, truncateRunes(nodeSummary(n), maxCompressionAnchorRunes))
		}
		if omitted > 0 {
			fmt.Fprintf(&sb, "- （其余 %d 个上游锚点已省略）\n", omitted)
		}
	}
	sb.WriteString("\n请直接输出精炼中文结论正文（附上 #id 引用），禁止长篇推演、禁止逐条复抄原文。")
	return sb.String()
}

// compactionMaxTokensLadder defines the output-token budgets tried by compress.
// Thinking is requested as "disabled", but always-thinking models and gateways
// that default omitted reasoning effort to high still spend reasoning tokens out
// of the same max_output_tokens cap. Starting at 4096 keeps normal summaries
// cheap (models stop early at end_turn) while letting reasoning models finish on
// the first attempt; if reasoning still exhausts the cap, compress escalates up
// the ladder and remembers the floor up to compactionAdaptiveFloorCap.
var compactionMaxTokensLadder = []int{4096, 8192, 16384}

const compactionAdaptiveFloorCap = 8192

func (c *Compactor) compressionBudgets() []int {
	c.mu.Lock()
	floor := c.minMaxTokens
	c.mu.Unlock()
	var out []int
	for _, b := range compactionMaxTokensLadder {
		if b >= floor {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		return compactionMaxTokensLadder[len(compactionMaxTokensLadder)-1:]
	}
	return out
}

func (c *Compactor) rememberBudgetFloor(budget int) {
	if budget > compactionAdaptiveFloorCap {
		budget = compactionAdaptiveFloorCap
	}
	c.mu.Lock()
	if budget > c.minMaxTokens {
		c.minMaxTokens = budget
	}
	c.mu.Unlock()
}

func messageHasThinking(m llm.Message) bool {
	for _, blk := range m.Content {
		if blk.Type == llm.BlockThinking && strings.TrimSpace(blk.Thinking) != "" {
			return true
		}
	}
	return false
}

// compress runs the §4 body LLM call on one block. Uses the same model the agent
// runs on; thinking is requested as "disabled", with automatic MaxTokens
// escalation when an always-thinking model or gateway spends the budget on
// reasoning tokens before finishing the visible summary.
func (c *Compactor) compress(ctx context.Context, g *coldGraph, b block, nodeByID map[int64]*db.Node) (string, error) {
	userInput := buildCompressionInput(g, b, nodeByID)
	budgets := c.compressionBudgets()
	var lastPartial string
	var lastStop string
	var lastMaxTokens int
	var lastHadThinking bool

	for i, maxTok := range budgets {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		req := llm.CompletionRequest{
			System:    []string{compressionSystemPrompt},
			Messages:  []llm.Message{llm.UserText(userInput)},
			MaxTokens: maxTok,
			Thinking:  "disabled",
		}
		msg, stopReason, _, err := c.prov.Complete(ctx, req)
		if err != nil {
			if lastPartial != "" && ctx.Err() == nil {
				return lastPartial, nil
			}
			return "", err
		}
		body := strings.TrimSpace(msg.Text())
		hadThinking := messageHasThinking(msg)
		truncated := stopReason == "max_tokens"
		lastStop = stopReason
		lastMaxTokens = maxTok
		lastHadThinking = hadThinking

		if body != "" && !(truncated && hadThinking && i+1 < len(budgets)) {
			if i > 0 {
				c.rememberBudgetFloor(maxTok)
			}
			return body, nil
		}
		if body != "" {
			// Thinking consumed most of the budget and truncated the visible body;
			// retain it as fallback in case the escalated retry hits a limit error.
			lastPartial = body
		}
		// Only escalate when output tokens were plausibly exhausted by reasoning or
		// truncation; a normal empty end_turn without thinking won't benefit from
		// a higher cap.
		canEscalate := i+1 < len(budgets) && (truncated || hadThinking)
		if !canEscalate {
			break
		}
		log.Printf("[compaction] escalate block=%v max_tokens %d->%d (stop=%q thinking=%v body_len=%d)",
			b.Members, maxTok, budgets[i+1], stopReason, hadThinking, len(body))
	}
	if lastPartial != "" {
		return lastPartial, nil
	}
	// If an always-thinking gateway ignored Thinking="disabled" and burned the
	// entire max output cap in reasoning with zero visible text, never spin on
	// the exact same oversized block every 60s: split larger blocks in half and
	// compress each piece, or synthesize a deterministic extractive digest for
	// tiny blocks so compaction always makes forward progress.
	if lastStop == "max_tokens" && lastHadThinking {
		if len(b.Members) >= 4 {
			mid := len(b.Members) / 2
			left := block{Members: b.Members[:mid], Anchors: b.Anchors}
			right := block{Members: b.Members[mid:], Anchors: b.Anchors}
			log.Printf("[compaction] split oversized thinking-exhausted block=%v into [%d, %d]", b.Members, len(left.Members), len(right.Members))
			leftBody, errL := c.compress(ctx, g, left, nodeByID)
			rightBody, errR := c.compress(ctx, g, right, nodeByID)
			if errL == nil && errR == nil {
				return strings.TrimSpace(leftBody + "\n" + rightBody), nil
			}
		}
		log.Printf("[compaction] extractive fallback for thinking-exhausted block=%v (max_tokens=%d)", b.Members, lastMaxTokens)
		return buildExtractiveFallbackBody(b, nodeByID), nil
	}
	return "", fmt.Errorf("empty body from model (stop=%q max_tokens=%d thinking=%v)", lastStop, lastMaxTokens, lastHadThinking)
}

func buildExtractiveFallbackBody(b block, nodeByID map[int64]*db.Node) string {
	var sb strings.Builder
	sb.WriteString("【自动精简汇总（推理模型超输出上限降级）】")
	for _, id := range b.Members {
		n := nodeByID[id]
		sum := truncateRunes(strings.TrimSpace(nodeSummary(n)), 100)
		if sum == "" {
			continue
		}
		sb.WriteString("\n- ")
		sb.WriteString(sum)
		fmt.Fprintf(&sb, "（#%d）", id)
	}
	return sb.String()
}

// compressionSystemPrompt is the §4 body prompt.
const compressionSystemPrompt = `你在压缩一组【彼此关联】的探索节点，产出一段综合结论(body)，供规划者快速掌握"这一片已经探明了什么"。

输入是一个连通子图：
- 节点：每条是一个意图或事实的 summary（一句话），带 id、类型(intent/fact)、state、confidence(若有)。
- 关系：节点之间的血缘边（A 派生自 B / A 产出 B），说明它们如何串联。
- 若节点间没有直接血缘边、但同属一个上游意图（会另给出该上游意图作为"共同父 #p"），则按"这个意图（#p）探到了什么"来综合它们——共同父只是上下文锚、不是要压缩的成员。

据此写一段 body：
1. 综合、不罗列：顺着关系把因果串起来（哪个事实催生哪个意图、哪条意图产出了哪个结论），讲成"这一片探索得出了什么"，不要把每条 summary 抄一遍。
2. 保留区分度：彼此不同的结论分别说清，别揉成一句笼统的话。
3. 保留证据强度：带 confidence 的结论标出 observed / inferred；inferred 的否定/存疑结论要点明它只是推断、可复核，别写成定论。
4. 带上 id：每条结论后标注来源节点 id（如"…（#12,#28）"），让规划者能按 id 还原原节点。
5. 正向陈述、只写输入里有的：不脑补、不引入输入中没有的判断。
6. 长度随内容自适应：结论少就短，多且互不相同就写够——但整体显著短于所有输入 summary 的总和。

只输出 body 正文本身，直接给出精炼结论，不要展开长思考或添加多余前后缀。`
