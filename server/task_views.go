package server

import (
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Progress is a projection of current evidence, not the historical node
// state. Never turn a failed query into a successful zero-progress response.
func readTaskProgress(w http.ResponseWriter, r *http.Request, t *Task) (db.TaskProgress, bool) {
	p, err := t.Store.TaskProgress(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "暂时无法读取任务进度")
		return p, false
	}
	return p, true
}

func (dto *TaskDTO) applyProgress(p db.TaskProgress) {
	dto.GoalsTotal = p.Goals.Total
	dto.GoalsMet = p.Goals.Met
	dto.GoalsReview = p.ReviewGoals
	dto.InFlight = p.RunningIntents
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}
	ready := s.engine.ReadyFor(t)
	out["llm_configured"] = ready

	st, err := t.Store.Stats()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "暂时无法读取任务统计")
		return
	}
	p, ok := readTaskProgress(w, r, t)
	if !ok {
		return
	}
	out["exploration"] = st
	inFlight := p.RunningIntents
	last := s.engine.LastActivity(t.ID)
	state := t.lifecycleSnapshot()
	paused := state.Paused || s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := !paused && !state.Queued && !isTerminalStatus(state.Status) && ready && s.engine.Started(t.ID)
	// A live event-driven engine with no work is healthy idle. Only a persisted
	// running intent without any corresponding LLM call can be considered stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   p.Goals.Total,
		"goals_met":     p.Goals.Met,
		"goals_review":  p.ReviewGoals,
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	metrics, err := s.m.PG().TaskListMetricsAll()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "暂时无法读取任务进度")
		return
	}
	distinct, _ := s.m.pg.DistinctFindingStatsByTask()
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	dtos := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		metric, ok := metrics[t.ExpID]
		if !ok {
			continue // Concurrent deletion after the in-memory list was captured.
		}
		dto.Tokens = tokenTotalDTO(metric.Tokens)
		// prefer the live in-memory heartbeat (fresher) and fall back to the
		// persisted max activity time (survives restarts) for activity display.
		dto.LastActivity = metric.LastActivity
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.applyProgress(metric.TaskProgress)
		dto.DistinctFindings = distinct[t.ID]
		dto.Findings = FindingSeverityDTO{
			Critical: metric.Findings.Critical,
			High:     metric.Findings.High,
			Medium:   metric.Findings.Medium,
			Low:      metric.Findings.Low,
		}
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"tasks": dtos, "active": active})
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	p, ok := readTaskProgress(w, r, t)
	if !ok {
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	dto.applyProgress(p)
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	applyTaskArchiveBlocker(&dto, archiveBlockers)
	writeJSON(w, 200, dto)
}
