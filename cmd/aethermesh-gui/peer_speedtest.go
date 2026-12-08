package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/mesh"
)

type peerSpeedtestJob struct {
	ID         string                `json:"job_id"`
	Target     string                `json:"target"`
	State      string                `json:"state"` // running | done | error | canceled
	Phase      string                `json:"phase"` // ping | dl_single | dl_multi | ul_multi | done
	Step       int                   `json:"step"`  // 1..4
	Percent    int                   `json:"percent"`
	Message    string                `json:"message"`
	LiveMbps   float64               `json:"live_mbps"`
	LiveMBps   float64               `json:"live_mb_per_sec"`
	BytesSoFar int64                 `json:"bytes_so_far"`
	Streams    int                   `json:"streams"`
	Duration   int                   `json:"duration_sec"`
	Result     *mesh.SpeedTestResult `json:"result,omitempty"`
	Error      string                `json:"error,omitempty"`
	StartedAt  int64                 `json:"started_at"`
	UpdatedAt  int64                 `json:"updated_at"`
	DurationMs int64                 `json:"duration_ms"`
}

type peerSpeedtestManager struct {
	mu      sync.RWMutex
	jobs    map[string]*peerSpeedtestJob
	cancels map[string]context.CancelFunc
}

func newPeerSpeedtestManager() *peerSpeedtestManager {
	return &peerSpeedtestManager{
		jobs:    make(map[string]*peerSpeedtestJob),
		cancels: make(map[string]context.CancelFunc),
	}
}

func newPeerSpeedtestJobID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "spd-" + hex.EncodeToString(b[:])
}

func (m *peerSpeedtestManager) put(job *peerSpeedtestJob, cancel context.CancelFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jobs[job.ID] = job
	if cancel != nil {
		m.cancels[job.ID] = cancel
	}
	if len(m.jobs) > 24 {
		var oldestID string
		var oldestTs int64 = 1<<62 - 1
		for id, j := range m.jobs {
			if j.StartedAt < oldestTs {
				oldestTs = j.StartedAt
				oldestID = id
			}
		}
		if oldestID != "" && oldestID != job.ID {
			if c, ok := m.cancels[oldestID]; ok {
				c()
				delete(m.cancels, oldestID)
			}
			delete(m.jobs, oldestID)
		}
	}
}

func (m *peerSpeedtestManager) update(id string, fn func(j *peerSpeedtestJob)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if j, ok := m.jobs[id]; ok {
		fn(j)
		j.UpdatedAt = time.Now().UnixMilli()
		if j.StartedAt > 0 {
			j.DurationMs = j.UpdatedAt - j.StartedAt
		}
	}
}

func (m *peerSpeedtestManager) get(id string) (peerSpeedtestJob, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	if !ok {
		return peerSpeedtestJob{}, false
	}
	cp := *j
	if j.Result != nil {
		resCopy := *j.Result
		cp.Result = &resCopy
	}
	return cp, true
}

func (m *peerSpeedtestManager) cancel(id string) bool {
	m.mu.Lock()
	c, ok := m.cancels[id]
	if ok {
		delete(m.cancels, id)
	}
	j := m.jobs[id]
	if j != nil && j.State == "running" {
		j.State = "canceled"
		j.Message = "已取消测速"
		j.UpdatedAt = time.Now().UnixMilli()
	}
	m.mu.Unlock()
	if c != nil {
		c()
	}
	return ok || j != nil
}

func (m *peerSpeedtestManager) clearCancel(id string) {
	m.mu.Lock()
	delete(m.cancels, id)
	m.mu.Unlock()
}

func (s *appState) handlePeerSpeedtestStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	s.mu.Lock()
	node := s.node
	s.mu.Unlock()
	if node == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接，请先连接网络后再测速"})
		return
	}

	var req struct {
		Target         string `json:"target"`
		Streams        int    `json:"streams"`
		DurationSec    int    `json:"duration_sec"`
		MaxMBPerStream int    `json:"max_mb_per_stream"`
		SkipUpload     bool   `json:"skip_upload"`
	}
	if !decodeGUIJSONBody(w, r, 32*1024, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请选择要测速的目标节点"})
		return
	}
	streams := req.Streams
	if streams <= 0 {
		streams = 4
	}
	if streams > 8 {
		streams = 8
	}
	durSec := req.DurationSec
	if durSec <= 0 {
		durSec = 5
	}
	if durSec > 20 {
		durSec = 20
	}
	maxMB := req.MaxMBPerStream
	if maxMB <= 0 {
		maxMB = 64
	}
	if maxMB > 256 {
		maxMB = 256
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(durSec*4+35)*time.Second)
	nowMs := time.Now().UnixMilli()
	job := &peerSpeedtestJob{
		ID:        newPeerSpeedtestJobID(),
		Target:    target,
		State:     "running",
		Phase:     "ping",
		Step:      1,
		Percent:   2,
		Message:   "正在准备节点间测速...",
		Streams:   streams,
		Duration:  durSec,
		StartedAt: nowMs,
		UpdatedAt: nowMs,
	}
	s.peerSpeedtest.put(job, cancel)
	jobSnap := *job

	opts := mesh.SpeedTestOptions{
		Streams:        streams,
		Duration:       time.Duration(durSec) * time.Second,
		MaxMBPerStream: maxMB,
		SkipUpload:     req.SkipUpload,
	}
	go func(jobID string) {
		defer cancel()
		defer s.peerSpeedtest.clearCancel(jobID)
		res, err := node.RunSpeedTest(ctx, target, opts, func(p mesh.SpeedTestProgress) {
			s.peerSpeedtest.update(jobID, func(j *peerSpeedtestJob) {
				if j.State == "canceled" {
					return
				}
				j.Phase = p.Phase
				j.Step = p.Step
				j.Percent = p.Percent
				j.Message = p.Message
				j.LiveMbps = p.LiveMbps
				j.LiveMBps = p.LiveMBps
				j.BytesSoFar = p.BytesSoFar
				if p.Partial != nil {
					cp := *p.Partial
					j.Result = &cp
				}
			})
		})
		s.peerSpeedtest.update(jobID, func(j *peerSpeedtestJob) {
			if res != nil {
				cp := *res
				j.Result = &cp
			}
			if j.State == "canceled" || ctx.Err() == context.Canceled {
				j.State = "canceled"
				j.Message = "已取消测速"
				return
			}
			if err != nil {
				j.State = "error"
				j.Error = err.Error()
				j.Message = err.Error()
				return
			}
			j.State = "done"
			j.Phase = "done"
			j.Step = 4
			j.Percent = 100
		})
	}(job.ID)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":  true,
		"job": jobSnap,
	})
}

func (s *appState) handlePeerSpeedtestStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	if jobID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "job_id is required"})
		return
	}
	job, ok := s.peerSpeedtest.get(jobID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "speedtest job not found"})
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *appState) handlePeerSpeedtestCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		JobID string `json:"job_id"`
	}
	if !decodeGUIJSONBody(w, r, 16*1024, &req, false) {
		return
	}
	s.peerSpeedtest.cancel(strings.TrimSpace(req.JobID))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
