package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// jobBufferBytes is how much of a job's output hostexec keeps. A poll
	// returns at most --max-output bytes of it at a time.
	jobBufferBytes = 1 << 20
	// Finished jobs stay pollable for keepFinished, and at most
	// maxFinished of them are kept.
	keepFinished = time.Hour
	maxFinished  = 100
)

// job is a command started by the start tool. It waits in its rule's
// line, runs, and exits. result, err and finished are set before done is
// closed.
type job struct {
	id        string
	req       Request
	path      string
	rule      string
	sandboxed bool
	submitted time.Time
	out       *tailBuffer
	ticket    *ticket
	cancel    context.CancelFunc
	cancelled atomic.Bool
	runningAt atomic.Int64 // UnixNano when it left the line; 0 before

	done     chan struct{}
	result   Result
	err      string
	finished time.Time
}

func (j *job) state() string {
	switch {
	case j.exited():
		return "exited"
	case j.runningAt.Load() != 0 || j.ticket.admitted():
		return "running"
	default:
		return "queued"
	}
}

func (j *job) exited() bool {
	select {
	case <-j.done:
		return true
	default:
		return false
	}
}

// jobTable holds the jobs of one server.
type jobTable struct {
	mu         sync.Mutex
	jobs       map[string]*job
	maxRunning int
}

func newJobTable(maxRunning int) *jobTable {
	return &jobTable{jobs: map[string]*job{}, maxRunning: maxRunning}
}

// add registers j, unless maxRunning jobs are already queued or running.
func (t *jobTable) add(j *job) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(time.Now())
	running := 0
	for _, other := range t.jobs {
		if !other.exited() {
			running++
		}
	}
	if running >= t.maxRunning {
		return fmt.Errorf("%d jobs are already queued or running, the most hostexec allows; wait for one to finish or cancel one", running)
	}
	t.jobs[j.id] = j
	return nil
}

func (t *jobTable) get(id string) (*job, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(time.Now())
	j, ok := t.jobs[id]
	if !ok {
		return nil, fmt.Errorf("no job %q; finished jobs are forgotten after %s", id, keepFinished)
	}
	return j, nil
}

// list returns the jobs, oldest first.
func (t *jobTable) list() []*job {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(time.Now())
	jobs := make([]*job, 0, len(t.jobs))
	for _, j := range t.jobs {
		jobs = append(jobs, j)
	}
	slices.SortFunc(jobs, func(a, b *job) int { return a.submitted.Compare(b.submitted) })
	return jobs
}

// prune forgets finished jobs that are too old or too many. t.mu is held.
func (t *jobTable) prune(now time.Time) {
	var finished []*job
	for id, j := range t.jobs {
		if !j.exited() {
			continue
		}
		if now.Sub(j.finished) > keepFinished {
			delete(t.jobs, id)
			continue
		}
		finished = append(finished, j)
	}
	if over := len(finished) - maxFinished; over > 0 {
		slices.SortFunc(finished, func(a, b *job) int { return a.finished.Compare(b.finished) })
		for _, j := range finished[:over] {
			delete(t.jobs, j.id)
		}
	}
}

func newJobID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

var errNoID = errors.New("id is required")
