package main

import (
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

// job is a command started by the start tool. proc is set once, under
// the table's lock, when the program has started; until then the job only
// holds its place against the limit. result is set before done is closed.
type job struct {
	id        string
	req       Request
	path      string
	rule      string
	started   time.Time
	proc      *process
	cancelled atomic.Bool

	done     chan struct{}
	result   Result
	finished time.Time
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

// add registers j, unless maxRunning jobs are already running.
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
		return fmt.Errorf("%d jobs are already running, the most hostexec allows; wait for one to finish or cancel one", running)
	}
	t.jobs[j.id] = j
	return nil
}

// attach records that j's program has started, which makes j visible.
func (t *jobTable) attach(j *job, proc *process) {
	t.mu.Lock()
	defer t.mu.Unlock()
	j.proc = proc
}

// remove forgets a job whose program could not start.
func (t *jobTable) remove(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.jobs, id)
}

func (t *jobTable) get(id string) (*job, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(time.Now())
	j, ok := t.jobs[id]
	if !ok || j.proc == nil {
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
		if j.proc != nil {
			jobs = append(jobs, j)
		}
	}
	slices.SortFunc(jobs, func(a, b *job) int { return a.started.Compare(b.started) })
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
