package main

import (
	"context"
	"slices"
	"sync"
)

// lines lets at most a rule's concurrency limit of commands run at once
// per queue key. The rest wait in the order they arrived. A key's limit is
// whatever the latest command for it brought, so a policy edit applies to
// the next command.
type lines struct {
	mu     sync.Mutex
	queues map[string]*line
}

type line struct {
	limit   int
	running int
	waiting []chan struct{}
}

func newLines() *lines { return &lines{queues: map[string]*line{}} }

// ticket is a place in a line. Wait for ready, or call leave.
type ticket struct {
	l     *lines
	key   string
	ready chan struct{}
	left  bool // under l.mu; also true for a command with no limit
}

// join puts a command in key's line. With limit 0 it never waits.
func (l *lines) join(key string, limit int) *ticket {
	t := &ticket{l: l, key: key, ready: make(chan struct{})}
	if limit <= 0 {
		t.left = true
		close(t.ready)
		return t
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	q := l.queues[key]
	if q == nil {
		q = &line{}
		l.queues[key] = q
	}
	q.limit = limit
	q.waiting = append(q.waiting, t.ready)
	q.admit()
	return t
}

// admit starts waiting commands while there is room. l.mu is held.
func (q *line) admit() {
	for len(q.waiting) > 0 && q.running < q.limit {
		close(q.waiting[0])
		q.waiting = q.waiting[1:]
		q.running++
	}
}

// wait blocks until the ticket's turn or until ctx ends. On an error the
// ticket has left the line.
func (t *ticket) wait(ctx context.Context) error {
	select {
	case <-t.ready:
		return nil
	case <-ctx.Done():
	}
	t.leave()
	// The turn may have come at the same moment; leave gave it back.
	return ctx.Err()
}

// admitted reports whether the ticket's turn has come.
func (t *ticket) admitted() bool {
	select {
	case <-t.ready:
		return true
	default:
		return false
	}
}

// ahead is how many commands wait in front of the ticket; 0 once it runs.
func (t *ticket) ahead() int {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	if q := t.l.queues[t.key]; q != nil && !t.left {
		if i := slices.Index(q.waiting, t.ready); i >= 0 {
			return i
		}
	}
	return 0
}

// leave gives up the ticket's place: its running slot if it got one, or
// its spot in the line if not. Calling it again does nothing.
func (t *ticket) leave() {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	if t.left {
		return
	}
	t.left = true
	q := t.l.queues[t.key]
	if i := slices.Index(q.waiting, t.ready); i >= 0 {
		q.waiting = slices.Delete(q.waiting, i, i+1)
	} else {
		q.running--
		q.admit()
	}
	if q.running == 0 && len(q.waiting) == 0 {
		delete(t.l.queues, t.key)
	}
}
