package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func admitted(t *ticket) bool { return t.admitted() }

func TestLinesAdmitInOrderUpToTheLimit(t *testing.T) {
	l := newLines()
	a, b, c := l.join("k", 1), l.join("k", 1), l.join("k", 1)
	if !admitted(a) || admitted(b) || admitted(c) {
		t.Fatalf("admitted a=%v b=%v c=%v, want only a", admitted(a), admitted(b), admitted(c))
	}
	if b.ahead() != 0 || c.ahead() != 1 {
		t.Fatalf("ahead b=%d c=%d, want 0 and 1", b.ahead(), c.ahead())
	}
	a.leave()
	if !admitted(b) || admitted(c) {
		t.Fatal("after a left, b should run and c wait")
	}
	a.leave() // a second leave must not free another slot
	if admitted(c) {
		t.Fatal("leaving twice let c in")
	}
	b.leave()
	if !admitted(c) {
		t.Fatal("c never ran")
	}
	c.leave()
	if len(l.queues) != 0 {
		t.Fatalf("an empty line was kept: %v", l.queues)
	}
}

func TestLinesLetAWaiterLeave(t *testing.T) {
	l := newLines()
	a, b, c := l.join("k", 1), l.join("k", 1), l.join("k", 1)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.wait(ctx); err == nil {
		t.Fatal("wait with a cancelled context succeeded")
	}
	a.leave()
	if !admitted(c) {
		t.Fatal("c did not move up when b left the line")
	}
}

func TestLinesWithoutALimitNeverWait(t *testing.T) {
	l := newLines()
	busy := l.join("k", 1)
	free := l.join("k", 0)
	if !admitted(busy) || !admitted(free) {
		t.Fatal("a command without a limit waited")
	}
	free.leave()
	if other := l.join("k", 1); admitted(other) {
		t.Fatal("leaving an unlimited ticket freed a limited slot")
	}
}

func TestLinesAreSeparatePerKey(t *testing.T) {
	l := newLines()
	l.join("a", 1)
	if !admitted(l.join("b", 1)) {
		t.Fatal("key b waited for key a")
	}
}

// queueServer serves two rules over the same script: one with
// concurrency 1 in queue "swift", and a second rule in the same queue.
func queueServer(t *testing.T) (*jobServer, string) {
	t.Helper()
	root := t.TempDir()
	dir, other := root+"/proj", root+"/other"
	// Each run appends "<name> start" and "<name> end" to the log and waits
	// for the file gate-<name> in between.
	script := `echo "$1 start" >> ../log; while [ ! -e ../gate-$1 ]; do sleep 0.02; done; echo "$1 end" >> ../log`
	writeScript(t, dir+"/job.sh", script)
	writeScript(t, other+"/job.sh", script)
	policyFile := root + "/policy.yaml"
	writeFile(t, policyFile, fmt.Sprintf(`path: [/usr/bin, /bin]
rules:
  - {name: a, dirs: [%q], programs: [./job.sh], concurrency: 1, queue: swift}
  - {name: b, dirs: [%q], programs: [./job.sh], concurrency: 1, queue: swift}
`, dir, other), 0o644)
	shutdown, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	s := &jobServer{dir: dir, stop: stop, running: new(sync.WaitGroup), cancelled: new(atomic.Int64)}
	s.session = connect(t, newServer(shutdown, s.running, s.cancelled, policyFile, 1<<16, 8, slog.New(slog.DiscardHandler)))
	return s, root
}

func readLog(t *testing.T, root string) string {
	t.Helper()
	b, _ := os.ReadFile(root + "/log")
	return string(b)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestCommandsOfAQueueRunOneAtATime(t *testing.T) {
	s, root := queueServer(t)
	first := s.start(t, "one")
	waitFor(t, "one to start", func() bool { return strings.Contains(readLog(t, root), "one start") })
	second := structured[jobInfo](t, s.call(t, "start", map[string]any{"program": "./job.sh", "args": []string{"two"}, "dir": root + "/other"}))
	if second.State != "queued" || second.Ahead != 0 {
		t.Fatalf("second job %+v, want queued with nobody waiting ahead", second)
	}

	// A run call in the same queue waits behind both.
	ran := make(chan *mcp.CallToolResult, 1)
	go func() {
		res, err := s.session.CallTool(t.Context(), &mcp.CallToolParams{Name: "run", Arguments: map[string]any{"program": "./job.sh", "args": []string{"three"}, "dir": s.dir}})
		if err != nil {
			t.Error(err)
		}
		ran <- res
	}()
	waitFor(t, "the second job to have one behind it", func() bool {
		return s.poll(t, second.ID, 0, 0).State == "queued"
	})
	if st := s.poll(t, first.ID, 0, 0); st.State != "running" {
		t.Fatalf("first job %+v", st)
	}

	time.Sleep(300 * time.Millisecond) // let the run call join the line
	if strings.Contains(readLog(t, root), "three") {
		t.Fatal("the run call did not wait")
	}
	for _, name := range []string{"one", "two", "three"} {
		writeFile(t, root+"/gate-"+name, "", 0o644)
	}
	select {
	case res := <-ran:
		if r := structured[Result](t, res); r.ExitCode != 0 {
			t.Fatalf("run %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run call never ran")
	}
	if got, want := readLog(t, root), "one start\none end\ntwo start\ntwo end\nthree start\nthree end\n"; got != want {
		t.Fatalf("log\n%s\nwant\n%s", got, want)
	}
}

func TestCancelTakesAJobOutOfTheLine(t *testing.T) {
	s, root := queueServer(t)
	first := s.start(t, "one")
	queued := s.start(t, "two")
	third := s.start(t, "three")
	if st := s.poll(t, third.ID, 0, 0); st.State != "queued" || st.Ahead != 1 {
		t.Fatalf("third job %+v, want queued with one ahead", st)
	}
	st := structured[jobStatus](t, s.call(t, "cancel", map[string]any{"id": queued.ID}))
	if st.State != "exited" || !st.Cancelled || st.Error == "" || st.OutputBytes != 0 {
		t.Fatalf("cancelled queued job %+v", st)
	}
	if st := s.poll(t, third.ID, 0, 0); st.Ahead != 0 {
		t.Fatalf("third job %+v, want nobody ahead", st)
	}
	writeFile(t, root+"/gate-one", "", 0o644)
	writeFile(t, root+"/gate-three", "", 0o644)
	if st := s.poll(t, third.ID, 0, 10); st.State != "exited" || *st.ExitCode != 0 {
		t.Fatalf("third job %+v", st)
	}
	if got := readLog(t, root); strings.Contains(got, "two") {
		t.Fatalf("the cancelled job ran: %q", got)
	}
	_ = first
}

func TestShutdownEmptiesTheLine(t *testing.T) {
	s, root := queueServer(t)
	s.start(t, "one")
	queued := s.start(t, "two")
	waitFor(t, "one to start", func() bool { return strings.Contains(readLog(t, root), "one start") })
	s.stop()
	waited := make(chan struct{})
	go func() { s.running.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("running.Wait did not return")
	}
	if n := s.cancelled.Load(); n != 2 {
		t.Errorf("cancelled %d, want 2", n)
	}
	if st := s.poll(t, queued.ID, 0, 0); st.State != "exited" || st.Error == "" {
		t.Fatalf("queued job after shutdown %+v", st)
	}
}
