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

type jobServer struct {
	session   *mcp.ClientSession
	dir       string
	stop      context.CancelFunc
	running   *sync.WaitGroup
	cancelled *atomic.Int64
}

// newJobServer serves a policy that allows ./job.sh, with body, in a
// fresh directory.
func newJobServer(t *testing.T, body string, maxJobs int) *jobServer {
	t.Helper()
	root := t.TempDir()
	dir := root + "/proj"
	writeScript(t, dir+"/job.sh", body)
	mkdirs(t, root+"/elsewhere")
	policyFile := root + "/policy.yaml"
	writeFile(t, policyFile, fmt.Sprintf("path: [/usr/bin, /bin]\nrules: [{dirs: [%q], programs: [./job.sh]}]", dir), 0o644)
	shutdown, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	s := &jobServer{dir: dir, stop: stop, running: new(sync.WaitGroup), cancelled: new(atomic.Int64)}
	s.session = connect(t, newServer(shutdown, s.running, s.cancelled, policyFile, 1<<16, maxJobs, slog.New(slog.DiscardHandler)))
	return s
}

func (s *jobServer) call(t *testing.T, tool string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := s.session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (s *jobServer) start(t *testing.T, args ...string) jobInfo {
	t.Helper()
	return structured[jobInfo](t, s.call(t, "start", map[string]any{"program": "./job.sh", "args": args, "dir": s.dir}))
}

func (s *jobServer) poll(t *testing.T, id string, offset int64, wait int) jobStatus {
	t.Helper()
	return structured[jobStatus](t, s.call(t, "poll", map[string]any{"id": id, "offset": offset, "wait_seconds": wait}))
}

func (s *jobServer) waitForFile(t *testing.T, name string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(s.dir + "/" + name); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared", name)
		}
	}
}

func TestJobStreamsOutputAndReportsTheExit(t *testing.T) {
	s := newJobServer(t, `echo "one $1"; touch started; while [ ! -e go ]; do sleep 0.05; done; echo two >&2; exit 3`, 8)
	info := s.start(t, "arg")
	if info.State != "running" || info.ExitCode != nil || info.Rule != "rules[0]" || info.Path != s.dir+"/job.sh" {
		t.Fatalf("start returned %+v", info)
	}
	s.waitForFile(t, "started")

	first := s.poll(t, info.ID, 0, 0)
	if first.State != "running" || first.Output != "one arg\n" || first.Offset != 0 || first.NextOffset != 8 || first.ExitCode != nil || first.More {
		t.Fatalf("first poll %+v", first)
	}
	if again := s.poll(t, info.ID, first.NextOffset, 0); again.Output != "" || again.NextOffset != 8 {
		t.Fatalf("poll from next_offset before new output %+v", again)
	}

	writeFile(t, s.dir+"/go", "", 0o644)
	last := s.poll(t, info.ID, first.NextOffset, 10)
	if last.State != "exited" || last.Output != "two\n" || last.Offset != 8 || last.NextOffset != 12 || last.OutputBytes != 12 {
		t.Fatalf("last poll %+v", last)
	}
	if last.ExitCode == nil || *last.ExitCode != 3 || last.TimedOut || last.Cancelled {
		t.Fatalf("last poll %+v, want exit 3", last)
	}

	if whole := s.poll(t, info.ID, 0, 0); whole.Output != "one arg\ntwo\n" {
		t.Fatalf("poll from 0 after exit got %q", whole.Output)
	}
	list := structured[struct{ Jobs []jobInfo }](t, s.call(t, "jobs", nil))
	if len(list.Jobs) != 1 || list.Jobs[0].ID != info.ID || list.Jobs[0].State != "exited" || *list.Jobs[0].ExitCode != 3 {
		t.Fatalf("jobs %+v", list.Jobs)
	}
}

func TestPollWaitReturnsWhenTheJobEnds(t *testing.T) {
	s := newJobServer(t, `sleep 0.3; echo done`, 8)
	info := s.start(t)
	began := time.Now()
	st := s.poll(t, info.ID, 0, 30)
	if st.State != "exited" || st.Output != "done\n" {
		t.Fatalf("poll %+v", st)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("poll waited %s for a job that ran 0.3s", took)
	}
}

func TestPollReturnsLongOutputInPieces(t *testing.T) {
	// 200,000 bytes, more than the 65,536 one poll returns.
	s := newJobServer(t, `i=0; while [ $i -lt 2000 ]; do printf '%099d\n' $i; i=$((i+1)); done`, 8)
	info := s.start(t)
	var got strings.Builder
	var offset int64
	for polls := 0; ; polls++ {
		st := s.poll(t, info.ID, offset, 10)
		got.WriteString(st.Output)
		offset = st.NextOffset
		if len(st.Output) > 1<<16 || st.SkippedBytes != 0 {
			t.Fatalf("poll returned %d bytes, skipped %d", len(st.Output), st.SkippedBytes)
		}
		if st.State == "exited" && !st.More {
			break
		}
		if polls > 20 {
			t.Fatal("output never ran out")
		}
	}
	if got.Len() != 200000 || !strings.HasPrefix(got.String(), fmt.Sprintf("%099d\n", 0)) || !strings.HasSuffix(got.String(), fmt.Sprintf("%099d\n", 1999)) {
		t.Fatalf("read %d bytes in pieces", got.Len())
	}
}

func TestCancelStopsTheJobAndWhatItStarted(t *testing.T) {
	s := newJobServer(t, `(sleep 1; touch survived) & touch started; sleep 30`, 8)
	info := s.start(t)
	s.waitForFile(t, "started")
	began := time.Now()
	st := structured[jobStatus](t, s.call(t, "cancel", map[string]any{"id": info.ID}))
	if st.State != "exited" || !st.Cancelled || st.ExitCode == nil || *st.ExitCode != -1 {
		t.Fatalf("cancel returned %+v", st)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("cancel took %s", took)
	}
	if again := structured[jobStatus](t, s.call(t, "cancel", map[string]any{"id": info.ID})); !again.Cancelled {
		t.Fatalf("second cancel %+v", again)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := os.Stat(s.dir + "/survived"); err == nil {
		t.Fatal("a background child outlived the cancel")
	}
}

func TestStartIsDeniedLikeRun(t *testing.T) {
	s := newJobServer(t, `true`, 8)
	res := s.call(t, "start", map[string]any{"program": s.dir + "/job.sh", "dir": strings.TrimSuffix(s.dir, "proj") + "elsewhere"})
	if !res.IsError || !strings.Contains(toolText(res), "no rule covers") {
		t.Fatalf("got error %v with %q, want a denial", res.IsError, toolText(res))
	}
	if list := structured[struct{ Jobs []jobInfo }](t, s.call(t, "jobs", nil)); len(list.Jobs) != 0 {
		t.Fatalf("a denied start left jobs %+v", list.Jobs)
	}
}

func TestUnknownJobIsAToolError(t *testing.T) {
	s := newJobServer(t, `true`, 8)
	for _, tool := range []string{"poll", "cancel"} {
		if res := s.call(t, tool, map[string]any{"id": "nope"}); !res.IsError || !strings.Contains(toolText(res), `no job "nope"`) {
			t.Errorf("%s got error %v with %q", tool, res.IsError, toolText(res))
		}
	}
}

func TestStartRefusesMoreThanMaxJobs(t *testing.T) {
	s := newJobServer(t, `sleep 30`, 1)
	first := s.start(t)
	if res := s.call(t, "start", map[string]any{"program": "./job.sh", "dir": s.dir}); !res.IsError || !strings.Contains(toolText(res), "already queued or running") {
		t.Fatalf("second start got error %v with %q", res.IsError, toolText(res))
	}
	s.call(t, "cancel", map[string]any{"id": first.ID})
	s.start(t)
}

func TestShutdownStopsJobs(t *testing.T) {
	s := newJobServer(t, `touch started; sleep 2; touch finished`, 8)
	info := s.start(t)
	s.waitForFile(t, "started")
	s.stop()

	waited := make(chan struct{})
	go func() { s.running.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("running.Wait did not return after shutdown")
	}
	if n := s.cancelled.Load(); n != 1 {
		t.Errorf("cancelled %d, want 1", n)
	}
	if st := s.poll(t, info.ID, 0, 0); st.State != "exited" || st.Cancelled {
		t.Fatalf("poll after shutdown %+v", st)
	}
	if res := s.call(t, "start", map[string]any{"program": "./job.sh", "dir": s.dir}); !res.IsError {
		t.Fatal("start after shutdown succeeded")
	}
	time.Sleep(2500 * time.Millisecond)
	if _, err := os.Stat(s.dir + "/finished"); err == nil {
		t.Fatal("the job outlived the shutdown")
	}
}

func TestReadFrom(t *testing.T) {
	cases := []struct {
		name                 string
		written              []string
		max                  int
		offset               int64
		limit                int
		final                bool
		data                 string
		start, next, skipped int64
	}{
		{"all", []string{"abcdef"}, 8, 0, 100, false, "abcdef", 0, 6, 0},
		{"limited", []string{"abcdef"}, 8, 0, 4, false, "abcd", 0, 4, 0},
		{"from the middle", []string{"abcdef"}, 8, 4, 100, false, "ef", 4, 6, 0},
		{"past the end", []string{"abcdef"}, 8, 99, 100, false, "", 6, 6, 0},
		{"negative", []string{"abcdef"}, 8, -5, 100, false, "abcdef", 0, 6, 0},
		{"dropped", []string{"abcdef", "ghij"}, 8, 0, 100, false, "cdefghij", 2, 10, 2},
		{"a rune still being written waits", []string{"ab\xc3"}, 8, 0, 100, false, "ab", 0, 2, 0},
		{"a rune cut by the limit waits", []string{"aé"}, 8, 0, 2, false, "a", 0, 1, 0},
		{"a cut rune at the end of a finished job is returned", []string{"ab\xc3"}, 8, 0, 100, true, "ab\xc3", 0, 3, 0},
		{"a rune cut by dropping is skipped", []string{"éabcdefg"}, 8, 0, 100, false, "abcdefg", 2, 9, 1},
	}
	for _, c := range cases {
		b := &tailBuffer{max: c.max}
		for _, w := range c.written {
			b.Write([]byte(w))
		}
		data, start, next, skipped := b.readFrom(c.offset, c.limit, c.final)
		if data != c.data || start != c.start || next != c.next || skipped != c.skipped {
			t.Errorf("%s: got %q start %d next %d skipped %d, want %q %d %d %d", c.name, data, start, next, skipped, c.data, c.start, c.next, c.skipped)
		}
	}
}
