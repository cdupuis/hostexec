package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var version = "dev"

type runInput struct {
	Program        string   `json:"program" jsonschema:"a bare name looked up in the policy's search path, an absolute path on the host, or a path relative to dir such as ./scripts/test"`
	Args           []string `json:"args,omitempty" jsonschema:"arguments passed to the program as they are, without a shell"`
	Dir            string   `json:"dir" jsonschema:"absolute path of the working directory on the host machine, not in this sandbox"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty" jsonschema:"shortens the program's timeout in the policy when positive"`
}

type policyView struct {
	Path   []string       `json:"path" jsonschema:"where bare program names are looked up; also the PATH programs see"`
	Env    []string       `json:"env" jsonschema:"names of extra environment variables set for every command"`
	Queues map[string]int `json:"queues" jsonschema:"how many commands of each queue run at once; the rest wait in line"`
	Rules  []ruleView     `json:"rules"`
}

type programView struct {
	Program string `json:"program" jsonschema:"bare names resolve through path, ./ entries against the dir of the run call"`
	Timeout string `json:"timeout"`
	Queue   string `json:"queue,omitempty" jsonschema:"the queue the program waits in, if any"`
}

type ruleView struct {
	Name     string        `json:"name"`
	Dirs     []string      `json:"dirs" jsonschema:"host directories this rule covers, with everything below them"`
	Programs []programView `json:"programs"`
	Sandbox  bool          `json:"sandbox" jsonschema:"true when the rule's commands run under a macOS Seatbelt profile"`
}

const runDescription = `Run a program on the host machine, not in this sandbox, and return its exit code and output.
dir is an absolute path on the host. The host's policy decides which programs may run in which directories: call the policy tool first to see them.
The program runs without a shell, with an empty stdin and a fixed environment. stdout and stderr are combined, and only the end is kept when the output is long.
For builds and test runs that take more than a few minutes, use start and poll instead.
When the program is in a queue that is full, the call waits for its turn first.`

const startDescription = `Start a program on the host machine, not in this sandbox, without waiting for it, and return a job id.
Use it for builds and test runs that take minutes: follow the console output and get the exit code with poll, stop the job with cancel.
Takes the same arguments as run, and the host's policy decides the same way.
When the program is in a queue that is full, the job waits in line with state queued until its turn.`

const pollDescription = `Get a job's state and console output. Pass offset 0 the first time, then next_offset from the previous poll to get only new output.
wait_seconds waits up to that long for the job to finish before answering. When more is true, output past next_offset is waiting: poll again right away.
Once state is exited, exit_code, timed_out and duration_ms are set.`

const cancelDescription = `Stop a running job and everything it started, and return its final state.`

const jobsDescription = `List the jobs started with start that hostexec still remembers, running or finished, oldest first.`

const policyDescription = `Show the host's policy: which programs the run tool may start in which host directories, where bare program names are looked up, and the names of the environment variables commands get. Call this before run.`

type pollInput struct {
	ID          string `json:"id" jsonschema:"job id from start"`
	Offset      int64  `json:"offset,omitempty" jsonschema:"byte offset into the job's output to read from; next_offset of the previous poll"`
	WaitSeconds int    `json:"wait_seconds,omitempty" jsonschema:"wait up to this many seconds, at most 60, for the job to finish before answering"`
}

type idInput struct {
	ID string `json:"id" jsonschema:"job id from start"`
}

type jobInfo struct {
	ID        string   `json:"id"`
	Program   string   `json:"program"`
	Args      []string `json:"args"`
	Dir       string   `json:"dir"`
	Path      string   `json:"path" jsonschema:"the program file that runs"`
	Rule      string   `json:"rule" jsonschema:"name of the policy rule that allowed the job"`
	Sandboxed bool     `json:"sandboxed" jsonschema:"true when the job runs under the rule's macOS Seatbelt profile"`
	StartedAt string   `json:"started_at" jsonschema:"when start was called"`
	State     string   `json:"state" jsonschema:"queued, running or exited"`
	Ahead     int      `json:"queued_behind,omitempty" jsonschema:"while queued: how many commands wait in line before this one"`
	ExitCode  *int     `json:"exit_code,omitempty" jsonschema:"set once exited; -1 when the program was killed by a signal"`
}

type jobStatus struct {
	ID           string `json:"id"`
	State        string `json:"state" jsonschema:"queued, running or exited"`
	Ahead        int    `json:"queued_behind,omitempty" jsonschema:"while queued: how many commands wait in line before this one"`
	Output       string `json:"output" jsonschema:"stdout and stderr interleaved, from offset to next_offset"`
	Offset       int64  `json:"offset" jsonschema:"byte offset of the first byte of output"`
	NextOffset   int64  `json:"next_offset" jsonschema:"offset for the next poll"`
	More         bool   `json:"more" jsonschema:"true when output past next_offset is already waiting"`
	SkippedBytes int64  `json:"skipped_bytes,omitempty" jsonschema:"output before offset that was dropped, because a job keeps only its last MiB"`
	OutputBytes  int64  `json:"output_bytes" jsonschema:"total bytes the job has written so far"`
	ExitCode     *int   `json:"exit_code,omitempty" jsonschema:"set once exited; -1 when the program was killed by a signal"`
	TimedOut     bool   `json:"timed_out,omitempty" jsonschema:"true when the job was killed for running too long"`
	Cancelled    bool   `json:"cancelled,omitempty" jsonschema:"true when cancel stopped the job"`
	Error        string `json:"error,omitempty" jsonschema:"why the job ended without running its program"`
	DurationMS   int64  `json:"duration_ms" jsonschema:"run time so far, or in total once exited; 0 while queued"`
	Rule         string `json:"rule"`
	Sandboxed    bool   `json:"sandboxed"`
}

func (j *job) info() jobInfo {
	info := jobInfo{
		ID: j.id, Program: j.req.Program, Args: j.req.Args, Dir: j.req.Dir, Path: j.path, Rule: j.rule,
		Sandboxed: j.sandboxed, StartedAt: j.submitted.UTC().Format(time.RFC3339), State: j.state(),
	}
	if info.Args == nil {
		info.Args = []string{}
	}
	switch info.State {
	case "exited":
		info.ExitCode = &j.result.ExitCode
	case "queued":
		info.Ahead = j.ticket.ahead()
	}
	return info
}

func (j *job) status(offset int64, limit int) jobStatus {
	state := j.state()
	data, start, next, skipped := j.out.readFrom(offset, limit, state == "exited")
	total, _ := j.out.size()
	st := jobStatus{
		ID: j.id, State: state, Output: data, Offset: start, NextOffset: next,
		More: next < total, SkippedBytes: skipped, OutputBytes: total, Rule: j.rule, Sandboxed: j.sandboxed,
	}
	switch state {
	case "exited":
		st.ExitCode = &j.result.ExitCode
		st.TimedOut = j.result.TimedOut
		st.Cancelled = j.cancelled.Load()
		st.Error = j.err
		st.DurationMS = j.result.DurationMS
	case "running":
		st.DurationMS = time.Since(time.Unix(0, j.runningAt.Load())).Milliseconds()
	case "queued":
		st.Ahead = j.ticket.ahead()
	}
	return st
}

// newServer serves the run and policy tools. Once shutdown is done it
// refuses new run calls and cancels the ones in flight. running tracks
// each run call until it returns, and cancelled counts the calls that
// shutdown cut short.
func newServer(shutdown context.Context, running *sync.WaitGroup, cancelled *atomic.Int64, policyFile string, maxOutput, maxJobs int, logger *slog.Logger) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "hostexec", Version: version}, nil)
	jobs := newJobTable(maxJobs)
	queues := newLines()
	destructive := true

	mcp.AddTool(server, &mcp.Tool{Name: "run", Description: runDescription},
		func(ctx context.Context, _ *mcp.CallToolRequest, in runInput) (*mcp.CallToolResult, Result, error) {
			if shutdown.Err() != nil {
				return nil, Result{}, errors.New("hostexec is shutting down")
			}
			running.Add(1)
			defer running.Done()
			log := logger.With("program", in.Program, "args", in.Args, "dir", in.Dir)
			p, err := Load(policyFile)
			if err != nil {
				log.Error("run", "decision", "error", "error", err)
				return nil, Result{}, err
			}
			cmd, err := p.Authorize(Request{Program: in.Program, Args: in.Args, Dir: in.Dir})
			if err != nil {
				log.Warn("run", "decision", "denied", "reason", err)
				return nil, Result{}, err
			}
			log = log.With("path", cmd.Path(), "rule", cmd.Rule(), "sandboxed", cmd.Sandboxed())
			// The SDK does not cancel handler contexts when the server stops.
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			stopCancel := context.AfterFunc(shutdown, cancel)
			turn := queues.join(cmd.queue, cmd.limit)
			if err := turn.wait(ctx); err != nil {
				if !stopCancel() {
					cancelled.Add(1)
				}
				log.Info("run", "decision", "allowed", "cancelled_in_line", true)
				return nil, Result{}, errors.New("cancelled while waiting in line for an earlier command of the same queue")
			}
			defer turn.leave()
			res, err := Run(ctx, cmd, time.Duration(in.TimeoutSeconds)*time.Second, maxOutput)
			if !stopCancel() {
				cancelled.Add(1)
			}
			if err != nil {
				log.Error("run", "decision", "error", "error", err)
				return nil, Result{}, err
			}
			log.Info("run", "decision", "allowed", "exit_code", res.ExitCode, "timed_out", res.TimedOut, "duration_ms", res.DurationMS)
			return nil, res, nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "start", Description: startDescription},
		func(ctx context.Context, _ *mcp.CallToolRequest, in runInput) (*mcp.CallToolResult, jobInfo, error) {
			if shutdown.Err() != nil {
				return nil, jobInfo{}, errors.New("hostexec is shutting down")
			}
			log := logger.With("program", in.Program, "args", in.Args, "dir", in.Dir)
			p, err := Load(policyFile)
			if err != nil {
				log.Error("start", "decision", "error", "error", err)
				return nil, jobInfo{}, err
			}
			req := Request{Program: in.Program, Args: in.Args, Dir: in.Dir}
			cmd, err := p.Authorize(req)
			if err != nil {
				log.Warn("start", "decision", "denied", "reason", err)
				return nil, jobInfo{}, err
			}
			j := &job{
				id: newJobID(), req: req, path: cmd.Path(), rule: cmd.Rule(), sandboxed: cmd.Sandboxed(),
				submitted: time.Now(), out: &tailBuffer{max: jobBufferBytes}, done: make(chan struct{}),
			}
			log = log.With("job", j.id, "path", cmd.Path(), "rule", cmd.Rule(), "sandboxed", cmd.Sandboxed())
			// The job outlives this call, so it doesn't run under ctx.
			jobCtx, cancel := context.WithCancel(context.Background())
			j.cancel = cancel
			j.ticket = queues.join(cmd.queue, cmd.limit)
			if err := jobs.add(j); err != nil {
				j.ticket.leave()
				cancel()
				log.Warn("start", "decision", "refused", "reason", err)
				return nil, jobInfo{}, err
			}
			stopCancel := context.AfterFunc(shutdown, cancel)
			finish := func(res Result, err error) {
				if !stopCancel() {
					cancelled.Add(1)
				}
				j.result = res
				if err != nil {
					j.err = err.Error()
				}
				j.finished = time.Now()
				close(j.done)
				log.Info("job", "exit_code", res.ExitCode, "timed_out", res.TimedOut, "cancelled", j.cancelled.Load(), "error", j.err, "duration_ms", res.DurationMS)
			}
			running.Add(1)
			go func() {
				defer running.Done()
				defer cancel()
				failed := Result{ExitCode: -1, Rule: j.rule}
				if err := j.ticket.wait(jobCtx); err != nil {
					finish(failed, errors.New("stopped while waiting in line"))
					return
				}
				j.runningAt.Store(time.Now().UnixNano())
				proc, err := startProcess(jobCtx, cmd, time.Duration(in.TimeoutSeconds)*time.Second, j.out)
				if err != nil {
					j.ticket.leave()
					finish(failed, err)
					return
				}
				res := proc.wait()
				j.ticket.leave()
				finish(res, nil)
			}()
			info := j.info()
			log.Info("start", "decision", "allowed", "state", info.State, "queued_behind", info.Ahead)
			return nil, info, nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "poll", Description: pollDescription, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in pollInput) (*mcp.CallToolResult, jobStatus, error) {
			if in.ID == "" {
				return nil, jobStatus{}, errNoID
			}
			j, err := jobs.get(in.ID)
			if err != nil {
				return nil, jobStatus{}, err
			}
			if wait := min(max(in.WaitSeconds, 0), 60); wait > 0 {
				timer := time.NewTimer(time.Duration(wait) * time.Second)
				defer timer.Stop()
				select {
				case <-j.done:
				case <-timer.C:
				case <-ctx.Done():
				case <-shutdown.Done():
				}
			}
			return nil, j.status(in.Offset, maxOutput), nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "cancel", Description: cancelDescription, Annotations: &mcp.ToolAnnotations{DestructiveHint: &destructive, IdempotentHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in idInput) (*mcp.CallToolResult, jobStatus, error) {
			if in.ID == "" {
				return nil, jobStatus{}, errNoID
			}
			j, err := jobs.get(in.ID)
			if err != nil {
				return nil, jobStatus{}, err
			}
			if !j.exited() {
				j.cancelled.Store(true)
				j.cancel()
				logger.Info("cancel", "job", j.id)
				select {
				case <-j.done:
				case <-ctx.Done():
				}
			}
			total, _ := j.out.size()
			return nil, j.status(max(total-int64(maxOutput), 0), maxOutput), nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "jobs", Description: jobsDescription, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, struct {
			Jobs []jobInfo `json:"jobs"`
		}, error) {
			var out struct {
				Jobs []jobInfo `json:"jobs"`
			}
			out.Jobs = []jobInfo{}
			for _, j := range jobs.list() {
				out.Jobs = append(out.Jobs, j.info())
			}
			return nil, out, nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "policy", Description: policyDescription, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, policyView, error) {
			p, err := Load(policyFile)
			if err != nil {
				return nil, policyView{}, err
			}
			view := policyView{Path: p.Path, Env: slices.AppendSeq([]string{}, maps.Keys(p.Env)), Queues: map[string]int{}, Rules: []ruleView{}}
			slices.Sort(view.Env)
			maps.Copy(view.Queues, p.Queues)
			for _, r := range p.Rules {
				rv := ruleView{Name: r.Name, Dirs: r.Dirs, Programs: []programView{}, Sandbox: r.Sandbox != nil}
				for _, prog := range r.Programs {
					rv.Programs = append(rv.Programs, programView{Program: prog.Program, Timeout: prog.Timeout.String(), Queue: prog.Queue})
				}
				view.Rules = append(view.Rules, rv)
			}
			return nil, view, nil
		})

	return server
}

func newHTTPHandler(server *mcp.Server, token string) http.Handler {
	// Requests from the sandbox arrive through a proxy with Host
	// host.docker.internal, which the SDK's localhost check rejects. The
	// required token blocks DNS rebinding instead.
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{DisableLocalhostProtection: true})
	want := []byte("Bearer " + token)
	authorized := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	})
	return http.NewCrossOriginProtection().Handler(authorized)
}
