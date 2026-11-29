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
	TimeoutSeconds int      `json:"timeout_seconds,omitempty" jsonschema:"shortens the rule's timeout when positive"`
}

type policyView struct {
	Path  []string   `json:"path" jsonschema:"where bare program names are looked up; also the PATH programs see"`
	Env   []string   `json:"env" jsonschema:"names of extra environment variables set for every command"`
	Rules []ruleView `json:"rules"`
}

type ruleView struct {
	Name     string   `json:"name"`
	Dirs     []string `json:"dirs" jsonschema:"host directories this rule covers, with everything below them"`
	Programs []string `json:"programs" jsonschema:"bare names resolve through path, ./ entries against the dir of the run call"`
	Timeout  string   `json:"timeout"`
}

const runDescription = `Run a program on the host machine, not in this sandbox, and return its exit code and output.
dir is an absolute path on the host. The host's policy decides which programs may run in which directories: call the policy tool first to see them.
The program runs without a shell, with an empty stdin and a fixed environment. stdout and stderr are combined, and only the end is kept when the output is long.`

const policyDescription = `Show the host's policy: which programs the run tool may start in which host directories, where bare program names are looked up, and the names of the environment variables commands get. Call this before run.`

// newServer serves the run and policy tools. Once shutdown is done it
// refuses new run calls and cancels the ones in flight. running tracks
// each run call until it returns, and cancelled counts the calls that
// shutdown cut short.
func newServer(shutdown context.Context, running *sync.WaitGroup, cancelled *atomic.Int64, policyFile string, maxOutput int, logger *slog.Logger) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "hostexec", Version: version}, nil)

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
			log = log.With("path", cmd.Path(), "rule", cmd.Rule())
			// The SDK does not cancel handler contexts when the server stops.
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			stopCancel := context.AfterFunc(shutdown, cancel)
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

	mcp.AddTool(server, &mcp.Tool{Name: "policy", Description: policyDescription, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, policyView, error) {
			p, err := Load(policyFile)
			if err != nil {
				return nil, policyView{}, err
			}
			view := policyView{Path: p.Path, Env: slices.AppendSeq([]string{}, maps.Keys(p.Env)), Rules: []ruleView{}}
			slices.Sort(view.Env)
			for _, r := range p.Rules {
				view.Rules = append(view.Rules, ruleView{Name: r.Name, Dirs: r.Dirs, Programs: r.Programs, Timeout: r.Timeout.String()})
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
