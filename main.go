package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const usage = `usage:
  hostexec serve [--policy FILE] [--http ADDR] [--max-output BYTES] [--max-jobs N]
  hostexec check [--policy FILE] [--profile] --dir DIR -- PROGRAM [ARGS...]
  hostexec version

serve over --http needs HOSTEXEC_TOKEN, the bearer token clients must send.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		os.Exit(serve(os.Args[2:]))
	case "check":
		os.Exit(check(os.Args[2:]))
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func defaultPolicyFile() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "hostexec", "policy.yaml")
}

func serve(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	policyFile := fs.String("policy", defaultPolicyFile(), "policy `file`")
	addr := fs.String("http", "", "serve streamable HTTP on `addr` at /mcp instead of stdio")
	maxOutput := fs.Int("max-output", 65536, "keep at most this many trailing `bytes` of output; also the most one poll returns")
	maxJobs := fs.Int("max-jobs", 8, "run at most this many jobs from the start tool at once")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *maxOutput <= 0 || *maxJobs <= 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	token := os.Getenv("HOSTEXEC_TOKEN")
	if *addr != "" && token == "" {
		fmt.Fprintln(os.Stderr, "hostexec: --http needs HOSTEXEC_TOKEN set to the bearer token clients must send")
		return 2
	}
	if _, err := Load(*policyFile); err != nil {
		fmt.Fprintln(os.Stderr, "hostexec:", err)
		return 1
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var running sync.WaitGroup
	var cancelled atomic.Int64
	defer func() {
		stop()
		waited := make(chan struct{})
		go func() { running.Wait(); close(waited) }()
		select {
		case <-waited:
			logger.Info("stopped", "cancelled", cancelled.Load())
		case <-time.After(10 * time.Second):
			logger.Warn("stopped before all calls returned", "cancelled", cancelled.Load())
		}
	}()
	server := newServer(ctx, &running, &cancelled, *policyFile, *maxOutput, *maxJobs, logger)
	if *addr == "" {
		if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
			logger.Error("stdio", "error", err)
			return 1
		}
		return 0
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		logger.Error("listen", "error", err)
		return 1
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", newHTTPHandler(server, token))
	logger.Info("listening", "url", "http://"+ln.Addr().String()+"/mcp", "policy", *policyFile)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	select {
	case err := <-served:
		logger.Error("serve", "error", err)
		return 1
	case <-ctx.Done():
	}
	// A client's open event stream keeps Shutdown waiting until it times out.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if srv.Shutdown(shutdownCtx) != nil {
		srv.Close()
	}
	return 0
}

func check(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	policyFile := fs.String("policy", defaultPolicyFile(), "policy `file`")
	dir := fs.String("dir", "", "working `directory` of the request")
	showProfile := fs.Bool("profile", false, "print the Seatbelt profile and parameters a sandboxed rule uses")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || fs.NArg() == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	absDir, err := filepath.Abs(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostexec:", err)
		return 2
	}
	p, err := Load(*policyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostexec:", err)
		return 1
	}
	cmd, err := p.Authorize(Request{Program: fs.Arg(0), Args: fs.Args()[1:], Dir: absDir})
	if err != nil {
		fmt.Println("denied:", err)
		return 1
	}
	fmt.Printf("allowed: %s (rule %s)\n", cmd.Path(), cmd.Rule())
	if cmd.limit > 0 {
		fmt.Printf("queue: %s, %d at a time\n", cmd.queue, cmd.limit)
	}
	fmt.Printf("timeout: %s\n", cmd.timeout)
	if cmd.sandbox == nil {
		return 0
	}
	fmt.Printf("sandbox: network %s, runs %s\n", cmd.sandbox.network, strings.Join(append([]string{cmd.path}, cmd.args...), " "))
	if *showProfile {
		for _, kv := range cmd.sandbox.params {
			fmt.Printf("param %s=%s\n", kv[0], kv[1])
		}
		fmt.Println("param JOBTMP=<a new temp directory per command>")
		fmt.Print(cmd.sandbox.profile)
	}
	// Seatbelt rejects a profile it can't compile only when it runs, so try
	// it on a program that does nothing.
	tmp, err := os.MkdirTemp("", "hostexec-check-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostexec:", err)
		return 1
	}
	defer os.RemoveAll(tmp)
	try := cmd.sandbox.argv("/usr/bin/true", nil, resolvedPath(tmp))
	if out, err := exec.Command(try[0], try[1:]...).CombinedOutput(); err != nil {
		fmt.Printf("sandbox profile: does not work: %v %s\n", err, strings.TrimSpace(string(out)))
		return 1
	}
	fmt.Println("sandbox profile: works")
	return 0
}
