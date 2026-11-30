package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// Result is what a finished command reports back.
type Result struct {
	ExitCode    int    `json:"exit_code" jsonschema:"exit status; -1 when the program was killed by a signal"`
	Output      string `json:"output" jsonschema:"stdout and stderr interleaved; only the tail when truncated"`
	OutputBytes int64  `json:"output_bytes" jsonschema:"total bytes the program wrote, including any that were dropped"`
	Truncated   bool   `json:"truncated" jsonschema:"true when output keeps only the last bytes"`
	TimedOut    bool   `json:"timed_out" jsonschema:"true when the program was killed for running too long"`
	DurationMS  int64  `json:"duration_ms"`
	Rule        string `json:"rule" jsonschema:"name of the policy rule that allowed the command"`
}

// Run runs an authorized command and waits for it. The timeout is the
// rule's, shortened by the requested one if that is positive. A non-zero
// exit is a normal Result; the error is only for a program that could not
// start.
func Run(ctx context.Context, c Command, timeout time.Duration, maxOutput int) (Result, error) {
	p, err := startProcess(ctx, c, timeout, &tailBuffer{max: maxOutput})
	if err != nil {
		return Result{}, err
	}
	return p.wait(), nil
}

// process is a started command. Its output collects in out while it runs.
type process struct {
	cmd    *exec.Cmd
	ctx    context.Context
	cancel context.CancelFunc
	start  time.Time
	out    *tailBuffer
	rule   string
	// jobTmp is the sandboxed command's own temp directory, removed when
	// it ends.
	jobTmp string
}

func startProcess(ctx context.Context, c Command, timeout time.Duration, out *tailBuffer) (*process, error) {
	limit := c.timeout
	if timeout > 0 && timeout < limit {
		limit = timeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)

	path, args, env, jobTmp := c.path, c.args, c.env, ""
	if c.sandbox != nil {
		var err error
		if jobTmp, err = os.MkdirTemp("", "hostexec-job-"); err != nil {
			cancel()
			return nil, err
		}
		jobTmp = resolvedPath(jobTmp)
		argv := c.sandbox.argv(c.path, c.args, jobTmp)
		path, args = argv[0], argv[1:]
		env = withEnv(env, "TMPDIR", jobTmp+"/")
	}

	// One writer for both streams: os/exec then hands the child a single
	// pipe, so the output keeps its order and Write is never concurrent.
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = c.dir
	cmd.Env = env
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second

	p := &process{cmd: cmd, ctx: ctx, cancel: cancel, start: time.Now(), out: out, rule: c.rule, jobTmp: jobTmp}
	if err := cmd.Start(); err != nil {
		cancel()
		p.removeJobTmp()
		return nil, err
	}
	return p, nil
}

func (p *process) removeJobTmp() {
	if p.jobTmp != "" {
		_ = os.RemoveAll(p.jobTmp)
	}
}

// withEnv returns env with key set to value.
func withEnv(env []string, key, value string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, key+"=") {
			out = append(out, kv)
		}
	}
	return append(out, key+"="+value)
}

// wait blocks until the program exits, then kills anything it left
// running in its process group.
func (p *process) wait() Result {
	defer p.cancel()
	_ = p.cmd.Wait()
	// Wait returns once the program exits, but anything it left running in
	// the background would otherwise outlive the command.
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	p.removeJobTmp()

	exitCode := -1
	if p.cmd.ProcessState != nil {
		exitCode = p.cmd.ProcessState.ExitCode()
	}
	total, truncated := p.out.size()
	return Result{
		ExitCode:    exitCode,
		Output:      p.out.String(),
		OutputBytes: total,
		Truncated:   truncated,
		TimedOut:    p.ctx.Err() == context.DeadlineExceeded,
		DurationMS:  time.Since(p.start).Milliseconds(),
		Rule:        p.rule,
	}
}

// tailBuffer keeps the last max bytes written to it and counts them all.
// It is safe to read while the program writes.
type tailBuffer struct {
	mu    sync.Mutex
	max   int
	buf   []byte
	total int64
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += int64(len(p))
	b.buf = append(b.buf, p...)
	if over := len(b.buf) - b.max; over > 0 {
		b.buf = b.buf[over:]
	}
	return len(p), nil
}

func (b *tailBuffer) size() (total int64, truncated bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total, b.total > int64(len(b.buf))
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.buf
	if b.total > int64(len(s)) {
		s = skipContinuation(s)
	}
	return string(s)
}

// readFrom returns up to limit bytes of output starting at byte offset,
// counted from the start of everything the program wrote. Output already
// dropped from the buffer is skipped, and skipped says how much. A rune
// cut at either end is left out; next is where the following read starts.
// With final set, a cut rune at the end is returned rather than held back,
// since no more bytes will complete it.
func (b *tailBuffer) readFrom(offset int64, limit int, final bool) (data string, start, next, skipped int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	first := b.total - int64(len(b.buf))
	offset = max(offset, 0)
	if offset > b.total {
		offset = b.total
	}
	if offset < first {
		skipped = first - offset
		offset = first
	}
	s := b.buf[offset-first:]
	if skipped > 0 {
		n := len(s)
		s = skipContinuation(s)
		offset += int64(n - len(s))
	}
	more := len(s) > limit
	if more {
		s = s[:limit]
	}
	if more || !final {
		s = trimCutRune(s)
	}
	return string(s), offset, offset + int64(len(s)), skipped
}

func skipContinuation(s []byte) []byte {
	for i := 0; i < utf8.UTFMax-1 && len(s) > 0 && !utf8.RuneStart(s[0]); i++ {
		s = s[1:]
	}
	return s
}

// trimCutRune drops an incomplete rune at the end of s.
func trimCutRune(s []byte) []byte {
	for i := 1; i <= utf8.UTFMax && i <= len(s); i++ {
		if c := s[len(s)-i]; utf8.RuneStart(c) {
			if !utf8.FullRune(s[len(s)-i:]) {
				return s[:len(s)-i]
			}
			return s
		}
	}
	return s
}
