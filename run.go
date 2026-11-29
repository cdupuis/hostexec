package main

import (
	"context"
	"os/exec"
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
	limit := c.timeout
	if timeout > 0 && timeout < limit {
		limit = timeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	// One writer for both streams: os/exec then hands the child a single
	// pipe, so the output keeps its order and Write is never concurrent.
	out := &tailBuffer{max: maxOutput}
	cmd := exec.CommandContext(ctx, c.path, c.args...)
	cmd.Dir = c.dir
	cmd.Env = c.env
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return Result{}, err
	}
	_ = cmd.Wait()
	// Wait returns once the program exits, but anything it left running in
	// the background would otherwise outlive the call.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)

	exitCode := -1
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}
	return Result{
		ExitCode:    exitCode,
		Output:      out.String(),
		OutputBytes: out.total,
		Truncated:   out.total > int64(len(out.buf)),
		TimedOut:    ctx.Err() == context.DeadlineExceeded,
		DurationMS:  time.Since(start).Milliseconds(),
		Rule:        c.rule,
	}, nil
}

// tailBuffer keeps the last max bytes written to it and counts them all.
type tailBuffer struct {
	max   int
	buf   []byte
	total int64
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.total += int64(len(p))
	b.buf = append(b.buf, p...)
	if over := len(b.buf) - b.max; over > 0 {
		b.buf = b.buf[over:]
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	s := b.buf
	if b.total > int64(len(s)) {
		for i := 0; i < utf8.UTFMax-1 && len(s) > 0 && !utf8.RuneStart(s[0]); i++ {
			s = s[1:]
		}
	}
	return string(s)
}
