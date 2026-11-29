package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const scriptPolicy = `
path: [/usr/bin, /bin]
rules:
  - dirs: [%q]
    programs: [./run.sh]
`

// scriptCommand writes body to run.sh in a fresh directory and authorizes
// running it there under policy, a format string taking that directory.
func scriptCommand(t *testing.T, policy, body string, args ...string) (Command, string) {
	t.Helper()
	dir := t.TempDir()
	writeScript(t, filepath.Join(dir, "run.sh"), body)
	p := loadPolicy(t, fmt.Sprintf(policy, dir))
	cmd, err := p.Authorize(Request{Program: "./run.sh", Args: args, Dir: dir})
	if err != nil {
		t.Fatalf("denied: %v", err)
	}
	return cmd, dir
}

func run(t *testing.T, cmd Command, timeout time.Duration, maxOutput int) Result {
	t.Helper()
	res, err := Run(t.Context(), cmd, timeout, maxOutput)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRunReportsExitCode(t *testing.T) {
	cmd, _ := scriptCommand(t, scriptPolicy, "exit 3")
	res := run(t, cmd, 0, 1024)
	if res.ExitCode != 3 || res.TimedOut {
		t.Fatalf("got exit %d timed_out %v, want exit 3", res.ExitCode, res.TimedOut)
	}
}

func TestRunInterleavesStdoutAndStderr(t *testing.T) {
	cmd, _ := scriptCommand(t, scriptPolicy, "echo one; echo two >&2; echo three")
	res := run(t, cmd, 0, 1024)
	if want := "one\ntwo\nthree\n"; res.Output != want || res.Truncated {
		t.Fatalf("output %q truncated %v, want %q", res.Output, res.Truncated, want)
	}
}

func TestRunKeepsTheTailOfLongOutput(t *testing.T) {
	cmd, _ := scriptCommand(t, scriptPolicy, `i=0; while [ $i -lt 100 ]; do printf '%03d\n' $i; i=$((i+1)); done`)
	res := run(t, cmd, 0, 40)
	want := "090\n091\n092\n093\n094\n095\n096\n097\n098\n099\n"
	if res.Output != want || res.OutputBytes != 400 || !res.Truncated {
		t.Fatalf("got %q (%d bytes, truncated %v), want %q (400 bytes, truncated)",
			res.Output, res.OutputBytes, res.Truncated, want)
	}
}

func TestRunDropsARuneCutInHalf(t *testing.T) {
	cmd, _ := scriptCommand(t, scriptPolicy, `printf '%s' 'ééééé'`)
	res := run(t, cmd, 0, 5)
	if res.Output != "éé" || res.OutputBytes != 10 || !res.Truncated {
		t.Fatalf("got %q (%d bytes, truncated %v), want \"éé\" (10 bytes, truncated)",
			res.Output, res.OutputBytes, res.Truncated)
	}
}

func TestRunTimeoutKillsTheWholeProcessGroup(t *testing.T) {
	cmd, dir := scriptCommand(t, scriptPolicy, `(sleep 2; echo alive > "$1") &
sleep 30`, "marker")
	start := time.Now()
	res := run(t, cmd, 500*time.Millisecond, 1024)
	if !res.TimedOut || res.ExitCode != -1 {
		t.Fatalf("got exit %d timed_out %v, want a timeout with exit -1", res.ExitCode, res.TimedOut)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("Run returned after %s", elapsed)
	}
	time.Sleep(time.Until(start.Add(3 * time.Second)))
	if _, err := os.Stat(filepath.Join(dir, "marker")); err == nil {
		t.Fatal("background child outlived the timeout")
	}
}

func TestRunKillsWhatTheProgramLeftRunning(t *testing.T) {
	cmd, dir := scriptCommand(t, scriptPolicy, `(sleep 1; echo alive > "$1") >/dev/null 2>&1 &
echo started`, "marker")
	start := time.Now()
	res := run(t, cmd, 0, 1024)
	if res.ExitCode != 0 || res.Output != "started\n" {
		t.Fatalf("got exit %d output %q, want exit 0 output \"started\\n\"", res.ExitCode, res.Output)
	}
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("Run returned after %s, want it back before the background child wakes", elapsed)
	}
	time.Sleep(time.Until(start.Add(2 * time.Second)))
	if _, err := os.Stat(filepath.Join(dir, "marker")); err == nil {
		t.Fatal("background child outlived the call")
	}
}

func TestRunTimeoutIsCappedByTheRule(t *testing.T) {
	policy := scriptPolicy + "    timeout: 300ms\n"
	for _, requested := range []time.Duration{0, time.Hour} {
		t.Run(fmt.Sprint("requested ", requested), func(t *testing.T) {
			cmd, _ := scriptCommand(t, policy, "sleep 30")
			res := run(t, cmd, requested, 1024)
			if !res.TimedOut {
				t.Fatalf("got exit %d without a timeout", res.ExitCode)
			}
		})
	}
}

func TestRunBuildsTheEnvironment(t *testing.T) {
	t.Setenv("HOSTEXEC_TEST_SECRET", "leaked")
	t.Setenv("HOME", "/home/someone")
	t.Setenv("LANG", "en_US.UTF-8")
	policy := "env:\n  FROM_POLICY: yes\n  LANG: C\n" + scriptPolicy
	cmd, _ := scriptCommand(t, policy, "env")
	env := strings.Split(run(t, cmd, 0, 1<<16).Output, "\n")

	for _, want := range []string{"PATH=/usr/bin:/bin", "HOME=/home/someone", "LANG=C", "FROM_POLICY=yes"} {
		if !slices.Contains(env, want) {
			t.Errorf("child env lacks %s:\n%s", want, strings.Join(env, "\n"))
		}
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "HOSTEXEC_TEST_SECRET=") {
			t.Errorf("child inherited %s", kv)
		}
	}
}

func TestRunStartsInTheRequestDir(t *testing.T) {
	cmd, dir := scriptCommand(t, scriptPolicy, "pwd -P")
	if got, want := run(t, cmd, 0, 1024).Output, realPath(t, dir)+"\n"; got != want {
		t.Fatalf("ran in %q, want %q", got, want)
	}
}
