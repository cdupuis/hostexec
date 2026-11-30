package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeSandboxExec stands in for /usr/bin/sandbox-exec on any OS: it logs
// its arguments, one base64 line each, skips -p and -D, and runs the rest.
func fakeSandboxExec(t *testing.T) (logFile string) {
	t.Helper()
	dir := t.TempDir()
	logFile = dir + "/args"
	writeScript(t, dir+"/sandbox-exec", fmt.Sprintf(`for a; do printf '%%s' "$a" | base64 | tr -d '\n' >> %q; echo >> %q; done
while [ $# -gt 0 ]; do case "$1" in -p|-D) shift 2;; *) break;; esac; done
exec "$@"`, logFile, logFile))
	oldExec, oldSupported := sandboxExec, seatbeltSupported
	sandboxExec, seatbeltSupported = dir+"/sandbox-exec", true
	t.Cleanup(func() { sandboxExec, seatbeltSupported = oldExec, oldSupported })
	return logFile
}

func loggedArgs(t *testing.T, logFile string) []string {
	t.Helper()
	b, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	var args []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		a, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			t.Fatal(err)
		}
		args = append(args, string(a))
	}
	return args
}

// params returns the -D parameters in args.
func params(args []string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-D" {
			k, v, _ := strings.Cut(args[i+1], "=")
			m[k] = v
		}
	}
	return m
}

const sandboxPolicy = `
path: [/usr/bin, /bin]
rules:
  - dirs: [%q]
    programs: [./run.sh]
    sandbox:
      network: localhost
      write: [./generated, %q]
      deny_read: [%q]
`

func TestSandboxedCommandRunsThroughSandboxExec(t *testing.T) {
	logFile := fakeSandboxExec(t)
	extra := t.TempDir()
	secret := t.TempDir() + "/secrets"
	dir := t.TempDir()
	writeScript(t, dir+"/run.sh", `echo "args $*"; echo "tmp $TMPDIR"; touch "$TMPDIR/scratch"`)
	p := loadPolicy(t, fmt.Sprintf(sandboxPolicy, dir, extra, secret))
	cmd, err := p.Authorize(Request{Program: "./run.sh", Args: []string{"a b"}, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !cmd.Sandboxed() {
		t.Fatal("the command is not sandboxed")
	}
	res := run(t, cmd, 0, 4096)
	if res.ExitCode != 0 || !strings.HasPrefix(res.Output, "args a b\ntmp ") {
		t.Fatalf("got %+v", res)
	}

	args := loggedArgs(t, logFile)
	if args[0] != "-p" {
		t.Fatalf("first argument %q, want -p", args[0])
	}
	profile := args[1]
	if want := []string{dir + "/run.sh", "a b"}; !slices.Equal(args[len(args)-2:], want) {
		t.Fatalf("command %q, want %q", args[len(args)-2:], want)
	}
	got := params(args)
	realDir := realPath(t, dir)
	jobTmp := got["JOBTMP"]
	wantParams := map[string]string{
		"REPO":      realDir,
		"WRITE0":    realDir + "/generated",
		"WRITE1":    realPath(t, extra),
		"DENYREAD0": resolvedPath(secret),
	}
	for k, v := range wantParams {
		if got[k] != v {
			t.Errorf("param %s = %q, want %q", k, got[k], v)
		}
	}
	if got["HOME"] == "" || jobTmp == "" {
		t.Errorf("params %v lack HOME or JOBTMP", got)
	}
	if tmpLine := strings.Split(res.Output, "\n")[1]; tmpLine != "tmp "+jobTmp+"/" {
		t.Errorf("TMPDIR line %q, want the job's temp dir %s", tmpLine, jobTmp)
	}
	if _, err := os.Stat(jobTmp); !os.IsNotExist(err) {
		t.Errorf("the job's temp dir %s was not removed: %v", jobTmp, err)
	}

	for _, want := range []string{
		"(deny network*)",
		`(allow network* (remote ip "localhost:*"))`,
		"(deny file-write*)",
		`(subpath (param "JOBTMP"))`,
		`(subpath (param "WRITE0"))`,
		`(subpath (param "DENYREAD0"))`,
		`(subpath (string-append (param "REPO") "/.git"))`,
		`(subpath (string-append (param "HOME") "/.ssh"))`,
		`(subpath (string-append (param "HOME") "/Library/LaunchAgents"))`,
		"(deny appleevent-send)",
		`(global-name "com.apple.coreservices.launchservicesd")`,
	} {
		if !strings.Contains(profile, want) {
			t.Errorf("profile lacks %s", want)
		}
	}
	// Paths reach the profile only as parameters.
	for _, path := range []string{dir, realDir, extra, secret} {
		if strings.Contains(profile, path) {
			t.Errorf("profile contains the path %s", path)
		}
	}
}

func TestSandboxNetworkModes(t *testing.T) {
	for mode, want := range map[string][]string{
		"none":      {"(deny network*)"},
		"localhost": {"(deny network*)", `(local ip "localhost:*")`},
		"any":       {},
	} {
		sb, err := newSeatbelt(Sandbox{Network: mode}, "/repo")
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(sb.profile, w) {
				t.Errorf("network %s: profile lacks %s", mode, w)
			}
		}
		if hasDeny := strings.Contains(sb.profile, "(deny network*)"); hasDeny != (mode != "any") {
			t.Errorf("network %s: deny network* present = %v", mode, hasDeny)
		}
		if hasLocal := strings.Contains(sb.profile, "localhost"); hasLocal != (mode == "localhost") {
			t.Errorf("network %s: localhost present = %v", mode, hasLocal)
		}
	}
}

func TestSandboxTurnsOffSwiftPMsOwnSandbox(t *testing.T) {
	sb := &seatbelt{}
	for _, c := range []struct {
		prog string
		args []string
		want []string
	}{
		{"/usr/bin/swift", []string{"test", "--filter", "X"}, []string{"test", "--disable-sandbox", "--filter", "X"}},
		{"/usr/bin/swift", []string{"build"}, []string{"build", "--disable-sandbox"}},
		{"/usr/bin/swift", []string{"build", "--disable-sandbox"}, []string{"build", "--disable-sandbox"}},
		{"/usr/bin/swift", []string{"--version"}, []string{"--version"}},
		{"/usr/bin/swift", nil, nil},
		{"/repo/scripts/test-fast", []string{"test"}, []string{"test"}},
	} {
		if got := sb.adjustArgs(c.prog, c.args); !slices.Equal(got, c.want) {
			t.Errorf("%s %q: got %q, want %q", c.prog, c.args, got, c.want)
		}
	}
}

func TestSandboxIsDeniedWithoutSeatbelt(t *testing.T) {
	old := seatbeltSupported
	seatbeltSupported = false
	t.Cleanup(func() { seatbeltSupported = old })
	dir := t.TempDir()
	writeScript(t, dir+"/run.sh", "true")
	p := loadPolicy(t, fmt.Sprintf("rules: [{dirs: [%q], programs: [./run.sh], sandbox: {}}]", dir))
	_, err := p.Authorize(Request{Program: "./run.sh", Dir: dir})
	if err == nil || !strings.Contains(err.Error(), "needs macOS") {
		t.Fatalf("got %v, want a denial that names macOS", err)
	}
}

func TestResolvedPathResolvesTheExistingPart(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root+"/real")
	symlink(t, root+"/real", root+"/link")
	if got, want := resolvedPath(root+"/link/not/yet"), filepath.Join(realPath(t, root+"/real"), "not/yet"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestCheckShowsTheSandboxAndTriesTheProfile(t *testing.T) {
	logFile := fakeSandboxExec(t)
	dir := t.TempDir()
	writeScript(t, dir+"/run.sh", "true")
	policyFile := dir + "/policy.yaml"
	writeFile(t, policyFile, fmt.Sprintf("path: [/usr/bin, /bin]\nqueues: {q: 1}\nrules: [{name: n, dirs: [%q], programs: [{program: ./run.sh, queue: q}], sandbox: {}}]", dir), 0o644)
	if code := check([]string{"--policy", policyFile, "--dir", dir, "--", "./run.sh"}); code != 0 {
		t.Fatalf("check exited %d", code)
	}
	if args := loggedArgs(t, logFile); args[len(args)-1] != "/usr/bin/true" {
		t.Fatalf("check tried %q, want /usr/bin/true under the profile", args[len(args)-1])
	}
}
