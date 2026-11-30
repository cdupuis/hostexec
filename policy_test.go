package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	writeFile(t, path, "#!/bin/sh\n"+body+"\n", 0o755)
}

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func realPath(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func loadPolicy(t *testing.T, yaml string) *Policy {
	t.Helper()
	file := filepath.Join(t.TempDir(), "policy.yaml")
	writeFile(t, file, yaml, 0o644)
	p, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAuthorize(t *testing.T) {
	root := t.TempDir()
	writeScript(t, root+"/bin/tool", "")
	writeScript(t, root+"/bin/other", "")
	writeScript(t, root+"/proj/tool", "")
	writeScript(t, root+"/proj/scripts/x", "")
	mkdirs(t, root+"/proj/sub", root+"/projfoo", root+"/outside")
	symlink(t, root+"/outside", root+"/proj/escape")
	symlink(t, root+"/proj/sub", root+"/link")
	p := loadPolicy(t, fmt.Sprintf(`
path: [%q]
rules:
  - name: proj
    dirs: [%q]
    programs: [tool, ./scripts/x]
`, root+"/bin", root+"/proj"))

	tests := []struct {
		name    string
		program string
		dir     string
		allowed string
		denial  string
	}{
		{name: "bare entry in a subdir", program: "tool", dir: "proj/sub", allowed: "bin/tool"},
		{name: "dir that only shares a name prefix", program: "tool", dir: "projfoo", denial: "no rule covers"},
		{name: "program not listed", program: "other", dir: "proj", denial: "no rule allows"},
		{name: "repo-local script named like a bare entry", program: "./tool", dir: "proj", denial: "no rule allows"},
		{name: "relative entry where it exists", program: "./scripts/x", dir: "proj", allowed: "proj/scripts/x"},
		{name: "relative entry where it does not exist", program: root + "/proj/scripts/x", dir: "proj/sub", denial: "no rule allows"},
		{name: "symlinked dir pointing outside", program: "tool", dir: "proj/escape", denial: "no rule covers"},
		{name: "symlinked dir pointing inside", program: "tool", dir: "link", allowed: "bin/tool"},
		{name: "missing dir", program: "tool", dir: "proj/missing"},
		{name: "missing program", program: "nope", dir: "proj"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd, err := p.Authorize(Request{Program: tt.program, Dir: filepath.Join(root, tt.dir)})
			if tt.allowed != "" {
				if err != nil {
					t.Fatalf("denied: %v", err)
				}
				if want := realPath(t, filepath.Join(root, tt.allowed)); cmd.Path() != want {
					t.Fatalf("allowed %s, want %s", cmd.Path(), want)
				}
				return
			}
			var denied *DeniedError
			if !errors.As(err, &denied) {
				t.Fatalf("got %v, want a *DeniedError", err)
			}
			if !strings.Contains(denied.Reason, tt.denial) {
				t.Fatalf("reason %q does not say %q", denied.Reason, tt.denial)
			}
		})
	}
}

func TestAuthorizeMatchesBareAndAbsoluteNamesForTheSameFile(t *testing.T) {
	root := t.TempDir()
	writeScript(t, root+"/bin/tool", "")
	symlink(t, root+"/bin", root+"/binlink")
	mkdirs(t, root+"/proj")

	tests := []struct {
		name, entry, program string
	}{
		{"bare request, absolute entry", root + "/bin/tool", "tool"},
		{"absolute request, bare entry", "tool", root + "/bin/tool"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := loadPolicy(t, fmt.Sprintf("path: [%q]\nrules:\n  - dirs: [%q]\n    programs: [%q]\n",
				root+"/binlink", root+"/proj", tt.entry))
			if _, err := p.Authorize(Request{Program: tt.program, Dir: root + "/proj"}); err != nil {
				t.Fatalf("denied: %v", err)
			}
		})
	}
}

func TestAuthorizeRejectsRelativeDir(t *testing.T) {
	p := loadPolicy(t, "path: [/bin]\nrules:\n  - dirs: [/]\n    programs: [sh]\n")
	_, err := p.Authorize(Request{Program: "sh", Dir: "."})
	var denied *DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("got %v, want a *DeniedError", err)
	}
}

func TestLoadRejectsInvalidPolicies(t *testing.T) {
	tests := []struct {
		name, yaml, mentions string
	}{
		{"unknown key", "rules:\n  - dirs: [/src]\n    programs: [swift]\n    timout: 5m\n", "timout"},
		{"relative dir", "rules:\n  - dirs: [src]\n    programs: [swift]\n", "rules[0]: dirs[0]"},
		{"relative program without ./", "rules:\n  - name: app\n    dirs: [/src]\n    programs: [scripts/x]\n", "rules[0] (app): programs[0]"},
		{"program in the parent dir", "rules:\n  - dirs: [/src]\n    programs: [../x]\n", "programs[0]"},
		{"./ program that leaves the dir", "rules:\n  - dirs: [/src]\n    programs: [./../x]\n", "programs[0]"},
		{"missing programs", "rules:\n  - dirs: [/src]\n", "programs"},
		{"missing dirs", "rules:\n  - programs: [swift]\n", "dirs"},
		{"negative timeout", "rules:\n  - dirs: [/src]\n    programs: [swift]\n    timeout: -1m\n", "timeout"},
		{"timeout without a unit", "rules:\n  - dirs: [/src]\n    programs: [swift]\n    timeout: 45\n", "45"},
		{"relative path entry", "path: [bin]\nrules: []\n", "path[0]"},
		{"empty file", "", "empty"},
		{"queue limit below 1", "queues: {swift: 0}\nrules: []\n", `queues: "swift"`},
		{"unknown queue", "rules:\n  - name: app\n    dirs: [/src]\n    programs: [{program: swift, queue: swift}]\n", `rules[0] (app): programs[0]: queue "swift"`},
		{"negative program timeout", "rules:\n  - dirs: [/src]\n    programs: [{program: swift, timeout: -1s}]\n", "programs[0]: timeout"},
		{"unknown program key", "rules:\n  - dirs: [/src]\n    programs: [{program: swift, concurrency: 1}]\n", "concurrency"},
		{"rule concurrency is gone", "rules:\n  - dirs: [/src]\n    programs: [swift]\n    concurrency: 1\n", "concurrency"},
		{"unknown network mode", "rules:\n  - dirs: [/src]\n    programs: [swift]\n    sandbox: {network: lan}\n", "sandbox: network"},
		{"write outside the dir", "rules:\n  - dirs: [/src]\n    programs: [swift]\n    sandbox: {write: [./../x]}\n", "sandbox: write[0]"},
		{"relative deny_read", "rules:\n  - dirs: [/src]\n    programs: [swift]\n    sandbox: {deny_read: [secrets]}\n", "sandbox: deny_read[0]"},
		{"unknown sandbox key", "rules:\n  - dirs: [/src]\n    programs: [swift]\n    sandbox: {preset: x}\n", "preset"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "policy.yaml")
			writeFile(t, file, tt.yaml, 0o644)
			_, err := Load(file)
			if err == nil {
				t.Fatal("Load accepted an invalid policy")
			}
			if !strings.Contains(err.Error(), tt.mentions) {
				t.Fatalf("error %q does not mention %q", err, tt.mentions)
			}
		})
	}
}

func TestProgramEntriesSetTimeoutAndQueue(t *testing.T) {
	root := t.TempDir()
	writeScript(t, root+"/bin/swift", "true")
	writeScript(t, root+"/bin/git", "true")
	writeScript(t, root+"/proj/scripts/test-fast", "true")
	p := loadPolicy(t, fmt.Sprintf(`
path: [%q]
queues: {swift: 1}
rules:
  - dirs: [%q]
    timeout: 45m
    programs:
      - {program: swift, queue: swift}
      - {program: ./scripts/test-fast, queue: swift, timeout: 1h}
      - {program: git, timeout: 1m}
`, root+"/bin", root+"/proj"))
	for _, c := range []struct {
		program string
		timeout time.Duration
		queue   string
		limit   int
	}{
		{"swift", 45 * time.Minute, "swift", 1},
		{"./scripts/test-fast", time.Hour, "swift", 1},
		{"git", time.Minute, "", 0},
	} {
		cmd, err := p.Authorize(Request{Program: c.program, Dir: root + "/proj"})
		if err != nil {
			t.Fatalf("%s: %v", c.program, err)
		}
		if cmd.timeout != c.timeout || cmd.queue != c.queue || cmd.limit != c.limit {
			t.Errorf("%s: timeout %s queue %q limit %d, want %s %q %d", c.program, cmd.timeout, cmd.queue, cmd.limit, c.timeout, c.queue, c.limit)
		}
	}
}

func TestLoadExpandsHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeScript(t, home+"/bin/tool", "")
	mkdirs(t, home+"/proj")
	p := loadPolicy(t, "path: [~/bin]\nrules:\n  - dirs: [~/proj]\n    programs: [~/bin/tool]\n")

	cmd, err := p.Authorize(Request{Program: "tool", Dir: home + "/proj"})
	if err != nil {
		t.Fatalf("denied: %v", err)
	}
	if want := realPath(t, home+"/bin/tool"); cmd.Path() != want {
		t.Fatalf("allowed %s, want %s", cmd.Path(), want)
	}
}

func TestLoadRuleTimeouts(t *testing.T) {
	p := loadPolicy(t, `
rules:
  - dirs: [/src]
    programs: [swift]
    timeout: 45m
  - dirs: [/src]
    programs: [swift]
`)
	if got := p.Rules[0].Timeout; got != 45*time.Minute {
		t.Errorf("explicit timeout = %s, want 45m", got)
	}
	if got := p.Rules[1].Timeout; got != 10*time.Minute {
		t.Errorf("default timeout = %s, want 10m", got)
	}
}

func TestExamplePolicyLoads(t *testing.T) {
	p, err := Load("policy.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) == 0 {
		t.Fatal("example policy has no rules")
	}
}
