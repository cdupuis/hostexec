package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const defaultTimeout = 10 * time.Minute

// Policy says which programs may run in which directories.
type Policy struct {
	Path  []string          `yaml:"path"`
	Env   map[string]string `yaml:"env"`
	Rules []Rule            `yaml:"rules"`
}

// Rule allows its programs in its dirs and every directory below them.
type Rule struct {
	Name     string        `yaml:"name"`
	Dirs     []string      `yaml:"dirs"`
	Programs []string      `yaml:"programs"`
	Timeout  time.Duration `yaml:"timeout"`
	// Concurrency is how many commands of this rule run at once; the rest
	// wait in line. 0 means no limit. Rules with the same Queue share one
	// line and must agree on the limit.
	Concurrency int    `yaml:"concurrency"`
	Queue       string `yaml:"queue"`
	// Sandbox, when set, runs the rule's commands under a macOS Seatbelt
	// profile that hostexec generates.
	Sandbox *Sandbox `yaml:"sandbox"`
}

// Sandbox is the part of a Seatbelt profile a policy can change.
type Sandbox struct {
	// Network is none (the default), localhost, or any.
	Network string `yaml:"network"`
	// Write lists more paths commands may write, besides the job's temp
	// directory, .build, DerivedData and the SwiftPM cache. ./ entries are
	// relative to the rule directory the command runs in.
	Write []string `yaml:"write"`
	// DenyRead lists more paths commands may not read, besides the
	// built-in list of credential stores.
	DenyRead []string `yaml:"deny_read"`
}

// Load reads and validates a policy file. Home directories are expanded,
// an empty path becomes the absolute entries of the server's PATH, unnamed
// rules are named after their index, and timeouts default to 10m.
func Load(file string) (*Policy, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		if errors.Is(err, io.EOF) {
			err = errors.New("file is empty")
		}
		return nil, fmt.Errorf("policy %s: %w", file, err)
	}
	if err := p.normalize(); err != nil {
		return nil, fmt.Errorf("policy %s: %w", file, err)
	}
	return &p, nil
}

func (p *Policy) normalize() error {
	if len(p.Path) == 0 {
		for _, d := range filepath.SplitList(os.Getenv("PATH")) {
			if filepath.IsAbs(d) {
				p.Path = append(p.Path, filepath.Clean(d))
			}
		}
	}
	for i, d := range p.Path {
		var err error
		if p.Path[i], err = absPath(d); err != nil {
			return fmt.Errorf("path[%d]: %w", i, err)
		}
	}
	for k := range p.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("env: invalid variable name %q", k)
		}
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		label := fmt.Sprintf("rules[%d]", i)
		if r.Name == "" {
			r.Name = label
		} else {
			label += " (" + r.Name + ")"
		}
		if err := r.normalize(); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
	}
	limits := map[string]int{}
	for _, r := range p.Rules {
		if r.Queue == "" {
			continue
		}
		if n, ok := limits[r.Queue]; ok && n != r.Concurrency {
			return fmt.Errorf("queue %q: rules sharing it must have the same concurrency, got %d and %d", r.Queue, n, r.Concurrency)
		}
		limits[r.Queue] = r.Concurrency
	}
	return nil
}

func (r *Rule) normalize() error {
	if len(r.Dirs) == 0 {
		return errors.New("dirs: at least one directory is required")
	}
	if len(r.Programs) == 0 {
		return errors.New("programs: at least one program is required")
	}
	for i, d := range r.Dirs {
		var err error
		if r.Dirs[i], err = absPath(d); err != nil {
			return fmt.Errorf("dirs[%d]: %w", i, err)
		}
	}
	for i, prog := range r.Programs {
		var err error
		if r.Programs[i], err = programEntry(prog); err != nil {
			return fmt.Errorf("programs[%d]: %w", i, err)
		}
	}
	if r.Timeout < 0 {
		return fmt.Errorf("timeout: must be positive, got %s", r.Timeout)
	}
	if r.Timeout == 0 {
		r.Timeout = defaultTimeout
	}
	if r.Concurrency < 0 {
		return fmt.Errorf("concurrency: must be 0 (no limit) or more, got %d", r.Concurrency)
	}
	if r.Queue != "" && r.Concurrency == 0 {
		return errors.New("queue: needs a concurrency limit to share")
	}
	if r.Sandbox != nil {
		if err := r.Sandbox.normalize(); err != nil {
			return fmt.Errorf("sandbox: %w", err)
		}
	}
	return nil
}

func (s *Sandbox) normalize() error {
	switch s.Network {
	case "":
		s.Network = "none"
	case "none", "localhost", "any":
	default:
		return fmt.Errorf("network: must be none, localhost or any, got %q", s.Network)
	}
	for i, w := range s.Write {
		if strings.HasPrefix(w, "./") {
			if rel := filepath.Clean(w); rel == ".." || strings.HasPrefix(rel, "../") {
				return fmt.Errorf("write[%d]: %q must stay inside the rule directory", i, w)
			}
			continue
		}
		var err error
		if s.Write[i], err = absPath(w); err != nil {
			return fmt.Errorf("write[%d]: %w", i, err)
		}
	}
	for i, d := range s.DenyRead {
		var err error
		if s.DenyRead[i], err = absPath(d); err != nil {
			return fmt.Errorf("deny_read[%d]: %w", i, err)
		}
	}
	return nil
}

// queueKey names the line a rule's commands wait in.
func (r Rule) queueKey() string {
	if r.Queue != "" {
		return "queue " + r.Queue
	}
	return "rule " + r.Name
}

func programEntry(s string) (string, error) {
	switch {
	case strings.HasPrefix(s, "./"):
		if rel := filepath.Clean(s); rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			return "", fmt.Errorf("%q must name a file inside the directory", s)
		}
		return s, nil
	case strings.HasPrefix(s, "/"), strings.HasPrefix(s, "~/"):
		return absPath(s)
	case s != "" && !strings.Contains(s, "/"):
		return s, nil
	}
	return "", fmt.Errorf("%q must be a bare name, an absolute path, or ./relative", s)
}

func absPath(s string) (string, error) {
	if s == "~" || strings.HasPrefix(s, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		s = home + s[1:]
	}
	if !filepath.IsAbs(s) {
		return "", fmt.Errorf("%q is not an absolute path", s)
	}
	return filepath.Clean(s), nil
}

// Request is what a caller asks to run.
type Request struct {
	Program string
	Args    []string
	Dir     string
}

// Command is a request the policy allowed. Only Authorize builds one, so
// holding a Command means the policy said yes.
type Command struct {
	path    string
	args    []string
	dir     string
	env     []string
	timeout time.Duration
	rule    string
	// queue and limit say which line the command waits in; limit 0 means
	// it doesn't wait.
	queue string
	limit int
	// sandbox is set when the rule asks for Seatbelt.
	sandbox *seatbelt
}

// Path is the resolved program file.
func (c Command) Path() string { return c.path }

// Rule is the name of the rule that allowed the command.
func (c Command) Rule() string { return c.rule }

// Sandboxed reports whether the command runs under Seatbelt.
func (c Command) Sandboxed() bool { return c.sandbox != nil }

// DeniedError is the reason Authorize refused a request.
type DeniedError struct {
	Reason string
}

func (e *DeniedError) Error() string { return e.Reason }

func deny(format string, a ...any) (Command, error) {
	return Command{}, &DeniedError{Reason: fmt.Sprintf(format, a...)}
}

// Authorize decides a request against the policy. Directories and programs
// are compared as real paths, after symlinks are resolved. Every refusal is
// a *DeniedError.
func (p *Policy) Authorize(req Request) (Command, error) {
	if !filepath.IsAbs(req.Dir) {
		return deny("dir %q is not an absolute path on the host", req.Dir)
	}
	dir, err := filepath.EvalSymlinks(req.Dir)
	if err != nil {
		return deny("dir: %v", err)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return deny("%s is not a directory", req.Dir)
	}
	prog, err := resolveProgram(req.Program, dir, p.Path)
	if err != nil {
		return deny("%v", err)
	}
	covered := false
	for _, r := range p.Rules {
		root, ok := r.covers(dir)
		if !ok {
			continue
		}
		covered = true
		if r.allows(prog, dir, p.Path) {
			c := Command{
				path:    prog,
				args:    req.Args,
				dir:     dir,
				env:     p.childEnv(),
				timeout: r.Timeout,
				rule:    r.Name,
				queue:   r.queueKey(),
				limit:   r.Concurrency,
			}
			if r.Sandbox != nil {
				if !seatbeltSupported {
					return deny("rule %s asks for a sandbox, which needs macOS", r.Name)
				}
				sb, err := newSeatbelt(*r.Sandbox, root)
				if err != nil {
					return deny("rule %s sandbox: %v", r.Name, err)
				}
				c.sandbox = sb
				c.args = sb.adjustArgs(prog, c.args)
			}
			return c, nil
		}
	}
	if !covered {
		return deny("no rule covers %s", dir)
	}
	return deny("no rule allows %s in %s", prog, dir)
}

// covers reports whether dir is in one of the rule's dirs, and returns
// that directory's real path.
func (r Rule) covers(dir string) (string, bool) {
	for _, d := range r.Dirs {
		if real, err := filepath.EvalSymlinks(d); err == nil && within(dir, real) {
			return real, true
		}
	}
	return "", false
}

func within(dir, root string) bool {
	return dir == root || strings.HasPrefix(dir, strings.TrimSuffix(root, "/")+"/")
}

func (r Rule) allows(prog, dir string, path []string) bool {
	for _, entry := range r.Programs {
		if real, err := resolveProgram(entry, dir, path); err == nil && real == prog {
			return true
		}
	}
	return false
}

// resolveProgram returns the real executable file a program name refers to.
// Bare names are looked up in path, relative paths start at dir.
func resolveProgram(name, dir string, path []string) (string, error) {
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			name = filepath.Join(dir, name)
		}
		return executable(name)
	}
	for _, d := range path {
		if real, err := executable(filepath.Join(d, name)); err == nil {
			return real, nil
		}
	}
	return "", fmt.Errorf("program %q not found in %s", name, strings.Join(path, string(filepath.ListSeparator)))
}

func executable(file string) (string, error) {
	real, err := filepath.EvalSymlinks(file)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("%s is not an executable file", file)
	}
	return real, nil
}

// childEnv is built rather than inherited so the server's own secrets, such
// as HOSTEXEC_TOKEN, never reach the programs it runs.
func (p *Policy) childEnv() []string {
	env := map[string]string{"PATH": strings.Join(p.Path, string(filepath.ListSeparator))}
	for _, k := range []string{"HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "TERM"} {
		if v, ok := os.LookupEnv(k); ok {
			env[k] = v
		}
	}
	maps.Copy(env, p.Env)
	list := make([]string, 0, len(env))
	for _, k := range slices.Sorted(maps.Keys(env)) {
		list = append(list, k+"="+env[k])
	}
	return list
}
