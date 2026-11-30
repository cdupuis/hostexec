package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Seatbelt is macOS's process sandbox. hostexec writes the profile itself,
// from the rule's sandbox block, and passes every path to it as a -D
// parameter, so no path from the policy or the request is ever spliced
// into the profile's text.
var (
	seatbeltSupported = runtime.GOOS == "darwin"
	sandboxExec       = "/usr/bin/sandbox-exec"
)

// seatbelt is a profile ready to run one command under.
type seatbelt struct {
	network string
	profile string
	// params are -D parameters, in order. JOBTMP is added per job.
	params [][2]string
}

// Paths under the home directory a sandboxed command may not read.
var denyReadHome = []string{
	".ssh", ".aws", ".azure", ".config/gcloud", ".config/gh", ".docker", ".kube", ".gnupg", ".netrc",
	"Library/Keychains", "Library/Cookies", "Library/Safari", "Library/Mail", "Library/Messages",
	"Library/Application Support/Google/Chrome", "Library/Application Support/Firefox",
}

func newSeatbelt(spec Sandbox, root string) (*seatbelt, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	home = resolvedPath(home)
	sb := &seatbelt{network: spec.Network, params: [][2]string{{"REPO", root}, {"HOME", home}}}
	param := func(prefix string, i int, value string) string {
		name := fmt.Sprintf("%s%d", prefix, i)
		sb.params = append(sb.params, [2]string{name, value})
		return name
	}

	var p strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&p, format+"\n", a...) }
	line("(version 1)")
	line("(allow default)")

	switch spec.Network {
	case "none":
		line("(deny network*)")
		line("(allow network* (remote unix-socket))")
	case "localhost":
		line("(deny network*)")
		line("(allow network* (remote unix-socket))")
		line(`(allow network* (local ip "localhost:*"))`)
		line(`(allow network* (remote ip "localhost:*"))`)
	}

	line("(deny file-write*)")
	line("(allow file-write*")
	line(`  (subpath (param "JOBTMP"))`)
	line(`  (subpath (string-append (param "REPO") "/.build"))`)
	line(`  (subpath (string-append (param "HOME") "/Library/Developer/Xcode/DerivedData"))`)
	line(`  (subpath (string-append (param "HOME") "/Library/Caches/org.swift.swiftpm"))`)
	line(`  (subpath "/private/var/folders")`)
	line(`  (literal "/dev/null") (literal "/dev/tty") (regex #"^/dev/fd/")`)
	for i, w := range spec.Write {
		if strings.HasPrefix(w, "./") {
			w = filepath.Join(root, w)
		}
		line(`  (subpath (param %q))`, param("WRITE", i, resolvedPath(w)))
	}
	line(")")

	// Never writable, even below a path allowed above: what lands here
	// runs again later, outside any sandbox.
	line("(deny file-write*")
	line(`  (subpath (string-append (param "REPO") "/.git"))`)
	line(`  (regex #"/\.git/(hooks|config)(/|$)")`)
	line(`  (subpath (string-append (param "HOME") "/Library/LaunchAgents")))`)

	line("(deny file-read*")
	for _, d := range denyReadHome {
		line(`  (subpath (string-append (param "HOME") %q))`, "/"+d)
	}
	for i, d := range spec.DenyRead {
		line(`  (subpath (param %q))`, param("DENYREAD", i, resolvedPath(d)))
	}
	line(")")

	// Seatbelt covers a process and its children, not the services it can
	// ask to run code on its behalf.
	line("(deny appleevent-send)")
	line(`(deny process-exec (literal "/usr/bin/open") (literal "/usr/bin/osascript") (literal "/bin/launchctl") (literal "/usr/bin/sudo"))`)
	line("(deny mach-lookup")
	line(`  (global-name "com.apple.coreservices.launchservicesd")`)
	line(`  (global-name "com.apple.lsd.mapdb")`)
	line(`  (global-name "com.apple.SecurityServer")`)
	line(`  (global-name "com.apple.pasteboard.1"))`)
	line("(deny file-write-setugid)")
	sb.profile = p.String()
	return sb, nil
}

// adjustArgs turns off SwiftPM's own sandbox, which can't start inside
// another one. The outer profile is stricter than SwiftPM's.
func (sb *seatbelt) adjustArgs(prog string, args []string) []string {
	if filepath.Base(prog) != "swift" || len(args) == 0 || !slices.Contains([]string{"build", "test", "run", "package"}, args[0]) || slices.Contains(args, "--disable-sandbox") {
		return args
	}
	return slices.Concat(args[:1], []string{"--disable-sandbox"}, args[1:])
}

// argv is the sandbox-exec command line that runs path with args under the
// profile, with jobTmp as the job's own temp directory.
func (sb *seatbelt) argv(path string, args []string, jobTmp string) []string {
	argv := []string{sandboxExec, "-p", sb.profile}
	for _, kv := range append(slices.Clone(sb.params), [2]string{"JOBTMP", jobTmp}) {
		argv = append(argv, "-D", kv[0]+"="+kv[1])
	}
	return append(append(argv, path), args...)
}

// resolvedPath resolves symlinks in the longest part of p that exists, since
// Seatbelt matches real paths (/private/var, not /var) and write paths
// may not exist yet.
func resolvedPath(p string) string {
	rest := ""
	for dir := filepath.Clean(p); ; dir = filepath.Dir(dir) {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(real, rest)
		}
		if parent := filepath.Dir(dir); parent == dir {
			return filepath.Clean(p)
		}
		rest = filepath.Join(filepath.Base(dir), rest)
	}
}
