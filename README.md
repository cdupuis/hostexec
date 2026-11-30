# hostexec

hostexec lets an agent in a sandbox run builds and tests on your machine, limited to the programs you list in the directories you list. A sandbox can't run `swift test` for a macOS app, because the toolchain and SDKs only exist on the Mac. hostexec is an MCP server you run on the Mac. The agent calls it to run `swift test --filter KitGroupTests` in `~/src/narwhal`, and it refuses any program or directory your policy doesn't name.

> [!CAUTION]
> From a security point of view, hostexec is a bad idea. An agent that can call it can run any code it likes on your Mac, as you, and no policy changes that. Run it only if you accept that.
>
> - It undoes the sandbox. The sandbox keeps the agent's code away from your files, keychain, SSH keys and cloud credentials. hostexec runs code right next to all of them.
> - Allowing a build tool means allowing any code. `swift test` runs the package's tests, `swift run` runs whatever the package builds, `xcodebuild` runs the project's script phases, and `git` runs hooks and takes `-c` options that start commands.
> - hostexec checks which program starts and where, never the arguments. `swift build --disable-sandbox` is allowed wherever `swift` is.
> - The agent writes the code that runs. In a sandbox that mounts your repository, it can edit a test or `Package.swift` and then ask hostexec to build it.
> - Commands run outside the sandbox's network policy. The proxy that limits where the sandbox can connect never sees them, so they can send your files anywhere.
> - Whoever steers the agent steers hostexec. A prompt injection in an issue, a web page or a dependency now reaches your Mac.
> - The token sits in the sandbox, readable by anything the agent runs there, and nobody confirms a call before it runs.
> - Code that runs once can stay. A command can install a launch agent, or detach with `setsid`, and keep running after hostexec kills its process group.
> - An agent wrote hostexec in one session, and no person has reviewed its code for security yet.
>
> Allow only what you'd let the agent run in your own terminal, and stop the server when you aren't using it.

## Install

```sh
go install github.com/cdupuis/hostexec@latest
```

## Write a policy

The default location is `~/.config/hostexec/policy.yaml`:

```yaml
path: [/opt/homebrew/bin, /usr/local/bin, /usr/bin, /bin]
env:
  DEVELOPER_DIR: /Applications/Xcode.app/Contents/Developer
rules:
  - name: narwhal
    dirs: [~/src/narwhal]
    programs: [swift, xcodebuild, ./scripts/test-fast]
    timeout: 45m
```

[`policy.example.yaml`](policy.example.yaml) has a longer example. How the rules apply:

- A rule covers each of its `dirs` and everything below them. Paths are compared after resolving symlinks, so a symlink inside an allowed directory can't lead out of it.
- A program entry is a bare name, looked up in `path`, an absolute path, or `./relative`, resolved against the directory the command runs in. hostexec resolves the entry and the requested program to real files and compares those. A script named `swift` in the repository therefore doesn't count as `/usr/bin/swift`.
- A `./` entry is only as safe as the directories its rule covers. The agent can run any file it manages to put at that relative path in any of them.
- Commands don't inherit the server's environment. They get `PATH` from `path`, then `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `LANG`, `LC_ALL` and `TERM` from the server, then the policy's `env`.
- A program entry can be a name alone or a mapping that also sets its `timeout` and `queue`: `{program: swift, timeout: 45m, queue: swift}`. A program without a `timeout` gets its rule's, and a rule without one gets 10 minutes.
- A command's timeout caps how long it runs. Each command runs in its own process group. hostexec kills that group when the command times out or finishes, and when hostexec itself gets SIGINT or SIGTERM. A program that leaves its process group on purpose, with `setsid` or by daemonizing, escapes that kill.
- hostexec rereads the file on every call, so edits apply without a restart. While the file is broken, every call fails.

To test a policy without running anything:

```sh
hostexec check --dir ~/src/narwhal -- swift test
```

### One build at a time

`queues` names queues and how many commands of each run at once. A program entry joins one with `queue`. Commands past the limit wait in line, in the order they arrived, and a command's timeout only starts once it leaves the line. Programs without a queue never wait.

```yaml
queues:
  swift: 1

rules:
  - name: narwhal
    dirs: [~/src/narwhal]
    timeout: 45m
    programs:
      - {program: swift, queue: swift}
      - {program: xcodebuild, queue: swift}
      - {program: ./scripts/test-fast, queue: swift, timeout: 1h}
      - {program: /usr/bin/git, timeout: 2m}
  - name: narwhal-review
    dirs: [~/src/narwhal-review]
    programs:
      - {program: swift, queue: swift}
```

Put everything that compiles in the same queue. hostexec only sees the program it starts, so `./scripts/test-fast` counts as its own program even though it runs `swift test`. A queue can span rules, so the two checkouts above never build at the same time.

A `run` call waits for its turn before it starts, which counts against the client's own timeout. A job from `start` returns at once with `state` `queued`, and `poll` shows `queued_behind`, the number of commands ahead of it. `cancel` takes a queued job out of the line.

### Sandbox commands with Seatbelt (optional)

On macOS, a rule's `sandbox` block runs its commands under a Seatbelt profile that hostexec generates. The profile is never read from a file, and every path goes in as a `-D` parameter to `sandbox-exec` rather than into the profile's text. A sandboxed command, and everything it starts:

- can't reach the network, except Unix sockets (`network: localhost` also allows localhost, `network: any` allows everything);
- can only write its own temp directory (its `TMPDIR`, removed when it ends), the rule directory's `.build`, Xcode's DerivedData, the SwiftPM cache, `/private/var/folders`, and the paths in `write`;
- can't write the rule directory's `.git`, any `.git/hooks` or `.git/config`, or `~/Library/LaunchAgents`, even below a writable path;
- can't read `~/.ssh`, `~/.aws`, `~/.azure`, `~/.config/gcloud`, `~/.config/gh`, `~/.docker`, `~/.kube`, `~/.gnupg`, `~/.netrc`, the keychains, cookies, or Safari, Chrome, Firefox, Mail and Messages data, or the paths in `deny_read`;
- can't send Apple Events, run `open`, `osascript`, `launchctl` or `sudo`, or reach LaunchServices, the keychain service or the clipboard, which are the ways to get code run outside the sandbox.

```yaml
rules:
  - name: narwhal
    dirs: [~/src/narwhal]
    programs: [swift, ./scripts/test-fast]
    sandbox:
      network: none            # none (default), localhost or any
      write: [./Generated]     # ./ is relative to the rule directory
      deny_read: [~/Work/secrets]
```

`sandbox: {}` turns it on with the defaults. Without a `sandbox` block, nothing changes.

SwiftPM sandboxes manifests and plugins itself, and macOS doesn't let a sandboxed process start a second sandbox. So when the program is `swift` with `build`, `test`, `run` or `package`, hostexec adds `--disable-sandbox`. It can't do that inside a script: a script like `scripts/test-fast` has to pass `--disable-sandbox` to `swift` itself, or the agent passes it as an argument the script forwards. With `network: none`, dependencies must already be resolved, so resolve them once from a rule with `network: any` or from your own terminal.

`hostexec check` shows whether a command would be sandboxed and runs `/usr/bin/true` under its profile, so a profile that macOS rejects shows up before an agent hits it. `--profile` prints the profile and its parameters. When a build fails under the sandbox, `log stream --predicate 'sender == "Sandbox"'` shows what Seatbelt denied.

The profile starts from `allow default` and denies only the operations above, so it limits damage without being a security boundary: it does nothing about a kernel or Seatbelt bug, about writes to source files the build may touch, or about what the agent can do to a directory mounted into its sandbox without hostexec. `sandbox-exec` is deprecated in its man page, but macOS still ships it and SwiftPM uses it. This profile has not been tried with `swift build`, `swift test` or `xcodebuild` on a Mac yet; run `hostexec check` and one build before relying on it.

## Run it

```sh
export HOSTEXEC_TOKEN=$(openssl rand -hex 32)
hostexec serve --http 127.0.0.1:7465
```

This serves streamable HTTP at `/mcp` and rejects requests without `Authorization: Bearer $HOSTEXEC_TOKEN`. Without `--http`, hostexec serves MCP over stdio for a local client. Every call goes to the log on stderr: program, resolved path, directory, rule, decision, exit code and duration.

## Connect a Docker sandbox

The simplest way is to register hostexec with the sbx MCP gateway. sbx then starts hostexec on the host and talks to it over stdio, so there is no port to open and no token to manage. On the host:

```sh
sbx mcp add hostexec --command "$(go env GOPATH)/bin/hostexec" --args serve
sbx mcp load hostexec --sandbox <sandbox-name>
```

`add` registers the server once. Give it an absolute path, so it doesn't depend on the PATH sbx sees. `load` attaches it to a sandbox: agents already connected get the tools without a restart, and a stopped sandbox gets them when it next starts. To attach it when you create a sandbox, pass `--static-mcp` to `sbx create` or `sbx run`. For a policy file other than the default, use `--args serve,--policy,/path/to/policy.yaml`.

These commands follow `sbx mcp add --help` and `sbx mcp load --help`. They haven't been tried end to end yet; if calls fail, start with `sbx mcp inspect hostexec`.

### Through the gateway over HTTP

If you run `hostexec serve --http` yourself, register its URL instead and keep the token in the sbx secret store:

```sh
sbx secret set mcp:hostexec:token
sbx mcp add hostexec --url http://127.0.0.1:7465/mcp \
  --header 'Authorization: Bearer ${token}' --skip-ssrf-check
sbx mcp load hostexec --sandbox <sandbox-name>
```

`secret set` prompts for the token. sbx fills in `${token}` when a sandbox connects. `--skip-ssrf-check` turns off the guard that stops sbx from connecting to private addresses, which a loopback address is.

### Directly from the sandbox

Without the gateway, the sandbox reaches services on the host's loopback address as `host.docker.internal`, if the network policy allows the port. On the host:

```sh
sbx policy allow network localhost:7465
```

In the sandbox, with the token in the environment:

```sh
claude mcp add --transport http hostexec http://host.docker.internal:7465/mcp \
  --header "Authorization: Bearer $HOSTEXEC_TOKEN"
```

The MCP SDK rejects requests on a loopback address whose `Host` header isn't localhost, to stop DNS rebinding. Requests from the sandbox arrive with `Host: host.docker.internal`, so hostexec turns that check off and relies on the token, which a rebinding page can't send.

### Paths

The `dir` the agent passes is a path on the host. In a sandbox that mounts a host directory, that is the host path of the mount.

## Tools

`policy` returns the search path, the names of the `env` variables (not their values), and the rules. An agent should call it first.

`run` takes `program`, `args`, `dir` and an optional `timeout_seconds`, which can shorten the program's timeout but not extend it. It waits for the program and returns `exit_code`, `output` (the last 64 KiB of stdout and stderr together; change it with `--max-output`), `output_bytes`, `truncated`, `timed_out`, `duration_ms` and the `rule` that allowed the call. A refused call comes back as a tool error that says why.

For a long build or test run, an MCP client may give up before the call returns. Start it as a job instead:

- `start` takes the same arguments as `run`, and the policy decides it the same way. It returns at once with the job's `id`, and `state` `queued` when it waits in its program's queue.
- `poll` takes the `id` and an `offset` into the output: 0 the first time, then the `next_offset` of the previous poll, so each poll returns only new output, up to `--max-output` bytes. With `wait_seconds` (up to 60) it waits for the job to finish before answering. `more` is true when output past `next_offset` is already waiting. Once `state` is `exited`, `exit_code`, `timed_out` and `duration_ms` are set, and `error` says why when the program never ran.
- `cancel` stops a job and everything it started, and returns its final state.
- `jobs` lists the jobs hostexec remembers.

A job keeps the last MiB of its output; a poll from an offset that has since been dropped says how many bytes it skipped. At most 8 jobs are queued or running at once (`--max-jobs`). Finished jobs are forgotten after an hour, or when more than 100 have piled up. Jobs live in hostexec's memory, so they end when hostexec stops, with the same process-group kill as `run`.

hostexec runs on macOS and Linux.
