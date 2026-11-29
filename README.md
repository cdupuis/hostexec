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

While the repository is private, set `GOPRIVATE=github.com/cdupuis/*` first, or clone it and run `go build`.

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
- A rule's `timeout` caps each command, 10 minutes by default. Each command runs in its own process group. hostexec kills that group when the command times out or finishes, and when hostexec itself gets SIGINT or SIGTERM. A program that leaves its process group on purpose, with `setsid` or by daemonizing, escapes that kill.
- hostexec rereads the file on every call, so edits apply without a restart. While the file is broken, every call fails.

To test a policy without running anything:

```sh
hostexec check --dir ~/src/narwhal -- swift test
```

## Run it

```sh
export HOSTEXEC_TOKEN=$(openssl rand -hex 32)
hostexec serve --http 127.0.0.1:7465
```

This serves streamable HTTP at `/mcp` and rejects requests without `Authorization: Bearer $HOSTEXEC_TOKEN`. Without `--http`, hostexec serves MCP over stdio for a local client. Every call goes to the log on stderr: program, resolved path, directory, rule, decision, exit code and duration.

## Connect a Docker sandbox

The sandbox reaches services on the host's loopback address as `host.docker.internal`, if the network policy allows the port. On the host:

```sh
sbx policy allow network localhost:7465
```

In the sandbox, with the token in the environment:

```sh
claude mcp add --transport http hostexec http://host.docker.internal:7465/mcp \
  --header "Authorization: Bearer $HOSTEXEC_TOKEN"
```

The `dir` the agent passes is a path on the host. In a sandbox that mounts a host directory, that is the host path of the mount.

The MCP SDK rejects requests on a loopback address whose `Host` header isn't localhost, to stop DNS rebinding. Requests from the sandbox arrive with `Host: host.docker.internal`, so hostexec turns that check off and relies on the token, which a rebinding page can't send.

## Tools

`policy` returns the search path, the names of the `env` variables (not their values), and the rules. An agent should call it first.

`run` takes `program`, `args`, `dir` and an optional `timeout_seconds`, which can shorten the rule's timeout but not extend it. It returns `exit_code`, `output` (the last 64 KiB of stdout and stderr together; change it with `--max-output`), `output_bytes`, `truncated`, `timed_out`, `duration_ms` and the `rule` that allowed the call. A refused call comes back as a tool error that says why.

hostexec runs on macOS and Linux.
