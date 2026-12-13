# herdr-rex

Use [Herdr](https://herdr.dev) as a terminal client for Superlogical's Rex on
Linux and macOS. Open a Rex session as a workspace: each window becomes a tab,
and each tiled block runs in its own pane. The programs keep running on the Rex
server when you detach.

## Install

You need a running Rex server (tested with Rex 1.0.1, API revision 31) and
Herdr 0.9.5 or later for workspace commands. `sessions` and standalone `attach`
also work outside Herdr. Install `fzf` for fuzzy selection; without it the
picker asks for a number.

Choose one installation method:

- **Herdr plugin** — `herdr plugin install maximilianpw/herdr-rex`. This builds
  the binary in the plugin directory and registers seven actions. It doesn't put
  `herdr-rex` on your shell's `PATH`.
- **Nix** — `nix profile install github:maximilianpw/herdr-rex` with flakes enabled.
- **Cargo** — `cargo install --locked --git https://github.com/maximilianpw/herdr-rex`.

Plugin and Cargo builds need a current Rust toolchain with Cargo, Zig **0.16**,
a C toolchain and Git. The plugin runs `cargo build --release --locked`;
make sure those tools are on Herdr's `PATH`. Nix supplies the build tools.

## Connect

The client discovers the running socket as `local`: Rex's
`$XDG_RUNTIME_DIR/rex/server.sock` on Linux, or
`~/Library/Application Support/rex/server.sock` for Rex for Mac. `REX_SERVER`
overrides that address. It doesn't start a server.

To name servers, create `${XDG_CONFIG_HOME:-~/.config}/herdr-rex/config.toml`.
When Herdr sets `HERDR_PLUGIN_CONFIG_DIR`, the plugin reads
`$HERDR_PLUGIN_CONFIG_DIR/config.toml` instead. For example, use a plain HTTP
listener on a trusted tailnet and a Mac with Rex's built-in Tailscale HTTPS:

```toml
default = "home"

[servers]
home = "http://home-server:7297"
mac = "https://mac-rex.example.ts.net"
```

Names use ASCII letters, digits, `_` and `-`. `default` is optional and must
name a configured server. Unknown keys are errors. `--server` accepts a name
or address before or after the subcommand and overrides `HERDR_REX_SERVER`.

```sh
herdr-rex sessions                 # list all servers
herdr-rex open work --server mac   # workspace: mac: work
HERDR_REX_SERVER=home herdr-rex pick
```

Without a selection, `sessions` and `pick` query all configured servers and
`local` concurrently. Each server has five seconds to respond. Failures warn
on stderr without hiding other results. The picker also offers a new session
on each reachable server. `sessions --json` includes the server name in `server`.

`new`, `open SESSION` and `attach` use `default`, then the sole configured
server, then `local`. If none applies, choose with `--server`. Workspace labels
include the server name except for `local`.

Use a socket path, `unix:///path/to/socket`,
`http://host:port` (plain WebSocket), or `https://host[:port]` (TLS with WebPKI
roots). Rex decides who can connect, including Tailscale peer identity. There
is no token or pairing flow. Only use plain HTTP over a trusted, protected link.

### With Herdr machines

Herdr can show workspaces from other machines through
[saved SSH machines](https://herdr.dev/docs/connecting-machines/). Install
`herdr-rex` on each machine that runs Rex and add the machine to your local
Herdr with `herdr machine add HOST`. When you select that machine, Herdr
runs the custom commands its server advertises, so a `herdr-rex pick` binding
in that machine's Herdr config opens its own Rex sessions through the local
socket. The panes stream to
you over Herdr's SSH connection, and no Rex port has to be reachable from your
client. From a script, target that server with
`ssh HOST herdr-rex open SESSION`.

## Transparent mode

Run `herdr-rex watch --server local --adopt-new-workspaces` on each Rex
machine. Use Herdr's normal keys, mouse and sidebar. Splitting a mirrored
pane starts a Rex shell beside the same block. Creating a tab adds a Rex
window. Workspace and tab renames flow both ways. Rex changes appear in
Herdr without switching your focus. Without `--server`, `watch`
selects one server just like `new`. Run only one watcher per server pair.
It mirrors existing sessions at startup, follows session, window and block
changes, and reconciles again after reconnecting. It waits for both servers;
it never starts them. Stop it with Ctrl-C or SIGTERM.

You can use the manual commands while the watcher is running. They coordinate
through an advisory lock file beside the Herdr socket. The bridge uses the
Herdr CLI to locate that socket, then sends commands and receives events over
the socket.

With `--adopt-new-workspaces`, a new untagged Herdr workspace becomes a Rex
session in that workspace's directory. Existing untagged workspaces stay
local. If Herdr rejects the attachment command, the workspace stays local
and the watcher rolls back the new Rex session. Omit the flag to keep new
workspaces local too. Use at most one adopting watcher per Herdr server.

**Closing a mirrored pane in Herdr ends its program**, just like a plain
Herdr pane. With `watch` running, closing a tab ends its Rex window and
closing a workspace destroys the whole session, without undo. Disconnect
the Herdr client instead to leave programs running.

Mirrored panes forward Ctrl-] to the program. They follow the Rex foreground
process's directory when it exists locally and pass through terminal titles.

Each mirrored pane with a recognized foreground agent gets a row in Herdr's
**Agents** panel, including panes in other tabs and workspaces. Click the row
to jump to that pane. The same agent appears in `herdr agent list` and drops
out of both lists when it exits.

Once a second, `attach` checks Rex for Claude, Codex, Pi, Gemini, OpenCode,
Aider and Copilot processes. It uses Herdr's terminal title and screen rules
to report activity. Herdr can show `done` for work that finished in the
background. Agents without a matching detector stay `unknown`.

After upgrading, the new behavior applies to new attachments. Existing
attachments keep running their original binary until they reconnect through
a new `attach` process.

Herdr 0.9.5 plugin startup hooks are for one-shot commands. Use a user service
for `watch` instead. Adjust both binary paths below, and set `HERDR_SESSION`
in the service environment if you use a named Herdr server.

### Linux (systemd)

Save as `~/.config/systemd/user/herdr-rex.service`, then run
`systemctl --user daemon-reload` and `systemctl --user enable --now herdr-rex`.

```ini
[Unit]
Description=Mirror local Rex sessions in Herdr

[Service]
Environment=HERDR_BIN_PATH=%h/.local/bin/herdr
ExecStart=%h/.local/bin/herdr-rex watch --server local --adopt-new-workspaces
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

### macOS (launchd)

Save as `~/Library/LaunchAgents/local.herdr-rex.plist`, then run
`launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.herdr-rex.plist`.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.herdr-rex</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/herdr-rex</string>
    <string>watch</string><string>--server</string><string>local</string>
    <string>--adopt-new-workspaces</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>HERDR_BIN_PATH</key><string>/usr/local/bin/herdr</string></dict>
  <key>KeepAlive</key><true/>
</dict>
</plist>
```

## Commands

```sh
herdr-rex sessions --json
herdr-rex open                  # pick a session, just like `herdr-rex pick`
herdr-rex open work             # label or session ID
herdr-rex new --label work --cwd /srv/project
herdr-rex attach --session work --block logs
```

`--cwd` is a directory on the Rex host. With only `--session`, `attach` shows
the focused block of the active window. Attaching or resizing a passive pane
leaves the Rex terminal size alone, even when nobody owns it. Your first
keystroke claims ownership and resizes the block to your current terminal.
If another client takes over, your next input reclaims it. Automatic terminal
replies such as color reports don't count as keystrokes. Mirrored panes use
this default too. Use `--own` to claim immediately or `--no-own` to forward
input without ever claiming or resizing. In standalone `attach`, **Ctrl-]** detaches
without ending the program. Change it with `--detach-key ctrl-x` or a single
ASCII character, or disable detaching with `--detach-key none`.

Use `split --direction right` (the default), `split --direction down`,
`new-window`, `sync` and `close` from Herdr bindings, not inside the remote shell.
They read the Rex server, session and block from the Herdr pane selected by
`--pane ID`, `HERDR_ACTIVE_PANE_ID` or `HERDR_PANE_ID`, in that order. An
explicit `--server` must match that pane. **`close` ends the Rex program**
even without a watcher. Without `watch`, closing just the Herdr pane leaves
the Rex program running.

For a manual refresh, run `sync` from a mirrored pane or reopen the session.
Both use the same reconciliation as `watch`, but return focus to Rex's active
window. New right and down splits of individual panes keep existing panes running.
Splitting a whole group, inserting a pane to the left or above, or finding a
stale or duplicate pane can require rebuilding that tab.

## Herdr bindings

Add the bindings you want to Herdr's `config.toml`. These examples use the plugin:

```toml
[[keys.command]]
key = "prefix+alt+o"
type = "plugin_action"
command = "herdr-rex.open"

[[keys.command]]
key = "prefix+alt+n"
type = "plugin_action"
command = "herdr-rex.new"

[[keys.command]]
key = "prefix+alt+l"
type = "plugin_action"
command = "herdr-rex.split-right"

[[keys.command]]
key = "prefix+alt+j"
type = "plugin_action"
command = "herdr-rex.split-down"

[[keys.command]]
key = "prefix+alt+t"
type = "plugin_action"
command = "herdr-rex.new-window"

[[keys.command]]
key = "prefix+alt+s"
type = "plugin_action"
command = "herdr-rex.sync"

[[keys.command]]
key = "prefix+alt+x"
type = "plugin_action"
command = "herdr-rex.close"
```

For a Nix or Cargo install, use shell commands instead. The picker needs a
popup because `shell` commands run in the background. Use an absolute binary
path if Herdr doesn't inherit your `PATH`.

```toml
[[keys.command]]
key = "prefix+alt+o"
type = "popup"
command = "herdr-rex pick"

[[keys.command]]
key = "prefix+alt+l"
type = "shell"
command = "herdr-rex split --direction right"

[[keys.command]]
key = "prefix+alt+j"
type = "shell"
command = "herdr-rex split --direction down"

[[keys.command]]
key = "prefix+alt+s"
type = "shell"
command = "herdr-rex sync"
```

Use the same `shell` form for `herdr-rex new`, `herdr-rex new-window`,
`herdr-rex close` or `herdr-rex open work`.

## Limits

- Changing only split ratios or layout without changing the
  set of blocks in a tab doesn't trigger a rebuild.
- Only terminal blocks are supported. Floating layers and detached blocks are
  skipped. A session needs at least one tiled block to appear in Herdr.
- A dropped terminal stream can resume while the control connection stays live.
  A lost control connection requires a new attachment. `watch` recreates
  missing panes when it reconnects.
- If Ghostty rejects a complete snapshot, the bridge asks Rex for a formatted
  copy of the terminal and continues on the same live stream. The copy may
  omit unfinished escape sequences or include output that is then replayed
  by the stream. Recovery times out after 15 seconds.

## Development

`nix build` produces `result/bin/herdr-rex`. Run `nix develop` for the Rust and
Zig tools, then `cargo test`, `cargo fmt --check` and
`cargo clippy --all-targets -- -D warnings`.

On Linux, `scripts/smoke.sh` exercises the release binary with temporary Rex
and Herdr servers, including a loopback-only TCP listener and HTTP proxy.
The suite checks background agent status and live input after a rejected
Ghostty snapshot. It also delays splits, rejects an attachment and stalls
a Herdr snapshot to exercise recovery. It needs
`setsid` and `rex` on `PATH` (or set `REX_BIN`). Set `HERDR_BIN` to select a
Herdr binary; otherwise the script uses `herdr` on `PATH` or builds v0.9.5 with Nix.

Licensed under [Apache-2.0](LICENSE).
