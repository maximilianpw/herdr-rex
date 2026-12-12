import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import socket
import socketserver
import subprocess
import sys
import termios
import threading
import time

binary = "target/release/herdr-rex"


def rex(*args):
    return subprocess.check_output([sys.argv[1], *args], text=True)


def wait_for(predicate, description):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.03)
    raise AssertionError(f"timeout: {description}")


def size():
    return json.loads(rex("block", "call", "size", "-s", "counter"))


def has_size(columns, rows):
    actual = size()
    return (actual["columns"], actual["rows"]) == (columns, rows) and actual["owner"]


def capture():
    return rex("capture", "-s", "counter", "--trim")


drop = threading.Event()
reconnected = threading.Event()
proxy_path = os.environ["HOME"] + "/proxy.sock"
server_path = os.environ["XDG_RUNTIME_DIR"] + "/rex/server.sock"


def relay(client, channel, path=server_path):
    with client, socket.socket(socket.AF_UNIX) as server:
        if channel == 2:
            time.sleep(0.6)
            reconnected.set()
        server.connect(path)
        while not (channel == 1 and drop.is_set()):
            ready, _, _ = select.select([client, server], [], [], 0.01)
            for source in ready:
                data = source.recv(65536)
                if not data:
                    return
                (server if source == client else client).sendall(data)


def proxy(listener):
    for channel in range(3):
        client, _ = listener.accept()
        threading.Thread(target=relay, args=(client, channel), daemon=True).start()


counter = r'''
import sys, time
print("\033[?2004hcounter-0000")
print("received:" + input())
for number in range(1, 1000):
    print(f"counter-{number:04d}")
    time.sleep(0.12)
'''
rex("new", "counter", "--shell=none", "--", sys.executable, "-u", "-c", counter)
wait_for(lambda: "counter-0000" in capture(), "snapshot ready")
listener = socket.socket(socket.AF_UNIX)
listener.bind(proxy_path)
listener.listen()
threading.Thread(target=proxy, args=(listener,), daemon=True).start()
master, slave = pty.openpty()
termios.tcsetwinsize(slave, (27, 93))
saved = termios.tcgetattr(slave)
output = bytearray()
client = subprocess.Popen(
    [binary, "attach", "--own", "--session", "counter", "--server", proxy_path],
    stdin=slave, stdout=slave, stderr=slave,
)


def seen(text):
    while select.select([master], [], [], 0)[0]:
        output.extend(os.read(master, 65536))
    if client.poll() is not None:
        raise AssertionError(f"client exited early ({client.returncode})")
    return text in output


try:
    wait_for(lambda: seen(b"counter-0000"), "snapshot on tty")
    assert b"\x1b[?2004h" in output and b"GHOSTSNP" not in output
    wait_for(lambda: has_size(93, 27), "initial size and ownership")
    termios.tcsetwinsize(slave, (31, 98))
    client.send_signal(signal.SIGWINCH)
    wait_for(lambda: has_size(98, 31), "SIGWINCH size")
    os.write(master, b"from-pty\r")
    wait_for(lambda: "received:from-pty" in capture(), "typed input at Rex")
    wait_for(lambda: seen(b"counter-0002"), "live output")
    drop.set()
    wait_for(reconnected.is_set, "new data connection")
    wait_for(lambda: seen(b"counter-0010"), "output after resume")
    ticks = [int(value) for value in re.findall(rb"counter-(\d{4})", output)]
    assert ticks == list(range(ticks[-1] + 1)), ticks
    assert output.count(b"\x1b[2J") == 1 and b"\x1b_rex1;" not in output
    assert termios.tcgetattr(slave) != saved
    os.write(master, b"\x1d")
    assert client.wait(timeout=4) == 0
    assert termios.tcgetattr(slave) == saved
    assert size()["owner"] is None
    print("PASS: snapshot, live output, input, ownership, resize, lossless resume, detach, tty restore")

    keyboard = r'''
print("keyboard-ready")
input()
print("\033[>3u")
input()
'''
    rex("new", "keyboard", "--shell=none", "--", sys.executable, "-u", "-c", keyboard)
    listeners = json.loads(rex("server", "status", "--json"))["listeners"]
    tcp = next(item["addresses"][0] for item in listeners if item["transport"] == "tcp")
    assert tcp.startswith("127.0.0.1:")
    output.clear()
    client = subprocess.Popen(
        [binary, "--server", "http://" + tcp, "attach", "--no-own", "--session", "keyboard"],
        stdin=slave, stdout=slave, stderr=slave,
    )
    wait_for(lambda: seen(b"keyboard-ready"), "keyboard program attached")
    os.write(master, b"\r")
    wait_for(lambda: seen(b"\x1b[>3u"), "kitty keyboard mode enabled live")
    assert json.loads(rex("block", "call", "size", "-s", "keyboard"))["owner"] is None
    assert termios.tcgetattr(slave) != saved
    os.write(master, b"\x1b[93;5u")
    assert client.wait(timeout=4) == 0
    assert termios.tcgetattr(slave) == saved
    print("PASS: TCP attach, --no-own, kitty keyboard detach and tty restore")
except Exception:
    print(f"PTY output: {output[-1500:]!r}", file=sys.stderr)
    raise
finally:
    if client.poll() is None:
        client.kill()
        client.wait()
    os.close(master)
    os.close(slave)
    listener.close()


def bridge(*args, **env):
    return subprocess.check_output([binary, *args], env=os.environ | env, text=True, timeout=12)


def herdr(*args):
    output = subprocess.check_output([os.environ["HERDR_BIN_PATH"], *args], text=True, timeout=5)
    if args[:2] == ("pane", "read"):
        return output
    return json.loads(output)["result"] if output else None


def snapshot():
    return herdr("api", "snapshot")["snapshot"]


def view():
    return json.loads(rex("session", "inspect", "mirror", "--json"))


def blocks():
    return {block["block_id"] for window in view()["windows"] for block in window["layers"][0]["blocks"]}


def panes():
    return {pane["tokens"]["rex_block"]: pane["pane_id"] for pane in snapshot()["panes"]
            if pane.get("tokens", {}).get("rex_session") == session}


def program(marker):
    return ["--shell=none", "--", sys.executable, "-u", "-c", f"print('{marker}'); input()"]


def check_output(block, marker):
    wait_for(lambda: block in panes(), f"attach {block}")
    pane = panes()[block]
    wait_for(lambda: marker in herdr("pane", "read", pane), marker)
    processes = herdr("pane", "process-info", "--pane", pane)["process_info"]["foreground_processes"]
    assert any(process["argv"] == [os.path.abspath(binary), "--server", server_path, "attach",
                                   "--session", session, "--block", block] for process in processes), processes


rex("new", "mirror", *program("left-ready"))
rex("split", "-s", "mirror", "--split=right", "--ratio", "30", *program("top-ready"))
rex("split", "-s", "mirror", "--split=below", *program("bottom-ready"))
rex("window", "new", "-s", "mirror", "Other", *program("other-ready"))
rex("window", "focus", "-s", "mirror", "1")
original = view()
session = original["session_id"]
summary = next(row for row in json.loads(bridge("sessions", "--json")) if row["session_id"] == session)
assert summary == {"server": "local", "session_id": session, "label": "mirror", "windows": 2, "blocks": 4}, summary
bridge("open", "mirror")
wait_for(lambda: len(panes()) == 4, "four attached panes")
state = snapshot()
workspace, = state["workspaces"]
assert workspace["label"] == "mirror" and workspace["tokens"] == {"rex_session": session, "rex_server": server_path}
assert len(state["panes"]) == 4
assert [tab["label"] for tab in state["tabs"]] == [window["label"] for window in original["windows"]]
assert state["focused_tab_id"] == state["tabs"][0]["tab_id"]
initial = panes()
markers = iter(["left-ready", "top-ready", "bottom-ready", "other-ready"])
for window, tab in zip(original["windows"], state["tabs"], strict=True):
    layout = next(item for item in state["layouts"] if item["tab_id"] == tab["tab_id"])
    assert layout["focused_pane_id"] == initial[window["focused_block_id"]]
    for block in window["layers"][0]["blocks"]:
        check_output(block["block_id"], next(markers))
        pane = herdr("pane", "get", initial[block["block_id"]])["pane"]
        assert pane["tab_id"] == tab["tab_id"] and pane["label"] == block["label"]
        assert pane["tokens"]["rex_server"] == server_path

first = original["windows"][0]["layers"][0]
left, top, bottom = [block["block_id"] for block in first["blocks"]]
layout = herdr("pane", "layout", "--pane", initial[left])["layout"]
rects = {pane["pane_id"]: pane["rect"] for pane in layout["panes"]}
for block, expected in [(left, (0, 0, .7, 1)), (top, (.7, 0, .3, .5)), (bottom, (.7, .5, .3, .5))]:
    rect = rects[initial[block]]
    for key, fraction in zip(("x", "y", "width", "height"), expected):
        extent = layout["area"]["width" if key in ("x", "width") else "height"]
        assert abs(rect[key] - fraction * extent) <= 1, (block, layout)
print("PASS: sessions, workspace, labels, two tabs, tiled geometry, focus and live block contents")

bridge("new", "--label", "scratch", "--cwd", os.environ["HOME"])
assert snapshot()["focused_workspace_id"] != workspace["workspace_id"]
bridge("open", session)
state = snapshot()
assert state["focused_workspace_id"] == workspace["workspace_id"]
assert len(state["workspaces"]) == 2 and panes() == initial
print("PASS: new and reopen by ID without duplicating panes or workspaces")

bridge("split", "--direction", "down", HERDR_ACTIVE_PANE_ID=initial[left], HERDR_PANE_ID=initial[top])
split_block, = blocks() - initial.keys()
split = view()["windows"][0]["layers"][0]["layout"]["split"]["before"]["split"]
assert split["direction"] == "vertical" and split["after"]["block_id"] == split_block
rex("send", "-b", split_block, "echo split-ready\r")
check_output(split_block, "split-ready")
assert len(panes()) == 5
split_pane = panes()[split_block]
bridge("new-window", HERDR_PANE_ID=split_pane)
assert len(view()["windows"]) == 3
new_block = view()["windows"][2]["focused_block_id"]
rex("send", "-b", new_block, "echo window-ready\r")
check_output(new_block, "window-ready")
assert len(panes()) == 6
tabs = [tab for tab in snapshot()["tabs"] if tab["workspace_id"] == workspace["workspace_id"]]
assert len(tabs) == 3 and tabs[-1]["label"] == view()["windows"][2]["label"]
print("PASS: anchored split and new-window on Rex and Herdr")

bridge("close", "--pane", split_pane, HERDR_ACTIVE_PANE_ID=initial[top])
assert split_block not in blocks()
wait_for(lambda: split_pane not in {pane["pane_id"] for pane in snapshot()["panes"]}, "closed pane removed")
rex("send", "-b", bottom, "\r")
wait_for(lambda: initial[bottom] not in {pane["pane_id"] for pane in snapshot()["panes"]}, "exited pane removed")
assert top in panes() and left in panes()
print("PASS: close and child exit remove the corresponding Herdr panes")


def api(method, **params):
    return json.loads(rex("api", "call", "-s", session, method, json.dumps(params)))


def mirror_tabs():
    return [tab["tab_id"] for tab in snapshot()["tabs"] if tab["workspace_id"] == workspace["workspace_id"]]


before = panes()
old_tabs = mirror_tabs()
shell = {"block": {"flavor": "com.superlogical.terminal.shell"}}
added = api("session.new_split", anchor_id=left, direction="horizontal", side="before",
            ratio=0.6, layout=shell, focus=True)["block_ids"][0]
extra = api("session.new_window", layout=shell, label="External")
external = extra["block_ids"][0]
bridge("open", session)
wait_for(lambda: set(panes()) == blocks(), "all resynced blocks attached")
after = panes()
new_tabs = mirror_tabs()
assert len(new_tabs) == 4 and new_tabs[0] != old_tabs[0] and new_tabs[1:3] == old_tabs[1:], new_tabs
assert all(after[block] != before[block] for block in (left, top))
assert all(after[block] == before[block] for block in before.keys() - {left, top})
assert snapshot()["focused_tab_id"] == new_tabs[-1]
for block in (added, external):
    rex("send", "-b", block, "echo resynced-ready\r")
    check_output(block, "resynced-ready")
api("session.close_window", window_id=extra["window_id"], undoable=True)
bridge("sync", HERDR_ACTIVE_PANE_ID=after[left])
assert mirror_tabs() == new_tabs[:-1]
assert panes() == {block: pane for block, pane in after.items() if block != external}
print("PASS: reopen rebuilds only changed tabs in place, adds a window, sync removes a closed window")


remote = Path(os.environ["HOME"]) / "remote"
remote_env = os.environ | {key: str(remote / name) for key, name in (
    ("HOME", "home"), ("XDG_RUNTIME_DIR", "run"), ("XDG_CONFIG_HOME", "config"),
    ("XDG_STATE_HOME", "state"), ("XDG_DATA_HOME", "data"), ("XDG_CACHE_HOME", "cache"),
)}
for key in ("HOME", "XDG_RUNTIME_DIR"):
    Path(remote_env[key]).mkdir(mode=0o700, parents=True)


def remote_rex(*args):
    return subprocess.check_output([sys.argv[1], *args], env=remote_env, text=True, timeout=12)


class HttpProxy(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            relay(self.request, None, str(remote / "run/rex/server.sock"))
        except (ConnectionError, FileNotFoundError):
            pass


with socketserver.ThreadingTCPServer(("127.0.0.1", 0), HttpProxy) as proxy_server:
    threading.Thread(target=proxy_server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{proxy_server.server_address[1]}"
    config = Path(os.environ["XDG_CONFIG_HOME"]) / "herdr-rex/config.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(f'default = "away"\n[servers]\nlocal = "unix://{server_path}"\naway = "{address}"\n')
    try:
        remote_rex("new", "mirror", *program("remote-ready"))
        listed = json.loads(bridge("sessions", "--json"))
        assert {row["server"] for row in listed if row["label"] == "mirror"} == {"local", "away"}, listed
        assert bridge("sessions").startswith("SERVER\tLABEL\tID\tWINDOWS\tBLOCKS\n")
        away, = json.loads(bridge("sessions", "--json", HERDR_REX_SERVER="away"))
        assert away["server"] == "away" and away["label"] == "mirror"
        picker = subprocess.check_output([binary, "pick"], env=os.environ | {"PATH": ""},
                                         input="\n", text=True, timeout=8)
        assert picker.count("+ new session on ") == 2, picker
        assert all(f"+ new session on {name}\n" in picker for name in ("local", "away"))
        assert f"away\tmirror\t{away['session_id']}" in picker
        bridge("open", away["session_id"], "--server", "away")
        state = snapshot()
        current, = [item for item in state["workspaces"] if item["workspace_id"] == state["focused_workspace_id"]]
        assert current["label"] == "away: mirror" and current["tokens"]["rex_server"] == address, current
        wait_for(lambda: "remote-ready" in herdr("pane", "read", state["focused_pane_id"]), "named HTTP attach")
        bridge("new", "--label", "preferred")
        assert any(row["label"] == "preferred" and row["server"] == "away" for row in json.loads(bridge("sessions", "--json")))
        print("PASS: two named servers, JSON, environment selection, workspace label and default server")
    finally:
        remote_rex("server", "stop")
    partial = subprocess.run([binary, "sessions", "--json"], capture_output=True, text=True, check=True, timeout=8)
    assert len(partial.stderr.splitlines()) == 1 and "warning: away:" in partial.stderr, partial.stderr
    assert {row["server"] for row in json.loads(partial.stdout)} == {"local"}
    print("PASS: one warning for an unreachable server, healthy server still lists")


def create_session(label):
    params = {"label": label, "initial_windows": [{"layout": shell}]}
    return json.loads(rex("api", "call", "session.create", json.dumps(params)))


def watched_workspaces():
    return [item for item in snapshot()["workspaces"] if item.get("tokens", {}).get("rex_session") == session]


def owner():
    return json.loads(rex("block", "call", "size", "-b", root_block))["owner"]


config.write_text("")
rex("server", "stop")
wait_for(lambda: not Path(server_path).exists(), "missing socket at watch startup")
focused = herdr("workspace", "create", "--label", "focus-check", "--focus")["workspace"]["workspace_id"]
watch = subprocess.Popen([binary, "watch"])
try:
    time.sleep(0.35)
    assert watch.poll() is None and not Path(server_path).exists()
    rex("server", "start")
    wait_for(lambda: any(item["label"] == "keyboard" for item in snapshot()["workspaces"]), "startup reconcile")
    created = create_session("watched")
    session = created["session_id"]
    root_block, = created["initial_windows"][0]["block_ids"]
    wait_for(lambda: root_block in panes(), "new session mirrored")
    workspace, = watched_workspaces()
    assert workspace["label"] == "watched" and snapshot()["focused_workspace_id"] == focused
    root_pane = panes()[root_block]
    first_tab, = mirror_tabs()
    rex("send", "-b", root_block, "echo watch-ready\r")
    check_output(root_block, "watch-ready")
    assert owner() is None
    herdr("pane", "send-text", root_pane, "echo first-input")
    wait_for(owner, "first input claims size ownership")
    first_owner = owner()
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (26, 91))
    other = subprocess.Popen([binary, "attach", "--own", "--block", root_block], stdin=slave, stdout=slave, stderr=slave)
    try:
        wait_for(lambda: owner() not in (first_owner, None), "another client takes ownership")
        herdr("pane", "send-keys", root_pane, "Enter")
        wait_for(lambda: owner() == first_owner, "input reclaims size ownership")
    finally:
        other.terminate()
        other.wait(timeout=5)
        os.close(master)
        os.close(slave)
    print("PASS: watch startup and creation without focus, size ownership on input and after takeover")

    sibling = api("session.new_split", anchor_id=root_block, direction="vertical", side="after",
                  ratio=0.6, layout=shell)["block_ids"][0]
    wait_for(lambda: set(panes()) == {root_block, sibling}, "incremental split")
    assert panes()[root_block] == root_pane and mirror_tabs() == [first_tab]
    assert herdr("pane", "get", panes()[sibling])["pane"]["tab_id"] == first_tab
    new_block = api("session.new_window", layout=shell)["block_ids"][0]
    wait_for(lambda: new_block in panes() and len(mirror_tabs()) == 2, "watched window")
    assert snapshot()["focused_workspace_id"] == focused
    api("block.close", block_id=sibling)
    wait_for(lambda: sibling not in panes(), "watched block closed")
    assert panes()[root_block] == root_pane
    api("session.destroy", undoable=True)
    wait_for(lambda: not watched_workspaces(), "watched session destroyed")
    print("PASS: watch preserves pane ID on split, adds a tab, removes closed pane and destroyed workspace")

    rex("server", "stop")
    wait_for(lambda: not Path(server_path).exists(), "Rex socket removed")
    rex("server", "start")
    session = create_session("after-restart")["session_id"]
    wait_for(lambda: len(panes()) == 1, "watch reconnect and full reconcile")
    wait_for(lambda: any(item["label"] == "mirror" for item in snapshot()["workspaces"]), "restore original mirror")
    assert len(watched_workspaces()) == 1
finally:
    watch.terminate()
    assert watch.wait(timeout=5) == 0
print("PASS: watch reconnects after Rex restart and exits cleanly on SIGTERM")
