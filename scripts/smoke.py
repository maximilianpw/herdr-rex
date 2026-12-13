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


def size(session="counter"):
    return json.loads(rex("block", "call", "size", "-s", session))


def has_size(columns, rows):
    actual = size()
    return (actual["columns"], actual["rows"]) == (columns, rows) and actual["owner"]


def capture():
    return rex("capture", "-s", "counter", "--trim")


drop = threading.Event()
reconnected = threading.Event()
proxy_path = os.environ["HOME"] + "/proxy.sock"
server_path = os.environ["XDG_RUNTIME_DIR"] + "/rex/server.sock"


def relay(client, channel, path=server_path, initial=b"", reject_snapshot=None):
    tail = b""
    with client, socket.socket(socket.AF_UNIX) as server:
        if channel == 2:
            time.sleep(0.6)
            reconnected.set()
        server.connect(path)
        server.sendall(initial)
        while not (channel == 1 and drop.is_set()):
            ready, _, _ = select.select([client, server], [], [], 0.01)
            for source in ready:
                data = source.recv(65536)
                if not data:
                    return
                if source is server and reject_snapshot and not reject_snapshot.is_set():
                    # Preserve the frame lengths and FINISH marker, but give
                    # Ghostty an unsupported snapshot version.
                    header = tail + data
                    start = header.find(b"GHOSTSNP")
                    if start >= 0 and start + 8 < len(header):
                        pos = start + 8 - len(tail)
                        data = data[:pos] + b"\xff" + data[pos + 1:]
                        reject_snapshot.set()
                    tail = header[-8:]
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
    keyboard_size = size("keyboard")
    assert keyboard_size["owner"] is None and not keyboard_size["desired"]
    assert termios.tcgetattr(slave) != saved
    os.write(master, b"\x1b[93;5u")
    assert client.wait(timeout=4) == 0
    assert termios.tcgetattr(slave) == saved
    print("PASS: TCP attach, --no-own, kitty keyboard detach and tty restore")

    reply = b"\x1b]11;rgb:0000/0000/0000\x1b\\"
    follower = f'''
import sys, tty
tty.setraw(0)
print("follower-ready")
assert sys.stdin.buffer.read({len(reply)}) == {reply!r}
print("reply-received")
assert sys.stdin.buffer.read(1) == b"x"
print("key-received")
sys.stdin.buffer.read(1)
'''
    rex("new", "follower", "--shell=none", "--", sys.executable, "-u", "-c", follower)
    output.clear()
    client = subprocess.Popen(
        [binary, "attach", "--session", "follower"], stdin=slave, stdout=slave, stderr=slave,
    )
    wait_for(lambda: seen(b"follower-ready"), "passive attach")
    assert not size("follower")["desired"]
    termios.tcsetwinsize(slave, (40, 119))
    client.send_signal(signal.SIGWINCH)
    os.write(master, reply)
    wait_for(lambda: seen(b"reply-received"), "terminal reply forwarded")
    passive = size("follower")
    assert passive["owner"] is None and not passive["desired"]
    os.write(master, b"x")
    wait_for(lambda: seen(b"key-received"), "first key forwarded")
    active = size("follower")
    assert active["owner"] and (active["columns"], active["rows"]) == (119, 40)
    os.write(master, b"\x1d")
    assert client.wait(timeout=4) == 0
    print("PASS: passive attach, local resize, color reply and first key ownership")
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
                                   "--session", session, "--block", block, "--detach-key", "none"]
               for process in processes), processes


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
        assert pane["tab_id"] == tab["tab_id"]
        default = block["flavor"].split(".")[-1]
        assert pane.get("label") == (None if block["label"] == default else block["label"]), pane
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


rejected_snapshot = threading.Event()


class HttpProxy(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            relay(self.request, None, str(remote / "run/rex/server.sock"), reject_snapshot=rejected_snapshot)
        except (ConnectionError, FileNotFoundError):
            pass


with socketserver.ThreadingTCPServer(("127.0.0.1", 0), HttpProxy) as proxy_server:
    threading.Thread(target=proxy_server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{proxy_server.server_address[1]}"
    config = Path(os.environ["XDG_CONFIG_HOME"]) / "herdr-rex/config.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(f'default = "away"\n[servers]\nlocal = "unix://{server_path}"\naway = "{address}"\n')
    try:
        fake_pi = remote / "home/pi"
        fake_pi.write_text(f"#!{sys.executable}\n" + r"""
print(("ñ" * 65 + "\n") * 3200 + "remote-ready")
print("⠋ Working")
print("received-" + input().upper())
input()
""")
        fake_pi.chmod(0o700)
        remote_rex("new", "mirror", "--shell=none", "--", str(fake_pi))
        wait_for(lambda: "remote-ready" in remote_rex("capture", "-s", "mirror", "--trim"), "Pi ready")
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
        pane = state["focused_pane_id"]
        wait_for(lambda: "remote-ready" in herdr("pane", "read", pane), "named HTTP attach")
        assert rejected_snapshot.is_set()
        wait_for(lambda: herdr("pane", "get", pane)["pane"].get("agent_status") == "working",
                 "agent detection after VT recovery")
        herdr("pane", "run", pane, "live")
        wait_for(lambda: "received-LIVE" in herdr("pane", "read", pane), "live I/O after VT recovery")
        print("PASS: rejected Ghostty snapshot recovers over HTTP with multi-part VT, agent status and live I/O")

        rejected_snapshot.clear()
        remote_rex("new", "alternate", "--shell=none", "--", sys.executable, "-c",
                   r'print("\033[?1049halternate-ready"); input()')
        wait_for(lambda: "alternate-ready" in remote_rex("capture", "-s", "alternate", "--trim"), "alternate screen")
        bridge("open", "alternate", "--server", "away")
        pane = snapshot()["focused_pane_id"]
        wait_for(lambda: "alternate-ready" in herdr("pane", "read", pane), "alternate screen recovery")
        assert rejected_snapshot.is_set()
        print("PASS: rejected alternate screen snapshot recovers from a single VT reply")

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
watch = subprocess.Popen([binary, "watch", "--adopt-new-workspaces"])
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
    time.sleep(2)
    assert len(api("session.view")["windows"][0]["layers"][0]["blocks"]) == 2
    assert watched_workspaces()[0]["pane_count"] == 2
    new_block = api("session.new_window", layout=shell)["block_ids"][0]
    wait_for(lambda: new_block in panes() and len(mirror_tabs()) == 2, "watched window")
    assert snapshot()["focused_workspace_id"] == focused
    api("block.close", block_id=sibling)
    wait_for(lambda: sibling not in panes(), "watched block closed")
    assert panes()[root_block] == root_pane
    api("session.destroy", undoable=True)
    wait_for(lambda: not watched_workspaces(), "watched session destroyed")
    print("PASS: watch preserves pane ID on split, adds a tab, removes closed pane and destroyed workspace")

    def pane_info(pane):
        return herdr("pane", "get", pane)["pane"]

    def live_blocks():
        return {block["block_id"] for window in api("session.view")["windows"]
                for block in window["layers"][0]["blocks"]}

    def native_split(pane, direction):
        return herdr("pane", "split", pane, "--direction", direction, "--focus")["pane"]["pane_id"]

    existing = {item["workspace_id"] for item in snapshot()["workspaces"]}
    created = herdr("workspace", "create", "--label", "native", "--cwd", os.environ["HOME"], "--focus")
    workspace = created["workspace"]
    workspace_id = workspace["workspace_id"]
    root_pane = created["root_pane"]["pane_id"]
    wait_for(lambda: "rex_block" in pane_info(root_pane).get("tokens", {}), "adopt workspace root")
    tokens = pane_info(root_pane)["tokens"]
    session, root_block = tokens["rex_session"], tokens["rex_block"]
    assert live_blocks() == {root_block} and api("session.view")["label"] == "native"
    assert json.loads(rex("block", "call", "process", "-b", root_block))["child"]["cwd"] == os.environ["HOME"]
    rex("send", "-b", root_block, "echo adopted-root\r")
    check_output(root_block, "adopted-root")
    child = native_split(root_pane, "down")
    wait_for(lambda: child in panes().values(), "adopt native split")
    child_block = pane_info(child)["tokens"]["rex_block"]
    assert snapshot()["focused_pane_id"] == child
    assert api("session.view")["windows"][0]["layers"][0]["layout"]["split"]["direction"] == "vertical"
    rex("send", "-b", child_block, "echo adopted-child\r")
    check_output(child_block, "adopted-child")
    time.sleep(2)
    assert live_blocks() == {root_block, child_block} and watched_workspaces()[0]["pane_count"] == 2
    assert {item["workspace_id"] for item in snapshot()["workspaces"]} == existing | {workspace_id}
    assert not next(item for item in snapshot()["workspaces"] if item["workspace_id"] == focused).get("tokens")
    herdr("pane", "close", child)
    wait_for(lambda: live_blocks() == {root_block}, "native pane close")
    print("PASS: workspace and split adopted in place, cwd, focus, no duplicate, native pane close")

    other = herdr("tab", "create", "--workspace", workspace_id, "--label", "burst", "--focus")
    tab_id = other["tab"]["tab_id"]
    tab_pane = other["root_pane"]["pane_id"]
    wait_for(lambda: tab_pane in panes().values() and len(api("session.view")["windows"]) == 2, "native tab")
    first = native_split(tab_pane, "right")
    second = native_split(first, "down")
    third = native_split(tab_pane, "down")
    wait_for(lambda: set(panes().values()) == {root_pane, tab_pane, first, second, third}, "three quick splits")
    assert live_blocks() == set(panes()) and len(live_blocks()) == 5
    tree = api("session.view")["windows"][1]["layers"][0]["layout"]["split"]
    for branch, pair in [("before", (tab_pane, third)), ("after", (first, second))]:
        split = tree[branch]["split"]
        assert split["direction"] == "vertical"
        assert tuple(panes()[split[key]["block_id"]] for key in ("before", "after")) == pair
    herdr("workspace", "rename", workspace_id, "native-renamed")
    herdr("tab", "rename", tab_id, "tab-renamed")
    wait_for(lambda: api("session.view")["label"] == "native-renamed" and
             api("session.view")["windows"][1]["label"] == "tab-renamed", "Herdr to Rex labels")
    api("session.set_label", label="rex-renamed")
    api("session.set_window_label", window_id=api("session.view")["windows"][1]["window_id"], label="rex-tab")
    wait_for(lambda: watched_workspaces()[0]["label"] == "rex-renamed" and
             any(tab["tab_id"] == tab_id and tab["label"] == "rex-tab" for tab in snapshot()["tabs"]), "Rex to Herdr labels")
    herdr("tab", "close", tab_id)
    wait_for(lambda: live_blocks() == {root_block} and len(api("session.view")["windows"]) == 1, "close four-block tab")
    print("PASS: native tab, three quick nested splits, two-way labels, multi-pane tab close")

    herdr("pane", "send-text", root_pane, "\x1d")
    herdr("pane", "send-keys", root_pane, "ctrl+c")
    herdr("pane", "run", root_pane, "cd /tmp")
    wait_for(lambda: pane_info(root_pane).get("cwd") == "/tmp", "Herdr sees Rex cwd after Ctrl-]")
    assert json.loads(rex("block", "call", "process", "-b", root_block))["child"]["cwd"] == "/tmp"
    herdr("workspace", "focus", focused)
    fake = Path(os.environ["HOME"]) / "codex"
    fake.write_text(f"#!{sys.executable}\n" + r"""
for title in ["⠋ Working", "Action Required", "⠋ Working", "codex"]:
    print(f"\033]0;{title}\007", flush=True)
    input()
""")
    fake.chmod(0o700)
    rex("send", "-b", root_block, f"{fake}\r")

    def background_status(expected):
        state = snapshot()
        assert state["focused_workspace_id"] == focused
        agents = [agent for agent in state["agents"] if agent["pane_id"] == root_pane]
        rows = [row for kind in ("panes", "tabs", "workspaces") for row in state[kind]
                if row["workspace_id"] == workspace_id]
        return (len(agents) == 1 and agents[0]["agent"] == "codex"
                and agents[0]["tokens"]["rex_block"] == root_block
                and len(rows) == 3 and rows[0].get("agent") == "codex"
                and all(row.get("agent_status") == expected for row in rows + agents))

    for status in ("working", "blocked", "working", "done"):
        wait_for(lambda: background_status(status), f"background agent {status}")
        if status != "done":
            rex("send", "-b", root_block, "\r")
    rex("send", "-b", root_block, "\x03")
    wait_for(lambda: not pane_info(root_pane).get("agent"), "release foreground agent")
    assert all(agent["pane_id"] != root_pane for agent in snapshot()["agents"])
    print("PASS: Agents panel tracks a background Rex pane through status changes and exit")
    herdr("workspace", "close", workspace_id)
    wait_for(lambda: session not in {row["session_id"] for row in json.loads(bridge("sessions", "--json"))},
             "native workspace close destroys session")
    print("PASS: no detach, live cwd, agent detection and release, native workspace close")

    rex("server", "stop")
    wait_for(lambda: not Path(server_path).exists(), "Rex socket removed")
    rex("server", "start")
    session = create_session("after-restart")["session_id"]
    wait_for(lambda: len(panes()) == 1, "watch reconnect and full reconcile")
    wait_for(lambda: any(item["label"] == "mirror" for item in snapshot()["workspaces"]), "restore original mirror")
    assert len(watched_workspaces()) == 1

    def live_sessions():
        return {row["session_id"]: row["blocks"] for row in json.loads(bridge("sessions", "--json"))}

    pane = next(iter(panes().values()))
    attach_pid = next(process["pid"] for process in
                      herdr("pane", "process-info", "--pane", pane)["process_info"]["foreground_processes"]
                      if "attach" in process["argv"])
    os.kill(attach_pid, 9)
    wait_for(lambda: pane not in panes().values(), "killed attach pane gone")
    time.sleep(2)
    assert live_sessions().get(session) == 1, "a crashed attach must not close Rex objects"
    herdr("server", "stop")
    time.sleep(2)
    assert live_sessions().get(session) == 1, "stopping Herdr must not close Rex objects"
    subprocess.Popen(["setsid", os.environ["HERDR_BIN_PATH"], "server"], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL)
    def remirrored():
        try:
            return len(watched_workspaces()) == 1 and len(panes()) == 1
        except subprocess.CalledProcessError:
            return False

    wait_for(remirrored, "re-mirror after Herdr restart")
    assert live_sessions().get(session) == 1
    print("PASS: crashed attach and Herdr restart keep Rex sessions and re-mirror them")
finally:
    watch.terminate()
    assert watch.wait(timeout=5) == 0
print("PASS: watch reconnects after Rex restart and exits cleanly on SIGTERM")


# Exercise the real coordination between processes while controlling the point
# at which Herdr admits a command. All clients use the same test socket.
real_socket = json.loads(subprocess.check_output(
    [os.environ["HERDR_BIN_PATH"], "status", "server", "--json"]))["socket"]
test_socket = str(Path(os.environ["HOME"]) / "herdr-test.sock")
discovery = Path(os.environ["HOME"]) / "test-herdr"
discovery.write_text(f"#!{sys.executable}\nprint({json.dumps({'socket': test_socket})!r})\n")
discovery.chmod(0o700)
reject = threading.Event()
submitted = threading.Event()
resume = threading.Event()
snapshot_started = threading.Event()
pause_snapshot = threading.Event()


class HerdrProxy(socketserver.BaseRequestHandler):
    def handle(self):
        request = self.request.makefile("rb").readline()
        method = json.loads(request)["method"]
        if method == "pane.send_input" and reject.is_set():
            reject.clear()
            self.request.sendall(b'{"id":"herdr-rex","error":{"code":"rejected","message":"test rejection"}}\n')
            return
        if method == "pane.split":
            submitted.set()
            assert resume.wait(6)
        if method == "session.snapshot" and pause_snapshot.is_set():
            snapshot_started.set()
            resume.wait(6)
            return
        try:
            relay(self.request, None, real_socket, request)
        except ConnectionError:
            pass


with socketserver.ThreadingUnixStreamServer(test_socket, HerdrProxy) as proxy_server:
    threading.Thread(target=proxy_server.serve_forever, daemon=True).start()
    env = os.environ | {"HERDR_BIN_PATH": str(discovery)}
    watch = subprocess.Popen([binary, "watch", "--adopt-new-workspaces"], env=env)
    try:
        session = create_session("watch-ready")["session_id"]
        wait_for(lambda: len(panes()) == 1, "watcher running")
        # An explicit rejection must leave the native shell and workspace alone.
        reject.set()
        native = herdr("workspace", "create", "--label", "failed-adoption")
        native_id = native["workspace"]["workspace_id"]
        wait_for(lambda: not reject.is_set(), "rejected pane submission")
        wait_for(lambda: all(item["label"] != "failed-adoption" for item in
                             json.loads(rex("api", "call", "session.list"))["sessions"]), "adoption rollback")
        bridge("new", "--label", "concurrent", HERDR_BIN_PATH=str(discovery))
        root_pane = snapshot()["focused_pane_id"]
        tokens = pane_info(root_pane)["tokens"]
        session, root_block = tokens["rex_session"], tokens["rex_block"]
        with subprocess.Popen([binary, "split", "--pane", root_pane], env=env) as command:
            assert submitted.wait(5)
            time.sleep(.4)  # Hold through the watcher's debounce period.
            resume.set()
            assert command.wait(timeout=6) == 0
        wait_for(lambda: len(panes()) == 2, "manual split with watcher")
        assert len([p for p in snapshot()["panes"] if p.get("tokens", {}).get("rex_session") == session]) == 2
        layout = api("session.view")["windows"][0]["layers"][0]["layout"]
        lower = api("session.new_split", anchor_id=layout["split"]["split_id"],
                    direction="vertical", side="after", layout=shell)["block_ids"][0]
        wait_for(lambda: lower in panes() and root_pane not in {p["pane_id"] for p in snapshot()["panes"]},
                 "replacement tab finished")
        state = snapshot()
        current = [p for p in state["panes"] if p.get("tokens", {}).get("rex_session") == session]
        assert len(current) == len(live_blocks()) == 3, current
        assert set(panes()) == live_blocks()
        layout = herdr("pane", "layout", "--pane", panes()[lower])["layout"]
        rect = next(p["rect"] for p in layout["panes"] if p["pane_id"] == panes()[lower])
        assert rect["width"] == layout["area"]["width"] and rect["y"] > 0, rect
        assert not pane_info(native["root_pane"]["pane_id"]).get("tokens")
        assert not next(w for w in state["workspaces"] if w["workspace_id"] == native_id).get("tokens")
        print("PASS: failed adoption leaves native workspace intact, concurrent split, full-width subtree")
        bridge("new-window", "--pane", panes()[lower], HERDR_BIN_PATH=str(discovery))
        bridge("sync", "--pane", panes()[lower], HERDR_BIN_PATH=str(discovery))
        assert len(live_blocks()) == len(panes()) == 4
        assert len(api("session.view")["windows"]) == 2
        resume.clear()
        pause_snapshot.set()
        herdr("workspace", "rename", native_id, "still-native")
        assert snapshot_started.wait(5)
        watch.terminate()
        assert watch.wait(timeout=1) == 0
        print("PASS: SIGTERM interrupts a stalled Herdr snapshot")
    finally:
        resume.set()
        if watch.poll() is None:
            watch.terminate()
            watch.wait(timeout=5)
