"""Copies new Cowrie events from the honeypot into /feed/cowrie.json, which Wazuh reads.

Pulls over SSH, so the honeypot never opens a connection to this machine. Everything in
the log was typed by an attacker: only known fields are kept, and long values are cut.
"""
import datetime as dt, json, os, pathlib, re, subprocess, sys, time

HOST = os.environ.get("HONEYPOT_HOST", "")
EVERY = int(os.environ.get("SYNC_SECONDS", "60"))
BACKFILL = os.environ.get("BACKFILL", "no") == "yes"
KEY, HOSTS, STATE = "/state/id_ed25519", "/state/known_hosts", pathlib.Path("/state/state.json")
FEED = pathlib.Path("/feed/cowrie.json")
FIELDS = ("eventid", "timestamp", "session", "username", "password", "input", "url", "shasum",
          "outfile", "version", "hassh", "protocol", "duration", "dst_ip", "dst_port", "sensor", "message")
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def ssh(cmd):
    r = subprocess.run(["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                        "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={HOSTS}",
                        "-p", os.environ.get("HONEYPOT_PORT", "22"), f"logpull@{HOST}", cmd],
                       capture_output=True, timeout=120)
    if r.returncode:
        raise RuntimeError(r.stderr.decode(errors="replace").strip()[-300:] or f"ssh exit {r.returncode}")
    return r.stdout


def late(e):
    """Did this happen more than 5 minutes ago? True for a backlog after the desktop was off."""
    try:
        t = dt.datetime.fromisoformat(str(e["timestamp"]).replace("Z", "+00:00"))
        return (dt.datetime.now(dt.timezone.utc) - t).total_seconds() > 300
    except (KeyError, ValueError, TypeError):
        return True


def convert(line):
    try:
        e = json.loads(line)
    except ValueError:
        return None
    if not isinstance(e, dict) or not str(e.get("eventid", "")).startswith("cowrie."):
        return None
    out = {"integration": "cowrie", "late": "yes" if late(e) else "no"}
    if e.get("src_ip"):
        out["srcip"] = str(e["src_ip"])[:45]   # Wazuh's own name for it, needed for the map and per-IP rules
    for k in FIELDS:
        # Cowrie puts the honeypot's own address in dst_ip, except when an attacker asks for a proxy.
        if k in ("dst_ip", "dst_port") and not e["eventid"].startswith("cowrie.direct-tcpip"):
            continue
        v = e.get(k)
        if v not in (None, ""):
            v = " ".join(map(str, v)) if isinstance(v, list) else str(v)
            out[k] = CONTROL.sub(" ", v)[:1000]
    return json.dumps(out, ensure_ascii=False)


def sync(state):
    logs = [l.split() for l in ssh("list").decode().splitlines()]
    if not state and not BACKFILL:           # first run: start with today's log only
        state.update({i: int(size) for i, size in logs[:-1]})
    total = 0
    for i, size in logs:
        while state.get(i, 0) < int(size):
            data = ssh(f"read {i} {state.get(i, 0)}")
            if not data:
                break
            rows = [r for r in map(convert, data.decode(errors="replace").split("\n")) if r]
            if FEED.exists() and FEED.stat().st_size > 100_000_000:
                FEED.replace(FEED.with_suffix(".old"))
            for n in range(0, len(rows), 500):   # paced, so Wazuh's queue doesn't overflow
                with FEED.open("a", encoding="utf-8") as f:
                    f.write("".join(r + "\n" for r in rows[n:n + 500]))
                time.sleep(1)
            state[i] = state.get(i, 0) + len(data)
            STATE.write_text(json.dumps(state))
            total += len(rows)
    known = {i for i, _ in logs}
    for i in [i for i in state if i not in known]:
        del state[i]
    STATE.write_text(json.dumps(state))
    return total


os.umask(0o022)
if not os.path.exists(KEY):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "wazuh-lab", "-f", KEY], check=True)
if sys.argv[1:] == ["key"]:
    print(open(KEY + ".pub").read().strip())
    sys.exit()
FEED.touch()
state = json.loads(STATE.read_text()) if STATE.exists() else {}
last = None
while True:
    try:
        n = sync(state)
        if n or last != "ok":
            print(f"{time.strftime('%H:%M:%S')} connected, {n} new events")
        last = "ok"
    except Exception as err:
        if str(err) != last:
            print(f"{time.strftime('%H:%M:%S')} waiting for the honeypot: {err}")
        last = str(err)
    time.sleep(EVERY)
