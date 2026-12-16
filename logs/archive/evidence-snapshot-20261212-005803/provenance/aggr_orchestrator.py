#!/usr/bin/env python3
"""Auto-bisect orchestrator for the PS5 14.00 aggressive census.

Watches the host log for runs, classifies each one (returned / hung / retry),
advances a bisect over the payload blocks and rebuilds the served payload by
itself. The served page auto-reloads after every verdict (AGGR_AUTORELOAD=1),
so a returned run starts the next test with no user action. A hung run leaves
the page dead; the user just reopens the User's Guide and the next staged test
runs.

State machine (single-culprit assumption):
  U    = all tail blocks                 good = proven fine
  r    = candidates still unknown        kb   = known bad
  test = subset of r currently staged
  returned -> good |= test ; r -= test
  hung     -> good |= r - test ; r = test   (culprit inside test)
  retry    -> no change (drift / inconclusive abort)
When r is empty: final build = everything except kb (auto-reload off).
"""
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime

BENCH = r"C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench"
LOGS = os.path.join(BENCH, "logs")
TOOLS = os.path.join(BENCH, "tools")
BUILDER = os.path.join(TOOLS, "build_recon_stage.py")
PAYLOAD = r"C:\ps5-derive\research-1400\web-recon\document\en\ps5\src\poc\payload.js"
STATE_PATH = os.path.join(LOGS, "aggr-orchestrator-state.json")
STATUS_PATH = os.path.join(LOGS, "aggr-orchestrator-status.log")
ARCHIVE = os.path.join(LOGS, "archive")

U = ["namedobj", "ipv6", "pipe", "sockpair", "mmap", "sysctl", "thr_self", "aio_init", "notify"]
HANG_TIMEOUT = 40.0  # seconds after PC_PRE pass=2 without a return


def stamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    line = stamp() + " " + msg
    with open(STATUS_PATH, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    print(line, flush=True)


def load_state():
    if os.path.exists(STATE_PATH):
        with open(STATE_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return None


def save_state(state):
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.replace(tmp, STATE_PATH)


def newest_log():
    files = [os.path.join(LOGS, f) for f in os.listdir(LOGS)
             if f.startswith("host-") and f.endswith(".out.log")]
    return max(files, key=os.path.getmtime) if files else None


def staged_test():
    """Blocks currently included in the served payload (U minus AGGR_SKIP)."""
    try:
        with open(PAYLOAD, "r", encoding="utf-8") as fh:
            m = re.search(r"const AGGR_SKIP = '([^']*)';", fh.read())
        skip = set(x for x in (m.group(1).split(",") if m else []) if x)
        return [b for b in U if b not in skip]
    except OSError:
        return []


def build(test):
    skip = ",".join(b for b in U if b not in test)
    env = dict(os.environ)
    env["AGGR_SKIP"] = skip
    env["AGGR_AUTORELOAD"] = "1" if test else "0"
    res = subprocess.run([sys.executable, BUILDER, "aggressive"], cwd=TOOLS, env=env,
                         capture_output=True, text=True)
    if res.returncode != 0:
        log("BUILD FAILED: " + (res.stdout + res.stderr)[-400:])
        return False
    log("staged test=%s (skip=%s)" % (",".join(test) or "none", skip or "none"))
    return True


def archive_run(lines, tag):
    os.makedirs(ARCHIVE, exist_ok=True)
    path = os.path.join(ARCHIVE, "aggr-auto-%s-%s.log" % (datetime.now().strftime("%Y%m%d-%H%M%S"), tag))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


def summarize(lines):
    keys = ("POC_DUMP", "NAMEDOBJ", "KR_KBASE", "VERDICT", "INCONCLUSIVE", "STAGE_BOOT", "POC_ERR")
    out = [ln.split("beacon ", 1)[1] for ln in lines
           if "beacon " in ln and any(k in ln for k in keys)]
    return " | ".join(out[-6:])[:500] if out else "(no key beacons)"


def main():
    log("ORCH_START")
    state = load_state()
    if state is None:
        test = staged_test()
        state = {"good": ["namedobj"], "kb": [], "r": [b for b in U if b != "namedobj"], "test": [], "done": False}
        state["test"] = [b for b in test if b in state["r"]]
        save_state(state)
        log("initial state: good=%s r=%s test=%s" % (state["good"], state["r"], state["test"]))

    log_path = newest_log()
    if not log_path:
        log("no host log found")
        return
    pos = os.path.getsize(log_path)  # start at EOF: ignore everything already logged
    log("watching %s from byte %d" % (log_path, pos))

    run_lines = None      # lines of the current run, once a page load is seen
    returned = abort = False
    pc_pre2_at = None

    while True:
        time.sleep(1)
        cur = newest_log()
        if cur != log_path:
            log_path, pos = cur, 0
        try:
            size = os.path.getsize(log_path)
        except OSError:
            continue
        if size < pos:  # truncated
            pos = 0
        if size == pos:
            continue
        with open(log_path, "rb") as fh:
            fh.seek(pos)
            chunk = fh.read(size - pos).decode("utf-8", "replace")
        pos = size
        for line in chunk.splitlines():
            if re.search(r"\[LOG\] GET /document/en/ps5/ 200$", line):
                run_lines, returned, abort, pc_pre2_at = [], False, False, None
                continue
            if run_lines is None:
                continue
            if line.startswith(">> DNS"):
                continue
            run_lines.append(line)
            if "POC_DUMP n=" in line or "SETTER_RETURN pass=2" in line:
                returned = True
            if "INCONCLUSIVE_" in line or "STAGE_BOOT|" in line:
                abort = True
            if "PC_PRE pass=2" in line and pc_pre2_at is None:
                pc_pre2_at = time.time()

        if run_lines is None:
            continue
        outcome = None
        if returned:
            outcome = "returned"
        elif abort and pc_pre2_at is None:  # aborted before the pivot: retry
            outcome = "retry"
        elif pc_pre2_at is not None and time.time() - pc_pre2_at > HANG_TIMEOUT:
            outcome = "hang"
        if outcome is None:
            continue

        path = archive_run(run_lines, outcome)
        log("RUN %s: %s -> %s" % (outcome, summarize(run_lines), path))
        test = [b for b in state["test"] if b in state["r"]]
        if outcome == "retry":
            if state.get("final"):
                pass  # keep final build as-is
            else:
                build(test)
        elif outcome == "returned":
            state["good"] = sorted(set(state["good"]) | set(test))
            state["r"] = [b for b in state["r"] if b not in test]
            state["final"] = False
            if state["r"]:
                n = (len(state["r"]) + 1) // 2
                state["test"] = state["r"][:n]
                save_state(state)
                build(state["test"])
            else:
                state["test"], state["final"], state["done"] = [], True, True
                save_state(state)
                log("BISECT COMPLETE: good=%s kb=%s" % (state["good"], state["kb"]))
                log("staging final census build (everything except %s)" % (state["kb"] or "nothing"))
                build([])
        else:  # hang
            rest = [b for b in state["r"] if b not in test]
            state["good"] = sorted(set(state["good"]) | set(rest))
            state["r"] = list(test)
            state["final"] = False
            if len(state["r"]) == 1:
                state["kb"] = sorted(set(state["kb"]) | set(state["r"]))
                state["r"] = []
                state["test"], state["final"], state["done"] = [], True, True
                save_state(state)
                log("CULPRIT FOUND: %s" % state["kb"])
                log("staging final census build (everything except %s)" % (state["kb"] or "nothing"))
                build([])
            else:
                n = (len(state["r"]) + 1) // 2
                state["test"] = state["r"][:n]
                save_state(state)
                build(state["test"])
        run_lines = None


if __name__ == "__main__":
    main()
