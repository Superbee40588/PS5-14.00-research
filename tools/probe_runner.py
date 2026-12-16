#!/usr/bin/env python3
"""Guided, resumable probe runner for the PS5 14.00 one-pivot bench.

What this does
--------------
It owns the *experiment* loop that we have been doing by hand:

    build a probe -> serve it -> wait for the console to load the page ->
    read the per-call oracle out of the host log -> classify the run ->
    archive it -> record it -> advance to the next probe.

The console gives exactly ONE clean native pivot per boot and a hard hang kills
the page's JS thread, so this cannot fuzz freely. Instead it runs a finite
catalog of named probes, one boot each, and keeps a strict evidence ledger.

Outcomes
--------
    returned  POC_DUMP / SETTER_RETURN pass=2 seen   -> probe reached the oracle
    calfail   INCONCLUSIVE_* / VERDICT before pivot  -> WebKit groom drift; retry
    hang      PC_PRE pass=2 then silence             -> JS thread stuck; reopen Guide
    crash     hang + console stops answering ping    -> reboot console; stop

On a hang the page cannot reload itself, so the runner prints "reopen the User's
Guide" and then WAITS: when the page loads again it re-runs the same probe with
no further command. On a crash it stops.

Usage
-----
    python probe_runner.py --list
    python probe_runner.py --status
    python probe_runner.py                 # run the whole catalog
    python probe_runner.py --from ipmi_create
    python probe_runner.py --only ipmi_create --once
    python probe_runner.py --catalog my_probes.json
    python probe_runner.py --dry-run       # build/serve each probe, no waiting

Catalog entry fields
--------------------
    name    unique label (used in --from / --only)
    probe   AGGR_PROBE registry name (tools/probes.js); omit/"" for none
    spec    object passed as AGGR_PROBE_SPEC JSON (optional)
    skip    AGGR_SKIP string; default skips every non-KASLR inline block
    note    human description (optional)
    retries max calibration retries before giving up on this probe (default 6)
    hangs   max hangs tolerated before giving up on this probe (default 2)
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime

BENCH = r"C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench"
LOGS = os.path.join(BENCH, "logs")
TOOLS = os.path.join(BENCH, "tools")
BUILDER = os.path.join(TOOLS, "build_recon_stage.py")
PAYLOAD = r"C:\ps5-derive\research-1400\web-recon\document\en\ps5\src\poc\payload.js"
ARCHIVE = os.path.join(LOGS, "archive")
CATALOG_PATH = os.path.join(TOOLS, "probe_catalog.json")
RESULTS_PATH = os.path.join(LOGS, "probe-results.jsonl")
STATE_PATH = os.path.join(LOGS, "probe-runner-state.json")
LAST_RETURNS_PATH = os.path.join(LOGS, "probe-last-returns.json")
STATUS_PATH = os.path.join(LOGS, "probe-runner-status.log")
STOP_PATH = os.path.join(LOGS, "PROBE_STOP")
CONSOLE_IP = os.environ.get("PS5_IP", "<redacted-ip>").strip()

# Every inline block that is NOT the baseline KASLR leak. Probe-based runs only
# want KASLR + the named probe, so this is the default AGGR_SKIP.
DEFAULT_SKIP = "namedobj,reclaim,ipv6,pipe,sockpair,mmap,sysctl,thr_self,aio_init,notify,ipmi"

DEFAULT_CATALOG = [
    {
        "name": "control_kaslr",
        "probe": "noop",
        "skip": DEFAULT_SKIP,
        "note": "KASLR only. Baseline: how often the pivot itself hangs.",
    },
    {
        "name": "ipmi_create",
        "probe": "ipmi_create",
        "skip": DEFAULT_SKIP,
        "note": "syscall 622 cmd 2 create_client; expect ret=0 and a nonzero client_id.",
    },
    {
        "name": "ipmi_create_disconnect",
        "probe": "ipmi_create_disconnect",
        "skip": DEFAULT_SKIP,
        "note": "622 create then disconnect; client_id forwarded via aliased buffer.",
    },
    {
        "name": "ipmi_destroy",
        "probe": "ipmi_destroy",
        "skip": DEFAULT_SKIP,
        "note": "622 create then destroy (cmd 3).",
    },
    {
        "name": "namedobj_create8",
        "probe": "namedobj_create",
        "spec": {"count": 8},
        "skip": DEFAULT_SKIP,
        "note": "557 create x8; proves the groom primitive returns ids.",
    },
]

PAGE_LOAD = re.compile(r"\[LOG\] GET /document/en/ps5/ 200\s*$")
RETURN_MARKERS = ("POC_DUMP n=", "SETTER_RETURN pass=2")
ABORT_MARKERS = ("INCONCLUSIVE_", "PACKED_CLEANUP_UNSAFE", "PACKED_ABORT")
# Emitted only after the native pivot has returned: SETTER_RETURN pass=2 is the
# last userland step before the ROP chain, PIVOT_POST / POC_DUMP come back from
# it. Used to tell "pivot finished" apart from "still inside the chain".
PIVOT_DONE_MARKERS = ("PIVOT_POST", "POC_DUMP n=")


def now():
    return datetime.now()


def stamp():
    return now().strftime("%Y-%m-%d %H:%M:%S")


def say(msg):
    line = stamp() + " " + msg
    print(line, flush=True)
    try:
        with open(STATUS_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def newest_log():
    if not os.path.isdir(LOGS):
        return None
    files = [os.path.join(LOGS, f) for f in os.listdir(LOGS)
             if f.startswith("host-") and f.endswith(".out.log")]
    return max(files, key=os.path.getmtime) if files else None


def file_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def read_new(path, pos):
    size = file_size(path)
    if size < pos:
        pos = 0
    if size == pos:
        return "", pos
    with open(path, "rb") as fh:
        fh.seek(pos)
        chunk = fh.read(size - pos)
    return chunk.decode("utf-8", "replace"), size


def _host_ip():
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return "<redacted-ip>"


def learn_console_ip():
    """Best-effort: the console is the non-host source of a Guide DNS query.

    When the User's Guide opens it resolves manuals.playstation.net through the
    fake DNS, which logs ">> DNS manuals.playstation.net. from <console-ip>".
    That line is the only place this log records the console's address, so use
    the most recent non-host one. Falls back to None.
    """
    path = newest_log()
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            txt = fh.read()
    except OSError:
        return None
    host = _host_ip()
    found = re.findall(r"manuals\.playstation\.net\.?\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})", txt)
    for ip in reversed(found):
        if ip != host and not ip.startswith("127."):
            return ip
    return None


def console_candidates():
    cands = []
    for c in (CONSOLE_IP, learn_console_ip()):
        if c and c not in cands:
            cands.append(c)
    return cands


def console_alive():
    """True if any known console address answers ping.

    The console IP can change when it rejoins a network, so try the configured
    value first, then the address learned from the Guide DNS query, rather than
    trusting a single hardcoded address.
    """
    for ip in console_candidates() or [CONSOLE_IP]:
        try:
            r = subprocess.run(["ping", "-n", "1", "-w", "1000", ip],
                               capture_output=True, text=True, timeout=4)
            if r.returncode == 0 and ("TTL=" in r.stdout or "ttl=" in r.stdout):
                return True
        except Exception:
            pass
    return False


def load_catalog(path):
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and "probes" in data:
            data = data["probes"]
        return data
    return list(DEFAULT_CATALOG)


def write_default_catalog(path):
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"probes": DEFAULT_CATALOG}, fh, indent=2)


def build_probe(entry, opts, last):
    env = dict(os.environ)
    env["AGGR_SKIP"] = entry.get("skip", DEFAULT_SKIP)
    env["AGGR_PROBE"] = entry.get("probe", "") or ""
    spec = entry.get("spec")
    if spec is not None:
        spec = subst_last(spec, last)
        if "$last:" in json.dumps(spec):
            say("UNRESOLVED $last ref in %s (run the producing probe first)" % entry["name"])
            return False
    env["AGGR_PROBE_SPEC"] = json.dumps(spec) if spec else ""
    env["AGGR_AUTORELOAD"] = "1"
    env["AGGR_RELOAD_MS"] = str(opts.reload_ms)
    res = subprocess.run([sys.executable, BUILDER, "aggressive"], cwd=TOOLS, env=env,
                         capture_output=True, text=True)
    if res.returncode != 0:
        say("BUILD FAILED for %s: %s" % (entry["name"], (res.stdout + res.stderr)[-500:]))
        return False
    # Confirm the served payload actually carries the intended selector.
    try:
        with open(PAYLOAD, "r", encoding="utf-8") as fh:
            body = fh.read()
    except OSError:
        return False
    want = 'var AGGR_PROBE = %s;' % json.dumps(entry.get("probe", "") or "")
    if want not in body:
        say("SERVED MISMATCH for %s: expected %r" % (entry["name"], want))
        return False
    say("staged %s (probe=%s, reload=%dms)" % (entry["name"], entry.get("probe") or "none", opts.reload_ms))
    return True


NEUTRAL_STUB = (
    "/* probe_runner neutralized this payload after the run.\n"
    "   A Guide page left open on the previous aggressive probe would otherwise\n"
    "   auto-reload every AGGR_RELOAD_MS and re-run it, which re-panics the\n"
    "   console from a stale spec. Reopen the Guide to run the next probe. */\n"
)


def neutralize_payload():
    """Replace the served payload with an inert stub when a run ends.

    Failure mode this prevents (seen 2026-12-12): the Guide was left open on a
    panic probe, the runner staged the next (safe) probe, but the page reloaded
    the OLD payload first and panicked the console before the new one loaded.
    """
    try:
        tmp = PAYLOAD + ".neutral.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(NEUTRAL_STUB)
        os.replace(tmp, PAYLOAD)
        say("neutralized served payload (stale page can no longer pivot)")
    except OSError as exc:
        say("could not neutralize payload: %s" % exc)


def classify(lines):
    joined = "\n".join(lines)
    if any(m in joined for m in RETURN_MARKERS):
        return "returned"
    # Pivot entered (pass 2) but never produced a dump: that is a hang, not a
    # calibration failure. The page reloads ~4.5s later even while the pass-2
    # chain is still pending, so a reload must not mask a real hang.
    if "PC_PRE pass=2" in joined or "SETTER_RETURN pass=2" in joined:
        return "hang"
    if any(m in joined for m in ABORT_MARKERS):
        return "calfail"
    return "calfail"


def summarize(lines, limit=8):
    keys = ("POC_DUMP", "PROBE_CALL", "PROBE_BUF", "VERDICT", "INCONCLUSIVE",
            "NAMEDOBJ", "KR_KBASE", "POC_R0", "POC_T", "PROBE_SELECT",
            "PROBE_ENTER", "POC_ERR", "STAGE_BOOT",
            "PC_PRE pass=2", "SETTER_RETURN pass=2", "PIVOT_POST")
    out = []
    for ln in lines:
        if "beacon " not in ln:
            continue
        if any(k in ln for k in keys):
            out.append(ln.split("beacon ", 1)[1].strip())
    return " | ".join(out[-limit:])[:700] if out else "(no key beacons)"


RET_RE = re.compile(r"beacon PROBE_CALL (?:group=([^|]+)\|)?.*?\bret=(-?\d+)")


def parse_returns(lines):
    """Extract PROBE_CALL return values grouped by probe group/label.

    Result: { group: [ret0, ret1, ...] } in slot order. Ungrouped calls land
    under '__'. This is the oracle the runner feeds back into later probes via
    "$last:group:index" args, which is how dependent chains are built without a
    register-load gadget.
    """
    groups = {}
    for ln in lines:
        if "beacon PROBE_CALL" not in ln:
            continue
        m = RET_RE.search(ln)
        if not m:
            continue
        name = m.group(1) or "__"
        i = 0
        gm = re.search(r"\|i=(\d+)\|", ln)
        if gm:
            i = int(gm.group(1))
        groups.setdefault(name, [])
        lst = groups[name]
        while len(lst) <= i:
            lst.append(None)
        lst[i] = int(m.group(2))
    return {k: [v if v is not None else 0 for v in vals] for k, vals in groups.items()}


def load_last_returns():
    try:
        with open(LAST_RETURNS_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}


def save_last_returns(groups):
    """Merge new groups into the persisted oracle (do NOT overwrite).

    Different probes publish different keys ("create", "cid", "fd0", ...). A
    later probe must not erase an earlier probe's ids, or a dependent chain
    would drop its only in-chain-forwardable handle. Same-key results update in
    place (newest boot wins).
    """
    merged = load_last_returns()
    for k, v in groups.items():
        merged[k] = v
    tmp = LAST_RETURNS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(merged, fh, indent=1)
    os.replace(tmp, LAST_RETURNS_PATH)


def subst_last(obj, last):
    """Recursively replace "$last:group:index" strings with a prior return value.

    index may be omitted to take that group's last value. Missing references stay
    as the literal string so the payload fails loudly rather than silently
    passing a wrong pointer/id.
    """
    if isinstance(obj, dict):
        return {k: subst_last(v, last) for k, v in obj.items()}
    if isinstance(obj, list):
        return [subst_last(v, last) for v in obj]
    if isinstance(obj, str) and obj.startswith("$last:"):
        parts = obj.split(":")
        if len(parts) >= 2:
            group = parts[1]
            vals = last.get(group)
            if vals:
                idx = int(parts[2]) if len(parts) > 2 and parts[2] != "" else len(vals) - 1
                if 0 <= idx < len(vals):
                    return vals[idx]
        return obj
    return obj


def archive_run(lines, tag):
    os.makedirs(ARCHIVE, exist_ok=True)
    path = os.path.join(ARCHIVE, "probe-%s-%s.log" %
                        (now().strftime("%Y%m%d-%H%M%S"), tag))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


def record(entry, attempt, outcome, lines, note=""):
    returns = parse_returns(lines)
    row = {
        "ts": stamp(),
        "probe": entry["name"],
        "registry": entry.get("probe", "") or "",
        "attempt": attempt,
        "outcome": outcome,
        "summary": summarize(lines),
        "returns": returns,
        "archive": archive_run(lines, outcome),
        "note": note,
    }
    with open(RESULTS_PATH, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")
    if outcome == "returned" and returns:
        save_last_returns(returns)
    return row


def wait_for_run(logpath, pos, opts, hang_timeout):
    """Block until one run is classified. Returns (outcome, lines).

    Phases: wait for a page load, then collect until the pivot finishes and the
    log goes quiet (so the whole dump - POC_DUMP, POC_R, NAMEDOBJ, PROBE_CALL,
    PROBE_BUF - is captured), a pre-pivot abort, or a pivot hang.

    Also recovers from a snapshot race: the console can fire its reload in the
    instant between staging and this function taking its log offset, so the
    PAGE_LOAD line can be missed entirely. If pivot activity shows up while we
    are still "waiting for a load", we join the run in progress instead of
    waiting forever (which previously hid a real hang).
    """
    state = "wait_load"
    lines = []
    pc2_at = None          # time we saw PC_PRE pass=2 (pivot entered)
    pivot_done_at = None   # time we saw PIVOT_POST / POC_DUMP (pivot returned)
    last_line_at = 0.0
    last_prompt = 0.0
    load_at = None         # time the current run started (load or mid-run join)
    saw_boot = False       # saw a BOOT beacon since we took the log offset
    quiet = getattr(opts, 'quiet', 1.3)

    while True:
        cur = newest_log()
        if cur != logpath:
            logpath, pos = cur, (file_size(cur) if cur else 0)
            state, lines, pc2_at, pivot_done_at, load_at = "wait_load", [], None, None, None
            saw_boot = False

        if logpath:
            chunk, pos = read_new(logpath, pos)
            for line in chunk.splitlines():
                if not line or line.startswith(">> DNS"):
                    continue
                if "beacon BOOT" in line:
                    saw_boot = True
                if PAGE_LOAD.search(line):
                    if state == "in_run" and lines:
                        # Reloaded: a finished run ends cleanly, an unfinished
                        # pass-2 chain is a hang (not a calibration failure).
                        return classify(lines), lines
                    state, lines, pc2_at, pivot_done_at = "in_run", [], None, None
                    load_at = last_line_at = time.time()
                    continue
                if state != "in_run":
                    # Missed the page load: join on pivot activity, but ONLY if
                    # we have seen this run's BOOT beacon since taking the log
                    # offset. Otherwise the activity belongs to a run that began
                    # before we staged (the previous probe/spec), and joining it
                    # would attribute stale results to this probe.
                    if not saw_boot:
                        continue
                    if ("PC_PRE pass=2" in line or "SETTER_RETURN pass=2" in line
                            or any(m in line for m in PIVOT_DONE_MARKERS)):
                        state, lines, pc2_at, pivot_done_at = "in_run", [], None, None
                        load_at = time.time()
                    else:
                        continue
                lines.append(line)
                last_line_at = time.time()
                if any(m in line for m in PIVOT_DONE_MARKERS) and pivot_done_at is None:
                    pivot_done_at = time.time()
                if any(m in line for m in ABORT_MARKERS) and pc2_at is None and pivot_done_at is None:
                    return "calfail", lines
                if "PC_PRE pass=2" in line and pc2_at is None:
                    pc2_at = time.time()

        now = time.time()
        if state == "wait_load":
            if now - last_prompt > 30:
                last_prompt = now
                say("waiting for a page load... if the User's Guide is hung, reopen it once now.")
        elif pivot_done_at is not None:
            # The dump emits several beacons (POC_DUMP, POC_R*, NAMEDOBJ,
            # PROBE_CALL*, PROBE_BUF*). Wait for the tail to settle so we do not
            # truncate the oracle, then declare the run returned.
            if now - last_line_at > quiet:
                return "returned", lines
        elif pc2_at is not None and now - pc2_at > hang_timeout:
            return "hang", lines
        elif pc2_at is None and load_at is not None and now - load_at > hang_timeout:
            # A page loaded but never reached the native pivot: the groom wedged
            # before pass 2. Report it instead of waiting forever.
            return "hang", lines

        time.sleep(0.2)


def run_probe(entry, opts):
    retries = int(entry.get("retries", opts.retries))
    max_hangs = int(entry.get("hangs", opts.max_hangs))
    hang_timeout = float(entry.get("timeout", opts.timeout))
    attempt = 0
    hangs = 0

    while True:
        attempt += 1
        if not build_probe(entry, opts, load_last_returns()):
            return "BUILD_FAIL", False
        if opts.dry_run:
            say("dry-run: %s staged" % entry["name"])
            return "DRY", False

        logpath = newest_log()
        if not logpath:
            say("no host log found")
            return "NO_LOG", True
        pos = file_size(logpath)
        say("run %s attempt %d: waiting for console page load" % (entry["name"], attempt))

        outcome, lines = wait_for_run(logpath, pos, opts, hang_timeout)

        if outcome == "returned":
            row = record(entry, attempt, outcome, lines)
            say("RETURNED %s: %s -> %s" % (entry["name"], row["summary"], row["archive"]))
            return "returned", False

        if outcome == "calfail":
            record(entry, attempt, outcome, lines)
            if attempt >= retries:
                say("CALFAIL x%d for %s; giving up on this probe" % (attempt, entry["name"]))
                return "calfail_persistent", False
            say("calibration fail (%d/%d); page will reload and retry" % (attempt, retries))
            # The page auto-reloads after a verdict; loop rebuilds the same probe.
            continue

        # hang
        alive = console_alive() if not opts.no_ping else True
        tag = "hang(console_up)" if alive else "hang(console_DOWN)"
        record(entry, attempt, tag, lines)
        hangs += 1
        if not alive:
            say("CONSOLE NOT PINGING after hang on %s -- power-cycle the console." % entry["name"])
            return "crash", True
        if hangs > max_hangs:
            say("HANG x%d for %s; giving up on this probe" % (hangs, entry["name"]))
            return "hang_persistent", False
        say("HANG for %s. Reopen the User's Guide on the console now; "
            "the same probe re-runs automatically when the page loads." % entry["name"])
        if opts.no_wait:
            return "hang", False
        # wait_for_run already blocks until a page load begins the next run,
        # so just loop and rebuild (cheap) then wait again.

    # unreachable


def read_results():
    rows = []
    if not os.path.exists(RESULTS_PATH):
        return rows
    with open(RESULTS_PATH, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


def progress_score(row):
    """How far did this run get toward the exploit? Higher = further/leads next.

    This is deliberately about *kernel reach*, not success:
      - a hang with the console UP means the call entered the kernel and blocked
        (deepest reach we can observe without R/W) -> high
      - a crash (console DOWN) means we actually destabilised the kernel -> highest
      - a returned call that produced a nonzero/pointer/fd value reached real code
      - a negative errno means it passed dispatch and hit validation
      - a calibration abort never reached the pivot -> lowest

    Scores are comparable only within one catalog run, which is all the scheduler
    needs; they are not a claim of exploitability.
    """
    o = row.get("outcome", "") or ""
    if o == "returned":
        s = 50
    elif o.startswith("hang") and "DOWN" in o:
        s = 70
    elif o.startswith("hang"):
        s = 45
    else:
        s = 0
    for vals in (row.get("returns") or {}).values():
        for v in vals:
            if not isinstance(v, int):
                continue
            if v == 0:
                s += 3
            elif v > 0:
                s += 4
            elif v in (-1, -2, -14, -22, -35, -78):
                s += 2      # reached validation / dispatch, not just ENOSYS
            else:
                s += 1
    return s


def best_scores(rows):
    best = {}
    for r in rows:
        name = r.get("probe")
        sc = progress_score(r)
        if name not in best or sc > best[name]:
            best[name] = sc
    return best


def resolved_probes(rows):
    """Names that already returned an oracle (= answered) at least once."""
    return {r.get("probe") for r in rows if r.get("outcome") == "returned"}


def order_cycle(catalog, rows, last, repeat_all):
    """Order one round: lead with the probe that got furthest, then rinse/repeat.

    Sort key is (best progress score, static rank). A probe that already
    returned is skipped unless --repeat-all, so each round spends boots on the
    unresolved/frontier work instead of re-confirming answers. An entry whose
    `depends` group is missing from the oracle is deferred to the end of the
    round (it cannot build yet) rather than failing in front of everything.
    """
    best = best_scores(rows)
    done = resolved_probes(rows) if not repeat_all else set()

    def ready(e):
        deps = e.get("depends") or []
        return all(bool(last.get(d)) for d in deps)

    def key(e):
        name = e.get("name")
        return (best.get(name, -1), int(e.get("rank", 0)))

    pending = [e for e in catalog if e.get("name") not in done]
    ready_list = sorted([e for e in pending if ready(e)], key=key, reverse=True)
    deferred = sorted([e for e in pending if not ready(e)], key=key, reverse=True)
    return ready_list + deferred


def print_status():
    rows = read_results()
    if not rows:
        print("no results yet:", RESULTS_PATH)
        return
    best = best_scores(rows)
    print("%-22s %-16s %-6s %-6s %s" % ("PROBE", "OUTCOME", "TRY", "SCORE", "SUMMARY"))
    print("-" * 118)
    for r in rows:
        print("%-22s %-16s %-6s %-6s %s" % (
            r.get("probe", "")[:22], r.get("outcome", "")[:16],
            r.get("attempt", ""), best.get(r.get("probe"), ""),
            (r.get("summary", "") or "")[:64]))
    counts = {}
    for r in rows:
        k = r.get("outcome", "?")
        counts[k] = counts.get(k, 0) + 1
    print("-" * 118)
    print("totals:", ", ".join("%s=%d" % (k, v) for k, v in sorted(counts.items())))
    if best:
        lead = max(best.items(), key=lambda kv: kv[1])
        print("frontier (furthest so far): %s score=%d" % lead)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--catalog", default=CATALOG_PATH)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--from", dest="from_name")
    ap.add_argument("--only", dest="only_name")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-wait", action="store_true", help="exit instead of waiting for a Guide reopen")
    ap.add_argument("--no-ping", action="store_true")
    ap.add_argument("--timeout", type=float, default=30.0, help="hang timeout seconds")
    ap.add_argument("--quiet", type=float, default=1.3,
                    help="seconds of beacon silence after the pivot before a run is "
                         "declared returned; raise it for probes whose call plan sleeps")
    ap.add_argument("--retries", type=int, default=6)
    ap.add_argument("--max-hangs", type=int, default=2)
    ap.add_argument("--cycles", type=int, default=3,
                    help="rounds through the catalog; 0 = forever until logs/PROBE_STOP exists (default 3)")
    ap.add_argument("--repeat-all", action="store_true",
                    help="re-run probes that already returned instead of skipping them")
    ap.add_argument("--reload-ms", type=int, default=5000,
                    help="page auto-reload interval; lower = faster transitions (floor 2500)")
    ap.add_argument("--fast", action="store_true",
                    help="preset: reload 4500ms, hang timeout 22s, 8 calibration retries")
    opts = ap.parse_args()

    if opts.fast:
        opts.reload_ms = 4500
        opts.timeout = 22.0
        opts.retries = 8

    if opts.status:
        print_status()
        return

    write_default_catalog(CATALOG_PATH)
    catalog = load_catalog(opts.catalog)

    if opts.list:
        for e in catalog:
            print("%-24s probe=%-22s spec=%s" % (
                e.get("name", ""), e.get("probe", "") or "-",
                json.dumps(e.get("spec")) if e.get("spec") else "-"))
        return

    if opts.only_name:
        catalog = [e for e in catalog if e.get("name") == opts.only_name]
        if not catalog:
            raise SystemExit("no probe named %r" % opts.only_name)
    elif opts.from_name:
        order = [e.get("name") for e in catalog]
        if opts.from_name not in order:
            raise SystemExit("--from %r not in catalog" % opts.from_name)
        catalog = catalog[order.index(opts.from_name):]

    say("PROBE_RUNNER start (%d probes, cycles=%s)%s" % (
        len(catalog), "inf" if opts.cycles == 0 else opts.cycles,
        " [dry-run]" if opts.dry_run else ""))

    stopped = False
    cycle = 0
    try:
        while True:
            cycle += 1
            if opts.cycles and cycle > opts.cycles:
                break
            if os.path.exists(STOP_PATH):
                say("stop file present (%s); halting before cycle %d" % (STOP_PATH, cycle))
                break

            rows = read_results()
            last = load_last_returns()
            plan = order_cycle(catalog, rows, last, opts.repeat_all)
            if not plan:
                say("cycle %d: every probe has returned; nothing left to advance "
                    "(use --repeat-all to re-confirm)" % cycle)
                break

            lead = plan[0]
            lead_score = best_scores(rows).get(lead.get("name"), -1)
            say("cycle %d: leading with %s (prior score=%d), then %d more" % (
                cycle, lead.get("name"), lead_score, len(plan) - 1))

            for entry in plan:
                if os.path.exists(STOP_PATH):
                    say("stop file present; halting")
                    stopped = True
                    break
                # Re-read the oracle each probe: a producer earlier in this same
                # round must be visible to its consumer.
                rows = read_results()
                last = load_last_returns()
                if not all(bool(last.get(d)) for d in (entry.get("depends") or [])):
                    say("skip %s: dependency %s not in oracle yet" % (
                        entry.get("name"), entry.get("depends")))
                    continue

                say("=== [cycle %d] probe %s (rank=%s) ===" % (
                    cycle, entry["name"], entry.get("rank", "-")))
                outcome, stop = run_probe(entry, opts)
                if stop:
                    stopped = True
                    break
                if opts.once:
                    stopped = True
                    break
            if stopped:
                break
            if opts.dry_run:
                break
    finally:
        # Never leave a live aggressive payload behind: a Guide left open would
        # auto-reload and re-run it (including a panic probe) with no runner.
        neutralize_payload()

    say("PROBE_RUNNER done%s" % (" (stopped early)" if stopped else ""))
    print_status()


if __name__ == "__main__":
    main()
