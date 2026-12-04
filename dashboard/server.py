# dashboard/server.py
# Flask + SocketIO web dashboard for log-threat-detector.
#
# The browser loads one page, then asks GET /api/state for whatever changed
# (new alerts, new log lines, counters). Socket.IO pushes an "update" event
# so the page asks straight away; when Socket.IO can't load (no internet in
# the exam room, for example) the page simply polls once a second instead.
#
# Alerts reach the dashboard from three places:
#   * python3 main.py --demo           — sample logs, pushed by main.py
#   * python3 main.py --watch FILE --dashboard — live, pushed by watch_mode
#   * the page itself                   — attack simulator and log upload
#
# Buttons that change state (simulate, upload, reset, run tests) need a JSON
# request body, which a page on another site can't send without CORS, and can
# be turned off for public deployments with DASHBOARD_CONTROLS=off.

import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque, Counter

from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO

from detection.base import Alert
from detection.correlation import correlate_alerts, CORRELATED_TYPES
from dashboard import catalog
from dashboard.simulator import Simulator, SCENARIOS, FULL_DEMO
from config import CONFIG

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["SECRET_KEY"] = "log-threat-detector-dashboard"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024 + 64 * 1024
# Same-origin only: with "*", any website open in the analyst's browser could
# connect to the local dashboard's socket and read every alert.
socketio = SocketIO(app)

MAX_ALERTS = 1000
MAX_LINES = 400
EVIDENCE_SHOWN = 15
SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

_lock = threading.RLock()


def _fresh_state() -> dict:
    return {
        "alerts": [],                 # dicts sent to the browser
        "objects": [],                # the Alert objects, for correlation
        "keys": set(),                # de-duplication
        "lines": deque(maxlen=MAX_LINES),
        "line_seq": 0,
        "lines_by_source": Counter(),
        "line_times": deque(maxlen=20000),
        "alert_times": deque(maxlen=5000),
        "latencies": [],              # line written → alert raised, ms
        "batches": [],                # (lines, seconds) for throughput
        "uploads": 0,
        "next_id": 1,
    }


_state = _fresh_state()
_epoch = int(time.time())             # changes on reset, so browsers start over
_tests = {"status": "not run", "ran": 0, "failed": 0, "at": None, "seconds": None}


def _controls_enabled() -> bool:
    return os.environ.get("DASHBOARD_CONTROLS", "on").lower() not in ("off", "0", "false", "no")


def _intel_configured() -> bool:
    cfg = CONFIG.get("threat_intel", {})
    return bool(cfg.get("enabled") and cfg.get("abuseipdb_api_key"))


def _version() -> str:
    try:
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as f:
            match = re.search(r"^## \[(\d+\.\d+\.\d+)\]", f.read(), re.M)
            return match.group(1) if match else "dev"
    except OSError:
        return "dev"


def _notify() -> None:
    try:
        socketio.emit("update", {"epoch": _epoch})
    except Exception:
        pass


# ── Recording what happens ──────────────────────────────────────────────────

def note_line(source: str, text: str) -> None:
    """A log line went through the pipeline: show it in the live log panel."""
    with _lock:
        _state["line_seq"] += 1
        _state["lines"].append({"seq": _state["line_seq"], "source": source,
                                "text": text[:500], "at": time.strftime("%H:%M:%S")})
        _state["lines_by_source"][source] += 1
        _state["line_times"].append(time.time())
    _notify()


def note_batch(source: str, line_count: int, seconds: float, sample_lines=None) -> None:
    """A whole file was analysed at once (--demo or an upload): record its speed."""
    with _lock:
        for text in (sample_lines or [])[-40:]:
            _state["line_seq"] += 1
            _state["lines"].append({"seq": _state["line_seq"], "source": source,
                                    "text": text[:500], "at": time.strftime("%H:%M:%S")})
        _state["lines_by_source"][source] += line_count
        now = time.time()
        _state["line_times"].extend([now] * min(line_count, 5000))
        if line_count and seconds > 0:
            _state["batches"].append((line_count, seconds))
    _notify()


def _contributing(alert: Alert) -> list[str]:
    match = re.search(r"Contributing alerts:\s*(.+)", alert.description)
    return [part.strip() for part in match.group(1).split(",")] if match else []


def _intel_for(ip: str):
    if not _intel_configured():
        return None
    try:
        from detection.threat_intel import enrich_alert_with_intel
        return enrich_alert_with_intel(ip)
    except Exception:
        return None


def push_alert(alert: Alert, latency_ms: float = None, origin: str = "live"):
    """
    Add an alert to the dashboard. Called by watch_mode (live), main.py --demo
    (sample), the simulator and log uploads. Duplicates are ignored. After a
    single-vector alert, the correlation engine runs over everything seen so
    far, so multi-vector attacks escalate on screen as they happen.
    """
    correlated = alert.alert_type in CORRELATED_TYPES
    key = (alert.alert_type, alert.source_ip) if correlated else \
          (alert.alert_type, alert.source_ip, str(alert.timestamp))

    with _lock:
        if key in _state["keys"]:
            return None
        _state["keys"].add(key)

        info = catalog.ALERT_INFO.get(alert.alert_type, {})
        entry = {
            "id":          _state["next_id"],
            "alert_type":  alert.alert_type,
            "label":       info.get("label", alert.alert_type.replace("_", " ").title()),
            "severity":    alert.severity,
            "source_ip":   alert.source_ip,
            "summary":     alert.description.split("\n")[0].strip(),
            "description": alert.description,
            "timestamp":   alert.timestamp.strftime("%Y-%m-%d %H:%M:%S") if alert.timestamp else "—",
            "received":    time.strftime("%H:%M:%S"),
            "evidence":    len(alert.evidence),
            "evidence_lines": [str(line)[:400] for line in alert.evidence[:EVIDENCE_SHOWN]],
            "contributing": _contributing(alert),
            "mitre":       [{"id": t, "name": n, "tactic": tac} for t, n, tac in info.get("mitre", [])],
            "frs":         info.get("frs", []),
            "correlated":  correlated,
            "origin":      origin,
            "latency_ms":  round(latency_ms, 1) if latency_ms is not None else None,
            "intel":       _intel_for(alert.source_ip),
        }
        _state["next_id"] += 1
        _state["alerts"].append(entry)
        _state["objects"].append(alert)
        _state["alert_times"].append(time.time())
        if latency_ms is not None:
            _state["latencies"].append(latency_ms)
        if len(_state["alerts"]) > MAX_ALERTS:
            del _state["alerts"][0]
            del _state["objects"][0]

        if not correlated:
            base = [a for a in _state["objects"] if a.alert_type not in CORRELATED_TYPES]
            same_ip = [a for a in base if a.source_ip == alert.source_ip]
            for found in correlate_alerts(same_ip):
                push_alert(found, latency_ms=latency_ms, origin=origin)

    try:
        socketio.emit("new_alert", entry)
    except Exception:
        pass
    _notify()
    return entry


# ── Reading the state ───────────────────────────────────────────────────────

def _activity(window: int = 120, step: int = 2) -> dict:
    now = time.time()
    buckets = window // step
    lines, alerts = [0] * buckets, [0] * buckets
    for series, times in ((lines, _state["line_times"]), (alerts, _state["alert_times"])):
        for t in times:
            age = now - t
            if 0 <= age < window:
                series[buckets - 1 - int(age // step)] += 1
    return {"step": step, "lines": lines, "alerts": alerts}


def _attackers(limit: int = 8) -> list[dict]:
    by_ip = {}
    for a in _state["alerts"]:
        row = by_ip.setdefault(a["source_ip"], {
            "ip": a["source_ip"], "alerts": 0, "risk": 0, "severity": "LOW",
            "types": [], "techniques": {}, "tactics": set(), "first": a["received"],
            "last": a["received"], "intel": None, "correlated": None,
        })
        row["alerts"] += 1
        row["risk"] = min(100, row["risk"] + catalog.SEVERITY_WEIGHT.get(a["severity"], 1) * 5)
        if SEVERITY_ORDER.index(a["severity"]) > SEVERITY_ORDER.index(row["severity"]):
            row["severity"] = a["severity"]
        if a["label"] not in row["types"]:
            row["types"].append(a["label"])
        for t in a["mitre"]:
            row["techniques"][t["id"]] = t["name"]
            row["tactics"].add(t["tactic"])
        row["last"] = a["received"]
        row["intel"] = row["intel"] or a["intel"]
        if a["correlated"]:
            row["correlated"] = a["alert_type"]
    rows = sorted(by_ip.values(), key=lambda r: (r["risk"], r["alerts"]), reverse=True)[:limit]
    for r in rows:
        r["tactics"] = [t for t in catalog.TACTICS if t in r["tactics"]]
        r["techniques"] = [{"id": k, "name": v} for k, v in r["techniques"].items()]
    return rows


def _requirements() -> dict:
    seen_types = {a["alert_type"] for a in _state["alerts"]}
    live = any(a["origin"] in ("simulation", "live", "watch") for a in _state["alerts"])
    total_lines = sum(_state["lines_by_source"].values())

    def fr_status(shown_by):
        if shown_by.startswith("alert:"):
            return "done" if seen_types & set(shown_by[6:].split(",")) else "pending"
        return {
            "correlated": "done" if seen_types & CORRELATED_TYPES else "pending",
            "lines": "done" if total_lines else "pending",
            "live": "done" if live else "pending",
            "dashboard": "done",
            "filter": "client",
            "intel": "ready" if _intel_configured() else "config",
            "cli": "cli",
        }.get(shown_by, "pending")

    functional = [{"id": i, "text": t, "how": how, "status": fr_status(s)}
                  for i, t, s, how in catalog.FUNCTIONAL]

    lat = _state["latencies"]
    batches = _state["batches"]
    escaped = next((a for a in _state["alerts"]
                    if "<" in a["description"] or any("<" in l for l in a["evidence_lines"])), None)

    def nfr_measure(metric, target):
        if metric == "latency_ms":
            if not lat:
                return "Run a scenario to measure", "pending"
            worst = max(lat)
            return (f"slowest {worst:.0f} ms · average {sum(lat) / len(lat):.0f} ms "
                    f"over {len(lat)} alerts", "pass" if worst <= target else "fail")
        if metric == "throughput":
            if not batches:
                return "Upload a log or start with --demo", "pending"
            speeds = [n / s for n, s in batches]
            return (f"slowest {min(speeds):,.0f} lines/s over {len(batches)} analyses",
                    "pass" if min(speeds) >= target else "fail")
        if metric == "no_intel_key":
            if _intel_configured():
                return "Key configured — unset ABUSEIPDB_API_KEY to test", "info"
            if _state["alerts"]:
                return f"No key set · {len(_state['alerts'])} alerts raised normally", "pass"
            return "No key set · run a scenario", "pending"
        if metric == "tests":
            if _tests["status"] == "running":
                return "Running…", "pending"
            if _tests["status"] == "not run":
                return "Not run yet", "pending"
            passed = _tests["ran"] - _tests["failed"]
            return (f"{passed}/{_tests['ran']} passing · {_tests['seconds']:.1f} s at {_tests['at']}",
                    "pass" if _tests["status"] == "ok" else "fail")
        if metric == "escaping":
            if escaped:
                return f"Attacker HTML shown as plain text (alert #{escaped['id']})", "pass"
            return "Run the SSH password attack", "pending"
        return "By design", "design"

    non_functional = []
    for i, category, text, target_text, metric, target in catalog.NON_FUNCTIONAL:
        measured, status = nfr_measure(metric, target)
        non_functional.append({"id": i, "category": category, "text": text,
                               "target": target_text, "measured": measured, "status": status})
    return {"functional": functional, "non_functional": non_functional}


def get_stats() -> dict:
    """Totals for the old /api/alerts endpoint (kept for compatibility)."""
    with _lock:
        alerts = _state["alerts"]
        ips = Counter(a["source_ip"] for a in alerts)
        return {
            "total": len(alerts),
            "critical": sum(1 for a in alerts if a["severity"] in ("HIGH", "CRITICAL")),
            "medium": sum(1 for a in alerts if a["severity"] == "MEDIUM"),
            "top_ips": ips.most_common(5),
            "recent": list(reversed(alerts[-20:])),
        }


def get_state(epoch: int = 0, after_alert: int = 0, after_line: int = 0) -> dict:
    with _lock:
        fresh = epoch != _epoch
        alerts = _state["alerts"] if fresh else [a for a in _state["alerts"] if a["id"] > after_alert]
        lines = list(_state["lines"]) if fresh else [l for l in _state["lines"] if l["seq"] > after_line]
        by_sev = Counter(a["severity"] for a in _state["alerts"])
        by_type = Counter(a["label"] for a in _state["alerts"])
        return {
            "epoch": _epoch,
            "fresh": fresh,
            "alerts": alerts,
            "lines": lines,
            "totals": {
                "alerts": len(_state["alerts"]),
                "severity": {s: by_sev.get(s, 0) for s in SEVERITY_ORDER},
                "types": by_type.most_common(),
                "attackers": len({a["source_ip"] for a in _state["alerts"]}),
                "lines": sum(_state["lines_by_source"].values()),
                "lines_by_source": dict(_state["lines_by_source"]),
                "correlated": sum(1 for a in _state["alerts"] if a["correlated"]),
            },
            "activity": _activity(),
            "attackers": _attackers(),
            "requirements": _requirements(),
            "simulator": simulator.status(),
            "tests": dict(_tests),
            "intel": _intel_configured(),
            "controls": _controls_enabled(),
            "version": _version(),
        }


# ── Simulator, uploads, tests ───────────────────────────────────────────────

simulator = Simulator(on_line=note_line,
                      on_alert=lambda alert, ms, origin: push_alert(alert, ms, origin))


def run_tests_async() -> None:
    """Run the unit-test suite in a separate process and keep the result."""
    if _tests["status"] == "running":
        return

    def work():
        _tests["status"] = "running"
        _notify()
        start = time.perf_counter()
        try:
            result = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "tests"],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            out = result.stderr + result.stdout
            ran = re.search(r"Ran (\d+) test", out)
            failed = re.search(r"FAILED \((.*)\)", out)
            bad = sum(int(n) for n in re.findall(r"(?:failures|errors)=(\d+)", failed.group(1))) if failed else 0
            _tests.update(ran=int(ran.group(1)) if ran else 0, failed=bad,
                          status="ok" if result.returncode == 0 else "failed")
        except Exception:
            _tests.update(status="failed")
        _tests.update(seconds=time.perf_counter() - start, at=time.strftime("%H:%M:%S"))
        _notify()

    threading.Thread(target=work, daemon=True).start()


def analyse_upload(name: str, content: str) -> dict:
    from analysis_api import parse_text, PARSERS, TYPE_NAMES
    start = time.perf_counter()
    log_type, entries = parse_text(content, "auto")
    found = []
    if log_type:
        for detect in PARSERS[log_type][1]:
            found.extend(detect(entries))
    seconds = time.perf_counter() - start
    lines = [l for l in content.splitlines() if l.strip()]
    note_batch(log_type or "unknown", len(lines), seconds, lines)
    with _lock:
        _state["uploads"] += 1
    raised = sum(1 for a in found if push_alert(a, origin="upload"))
    return {"name": name, "type": TYPE_NAMES.get(log_type, "not recognised"),
            "lines": len(lines), "entries": len(entries), "found": len(found), "alerts": raised,
            "ms": round(seconds * 1000, 1)}


def _rules() -> list[dict]:
    """The detection thresholds, read from config.py so the page always matches it."""
    bf, ps, an = CONFIG["brute_force"], CONFIG["port_scan"], CONFIG["anomaly"]
    tools = ", ".join(CONFIG["suspicious_user_agents"][:4])
    return [
        {"name": "Brute force", "module": "brute_force.py", "severity": "HIGH", "mitre": "T1110",
         "when": f"≥ {bf['max_failed_attempts']} failed SSH logins from one IP in {bf['time_window_seconds']} s"},
        {"name": "Port scan", "module": "port_scan.py", "severity": "HIGH", "mitre": "T1595",
         "when": f"≥ {ps['max_ports']} different ports blocked for one IP in {ps['time_window_seconds']} s"},
        {"name": "Attack tool", "module": "user_agent.py", "severity": "MEDIUM", "mitre": "T1595.002",
         "when": f"User-Agent contains {tools}, …"},
        {"name": "Request flood", "module": "anomaly.py", "severity": "MEDIUM", "mitre": "T1499",
         "when": f"≥ {an['request_rate_per_minute']} requests from one IP in one minute"},
        {"name": "Correlation", "module": "correlation.py", "severity": "CRITICAL", "mitre": "multi",
         "when": "one IP triggers two or more different detectors"},
    ]


# ── Routes ──────────────────────────────────────────────────────────────────

def _json_body():
    """Only JSON requests may change state: a form on another site can't send one."""
    if not _controls_enabled():
        return None, (jsonify({"error": "Controls are turned off on this deployment"}), 403)
    data = request.get_json(silent=True) if request.is_json else None
    if not isinstance(data, dict):
        return None, (jsonify({"error": "Send a JSON body"}), 400)
    return data, None


@app.route("/")
def index():
    scenarios = [{"id": k, "name": v[0], "about": v[1]} for k, v in SCENARIOS.items()]
    return render_template("index.html", scenarios=scenarios, full_demo=len(FULL_DEMO), rules=_rules())


@app.route("/api/state")
def api_state():
    def number(name):
        try:
            return int(request.args.get(name, 0))
        except ValueError:
            return 0
    return jsonify(get_state(number("epoch"), number("alert"), number("line")))


@app.route("/api/alerts")
def api_alerts():
    return json.dumps(get_stats())


@app.post("/api/simulate")
def api_simulate():
    data, error = _json_body()
    if error:
        return error
    try:
        started = simulator.start(str(data.get("scenario", "")))
    except KeyError:
        return jsonify({"error": "Unknown scenario"}), 400
    if not started:
        return jsonify({"error": "A scenario is already running"}), 409
    _notify()
    return jsonify({"ok": True})


@app.post("/api/stop")
def api_stop():
    _, error = _json_body()
    if error:
        return error
    simulator.stop()
    return jsonify({"ok": True})


@app.post("/api/upload")
def api_upload():
    data, error = _json_body()
    if error:
        return error
    content = data.get("content")
    if not isinstance(content, str) or not content.strip():
        return jsonify({"error": "The file is empty"}), 400
    return jsonify(analyse_upload(str(data.get("name", "upload.log"))[:120], content))


@app.post("/api/reset")
def api_reset():
    global _state, _epoch
    _, error = _json_body()
    if error:
        return error
    simulator.reset()
    with _lock:
        _state = _fresh_state()
        _epoch += 1
    _notify()
    return jsonify({"ok": True})


@app.post("/api/run-tests")
def api_run_tests():
    _, error = _json_body()
    if error:
        return error
    run_tests_async()
    return jsonify({"ok": True})


@socketio.on("connect")
def on_connect():
    socketio.emit("update", {"epoch": _epoch})


def start_dashboard(host: str = None, port: int = None) -> None:
    """Start the dashboard in a background thread."""
    host = host or os.environ.get("DASHBOARD_HOST", "127.0.0.1")
    port = port or int(os.environ.get("DASHBOARD_PORT", "5000"))
    run_tests_async()
    thread = threading.Thread(
        target=lambda: socketio.run(app, host=host, port=port, debug=False, allow_unsafe_werkzeug=True),
        daemon=True
    )
    thread.start()
    print(f"  🌐 Dashboard running at http://{host}:{port}")
