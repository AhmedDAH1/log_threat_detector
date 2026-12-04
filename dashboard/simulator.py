# dashboard/simulator.py
# Attack simulator for live demos.
#
# Each scenario writes realistic log lines, one at a time, into session log
# files (a temporary folder, never logs/). After every line the REAL parser
# and detectors from parser/ and detection/ run on the file, exactly as
# --watch does, so every alert on screen was produced by the detection code.
#
# Attacker addresses come from the documentation ranges 203.0.113.0/24 and
# 198.51.100.0/24 (RFC 5737), which belong to no real host.

import os
import random
import shutil
import tempfile
import threading
import time
from datetime import datetime, timedelta

from parser.ssh_parser import parse_ssh_log
from parser.apache_parser import parse_apache_log
from parser.syslog_parser import parse_syslog
from detection.brute_force import detect_brute_force
from detection.port_scan import detect_port_scan
from detection.user_agent import detect_suspicious_user_agents
from detection.anomaly import detect_anomalies

PARSERS = {"ssh": parse_ssh_log, "apache": parse_apache_log, "syslog": parse_syslog}
DETECTORS = {
    "ssh": [detect_brute_force],
    "apache": [detect_suspicious_user_agents, detect_anomalies],
    "syslog": [detect_port_scan],
}

BENIGN_IPS = ["192.168.1.20", "192.168.1.34", "10.0.0.15"]
PAGES = ["/", "/products", "/about", "/cart", "/login", "/static/app.js", "/contact"]
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"

# Usernames an attacker tries. The last one is HTML on purpose: it shows the
# dashboard prints attacker text as text (NFR-05) instead of running it.
SPRAY_USERS = ["admin", "root", "<script>alert(1)</script>", "oracle", "test",
               "ubuntu", "postgres", "deploy"]   # no spaces in the HTML: sshd logs one word
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 8080]


_used_ips = {"203.0.113.55"}   # used by the sample logs


def _attacker(prefix: str = "203.0.113") -> str:
    """A documentation-range address not used yet this session, so scenarios
    don't accidentally correlate with each other."""
    for _ in range(500):
        ip = f"{prefix}.{random.randint(10, 250)}"
        if ip not in _used_ips:
            _used_ips.add(ip)
            return ip
    return ip


# ── Log line formats (the same formats the parsers expect) ──────────────────

def _syslog_time(ts: datetime) -> str:
    return f"{ts.strftime('%b')} {ts.day:>2} {ts.strftime('%H:%M:%S')}"


def ssh_failed(ip, user, ts=None):
    ts = ts or datetime.now()
    invalid = "" if user in ("root", "admin") else "invalid user "
    return (f"{_syslog_time(ts)} web01 sshd[{random.randint(2000, 9000)}]: "
            f"Failed password for {invalid}{user} from {ip} port {random.randint(40000, 60000)} ssh2")


def ssh_accepted(ip, user="alice", ts=None):
    ts = ts or datetime.now()
    return (f"{_syslog_time(ts)} web01 sshd[{random.randint(2000, 9000)}]: "
            f"Accepted publickey for {user} from {ip} port {random.randint(40000, 60000)} ssh2")


def fw_block(ip, port, ts=None):
    ts = ts or datetime.now()
    return (f"{_syslog_time(ts)} web01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC={ip} DST=10.0.0.5 "
            f"PROTO=TCP SPT={random.randint(40000, 60000)} DPT={port}")


def http(ip, path, ua=BROWSER, status=200, ts=None):
    ts = ts or datetime.now().astimezone()   # local time with offset, like a real server
    return (f'{ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S %z")}] "GET {path} HTTP/1.1" '
            f'{status} {random.randint(200, 9000)} "-" "{ua}"')


def benign():
    """One line of normal traffic, to show normal activity raises no alerts."""
    kind = random.random()
    if kind < 0.6:
        return "apache", http(random.choice(BENIGN_IPS), random.choice(PAGES))
    if kind < 0.85:
        return "ssh", ssh_accepted(random.choice(BENIGN_IPS))
    return "syslog", fw_block(random.choice(BENIGN_IPS), 443)


# ── Scenarios: lists of (source, line, delay-before-next-line) ──────────────

def scenario_brute_force():
    ip = _attacker()
    steps = [(*benign(), 0.25)]
    for i, user in enumerate(SPRAY_USERS):
        steps.append(("ssh", ssh_failed(ip, user), 0.45))
        if i % 3 == 2:
            steps.append((*benign(), 0.2))
    return steps


def scenario_port_scan():
    ip = _attacker()
    steps = [(*benign(), 0.25)]
    for port in SCAN_PORTS[:13]:
        steps.append(("syslog", fw_block(ip, port), 0.28))
    return steps


def scenario_web_scanner():
    ip = _attacker("198.51.100")
    steps = [(*benign(), 0.3), (*benign(), 0.3)]
    for path, ua in [("/login", "sqlmap/1.8.4#stable (https://sqlmap.org)"),
                     ("/login?id=1'", "sqlmap/1.8.4#stable (https://sqlmap.org)"),
                     ("/admin", "Mozilla/5.00 (Nikto/2.5.0)"),
                     ("/.env", "Mozilla/5.00 (Nikto/2.5.0)")]:
        steps.append(("apache", http(ip, path, ua, status=404), 0.55))
    return steps


def scenario_http_flood():
    ip = _attacker()
    # Timestamps step 0.2 s from the start of the current minute, so all
    # 110 requests fall in the same one-minute bucket the detector counts.
    base = datetime.now().astimezone().replace(second=0, microsecond=0)
    steps = [(*benign(), 0.25)]
    for i in range(110):
        ts = base + timedelta(milliseconds=200 * i)
        steps.append(("apache", http(ip, random.choice(PAGES), "Mozilla/5.0", ts=ts), 0.03))
    return steps


def scenario_kill_chain():
    """One attacker, every vector: scan → probe the web app → break in over SSH."""
    ip = _attacker("198.51.100")
    steps = [(*benign(), 0.3)]
    for port in SCAN_PORTS[:12]:
        steps.append(("syslog", fw_block(ip, port), 0.22))
    steps.append((*benign(), 0.4))
    for path in ["/login", "/login?user=admin'--", "/wp-admin"]:
        steps.append(("apache", http(ip, path, "sqlmap/1.8.4#stable (https://sqlmap.org)", 404), 0.5))
    steps.append((*benign(), 0.4))
    for user in SPRAY_USERS[:6]:
        steps.append(("ssh", ssh_failed(ip, user), 0.45))
    return steps


SCENARIOS = {
    "brute_force": ("SSH password attack", "Guesses passwords for many usernames, one invalid "
                    "username contains HTML", scenario_brute_force),
    "port_scan": ("Port scan", "Probes 13 ports through the firewall in a few seconds", scenario_port_scan),
    "web_scanner": ("Web vulnerability scanner", "sqlmap and Nikto probe the website", scenario_web_scanner),
    "http_flood": ("HTTP flood", "110 requests from one address in under a minute", scenario_http_flood),
    "kill_chain": ("Full attack chain", "One attacker scans, probes the web app, then attacks SSH "
                   "— watch the correlation engine escalate", scenario_kill_chain),
}
FULL_DEMO = ["brute_force", "port_scan", "web_scanner", "http_flood", "kill_chain"]


class Simulator:
    """Runs one scenario at a time in a background thread."""

    def __init__(self, on_line, on_alert):
        self.on_line = on_line      # on_line(source, text)
        self.on_alert = on_alert    # on_alert(alert, latency_ms, origin)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.running = None
        self.progress = (0, 0)
        self._dir = tempfile.mkdtemp(prefix="ltd-sim-")
        self._seen = set()

    def status(self) -> dict:
        done, total = self.progress
        return {"running": self.running, "done": done, "total": total}

    def start(self, name: str) -> bool:
        if name != "full_demo" and name not in SCENARIOS:
            raise KeyError(name)
        with self._lock:
            if self.running:
                return False
            self.running = name
            self._stop.clear()
        names = FULL_DEMO if name == "full_demo" else [name]
        threading.Thread(target=self._run, args=(names,), daemon=True).start()
        return True

    def stop(self) -> None:
        self._stop.set()

    def reset(self) -> None:
        """Stop and start over with empty session logs."""
        self.stop()
        for _ in range(50):
            if not self.running:
                break
            time.sleep(0.05)
        shutil.rmtree(self._dir, ignore_errors=True)
        _used_ips.intersection_update({"203.0.113.55"})
        self._dir = tempfile.mkdtemp(prefix="ltd-sim-")
        self._seen = set()

    def _run(self, names):
        try:
            plan = []
            for i, name in enumerate(names):
                plan.extend(SCENARIOS[name][2]())
                if i < len(names) - 1:
                    plan.append((*benign(), 1.5))     # breathing space between scenarios
            self.progress = (0, len(plan))
            for i, (source, line, delay) in enumerate(plan):
                if self._stop.is_set():
                    break
                self._feed(source, line)
                self.progress = (i + 1, len(plan))
                time.sleep(delay)
        finally:
            self.running = None

    def _feed(self, source: str, line: str) -> None:
        """Append one line, then run the real parser and detectors on the file."""
        path = os.path.join(self._dir, f"{source}.log")
        written = time.perf_counter()
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        self.on_line(source, line)

        entries = PARSERS[source](path)
        for detect in DETECTORS[source]:
            for alert in detect(entries):
                key = (alert.alert_type, alert.source_ip)
                if key in self._seen:
                    continue
                self._seen.add(key)
                latency_ms = (time.perf_counter() - written) * 1000
                self.on_alert(alert, latency_ms, "simulation")
